// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package commands

import (
	"context"
	"log/slog"
	"net"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/compute/pxe"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/netplan"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy/zoneflows"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
)

// deviceStateStoreAdapter adapts device.DeviceService to the
// policy.DeviceStateStore interface. It bridges the attestation quarantine
// loop to the real device datastore without coupling the policy package to the
// device package directly.
type deviceStateStoreAdapter struct {
	svc device.DeviceService
}

// SaveDevice persists the device record via the device service.
func (a *deviceStateStoreAdapter) SaveDevice(ctx context.Context, d *entities.Device) error {
	return a.svc.Save(ctx, d)
}

// GetDevice retrieves a device record by ID via the device service.
func (a *deviceStateStoreAdapter) GetDevice(ctx context.Context, id uint64) (*entities.Device, error) {
	return a.svc.Get(ctx, id)
}

// deviceResolverAdapter adapts device.DeviceService to the attestation
// DeviceResolver interface. It maps IDevID host identifiers (CNs / FQDNs
// embedded in attestation manifests) to platform device record IDs so
// observers can work with typed device IDs rather than raw strings.
type deviceResolverAdapter struct {
	svc    device.DeviceService
	logger *slog.Logger
}

// DeviceForHost looks up the device ID for the given host identifier (IDevID
// CN / FQDN). Returns (0, false) when no matching device exists.
func (r *deviceResolverAdapter) DeviceForHost(hostID string) (uint64, bool) {
	d, err := r.svc.FindByHostname(context.Background(), hostID)
	if err != nil {
		r.logger.Debug("quarantine: device not found by hostname",
			slog.String("host_id", hostID),
			slog.String("error", err.Error()))
		return 0, false
	}
	return d.ID, true
}

// quarantineObserver implements the attestation AttestationObserver interface.
// It translates attestation outcomes into ViolationEvents and
// RestoreAttestation calls on the underlying QuarantineManager.
//
// The observer reads device.NetworkPortID from the persisted device record to
// identify the OVS port for quarantine and restore operations. If NetworkPortID
// is empty the event is skipped with a warning because it means the device
// was never activated through the SDN enrollment hook and acting on a guessed
// port name would silently target the wrong (or nonexistent) port.
type quarantineObserver struct {
	manager     *policy.QuarantineManager
	deviceStore policy.DeviceStateStore
	logger      *slog.Logger
}

// OnAttestationFailed translates a failed verification into a ViolationEvent
// and passes it to the QuarantineManager. Events with deviceID == 0 are
// skipped with a warning because no device record was resolved from the host
// identifier, and a ViolationEvent with DeviceID=0 would fail validation.
// Events whose device record has an empty NetworkPortID are also skipped: the
// device was never activated on the SDN fabric and quarantining a fabricated
// port name would silently do nothing or corrupt another port's flows.
func (o *quarantineObserver) OnAttestationFailed(ctx context.Context, deviceID uint64, hostID, detail string) {
	if deviceID == 0 {
		o.logger.Warn("quarantine observer: skipping failed attestation, device unresolvable",
			slog.String("host_id", hostID),
			slog.String("detail", detail))
		return
	}

	portID, ok := o.resolvePortID(ctx, deviceID, hostID)
	if !ok {
		return
	}

	ev := &entities.ViolationEvent{
		DeviceID:   deviceID,
		Severity:   entities.ViolationSeverityWarning,
		Source:     entities.ViolationSourceAttestation,
		Detail:     detail,
		OccurredAt: time.Now().UTC(),
	}

	if err := o.manager.HandleViolation(ctx, ev, portID); err != nil {
		o.logger.Error("quarantine observer: handle violation failed",
			slog.Uint64("device_id", deviceID),
			slog.String("host_id", hostID),
			slog.String("error", err.Error()))
	}
}

// OnAttestationPassed triggers the quarantine restore path for a device that
// has re-attested successfully. Events with deviceID == 0 are skipped with a
// warning for the same reason as OnAttestationFailed.
func (o *quarantineObserver) OnAttestationPassed(ctx context.Context, deviceID uint64, hostID string) {
	if deviceID == 0 {
		o.logger.Warn("quarantine observer: skipping passed attestation, device unresolvable",
			slog.String("host_id", hostID))
		return
	}

	portID, ok := o.resolvePortID(ctx, deviceID, hostID)
	if !ok {
		return
	}

	if err := o.manager.HandleRestoreAttestation(ctx, deviceID, portID); err != nil {
		o.logger.Error("quarantine observer: handle restore failed",
			slog.Uint64("device_id", deviceID),
			slog.String("host_id", hostID),
			slog.String("error", err.Error()))
	}
}

// resolvePortID fetches the device record and returns its NetworkPortID. If the
// record cannot be fetched or NetworkPortID is empty, it logs a warning and
// returns ("", false). Callers must treat false as "skip this event".
func (o *quarantineObserver) resolvePortID(ctx context.Context, deviceID uint64, hostID string) (string, bool) {
	d, err := o.deviceStore.GetDevice(ctx, deviceID)
	if err != nil {
		o.logger.Warn("quarantine observer: could not load device record, skipping event",
			slog.Uint64("device_id", deviceID),
			slog.String("host_id", hostID),
			slog.String("error", err.Error()))
		return "", false
	}
	if d.NetworkPortID == "" {
		o.logger.Warn("quarantine observer: device has no NetworkPortID (never SDN-activated), skipping event",
			slog.Uint64("device_id", deviceID),
			slog.String("host_id", hostID))
		return "", false
	}
	return d.NetworkPortID, true
}

// sdnPolicyComponents bundles the shared SDN flow-policy machinery built once
// at daemon startup and consumed by both the quarantine observer and the SDN
// enrollment hook so they operate on a single engine (one port-policy state).
type sdnPolicyComponents struct {
	Engine          *policy.Engine
	ZoneFlowManager *policy.ZoneFlowManager
	ResolvedZones   []zone.ZoneConfig
}

// initSDNPolicy constructs the shared SDN policy engine, zone flow manager,
// and resolved zone set from the application's SDN configuration. It returns
// nil when SDN is disabled or its prerequisites (OVS client, bridge) are
// unavailable, so boot behavior is unchanged on nodes without OVS.
func initSDNPolicy(a *app.App, slogger *slog.Logger) *sdnPolicyComponents {
	if a == nil {
		return nil
	}

	// SDN must be enabled and validated so we have a resolved zone list.
	if a.SDNConfig == nil || !a.SDNConfig.Enabled {
		return nil
	}
	resolvedZones := a.SDNConfig.ResolvedZones()
	if len(resolvedZones) == 0 {
		// Fall back to built-in zone defaults so the policy machinery
		// functions on configurations that define no custom zones.
		resolvedZones = zone.Defaults()
	}

	// Both ZoneFlowManager and PolicyEngine require a concrete *ovs.Client.
	// If the interface is backed by something else (mock, future transport), we
	// skip wiring and log. This is an explicit guard rather than a silent no-op.
	ovsIface := a.OVSClient()
	if ovsIface == nil {
		slogger.Info("sdn policy: OVS client unavailable, flow policy not initialized")
		return nil
	}
	concreteClient, ok := ovsIface.(*ovs.Client)
	if !ok {
		slogger.Warn("sdn policy: OVS client is not *ovs.Client, flow policy not initialized")
		return nil
	}
	if a.SDNConfig.OVS == nil || a.SDNConfig.OVS.Bridge == "" {
		slogger.Warn("sdn policy: no OVS bridge configured, flow policy not initialized")
		return nil
	}
	bridgeName := a.SDNConfig.OVS.Bridge

	// Construct the shared flow controller.
	fc, err := policy.NewOVSFlowController(concreteClient)
	if err != nil {
		slogger.Error("sdn policy: failed to create flow controller",
			slog.String("error", err.Error()))
		return nil
	}

	// Every zone VLAN comes from the network plan derived at validation;
	// without one the zone flow paths stay disabled (no default VLANs).
	plan := a.SDNConfig.Plan()

	// On a bridge whose base pipeline gatewayd owns, platformd's allow
	// rules should hand off to table 10 (zoneflows.TerminalGatewayPipeline)
	// so per-port admission composes with the gateway's inter-zone
	// verdicts instead of punching through them (#567). The seam is wired
	// here but the hand-off stays dormant: a platformd flow that points at
	// table 10 blackholes the port the moment gatewayd stops and removes
	// its pipeline, so flipping it needs the reconcile-on-owner-change that
	// the supervised process model (#557) brings. Until then the owner is
	// observed and logged, and the terminal stays normal.
	terminal := pipelineTerminalForBridge(context.Background(), concreteClient, bridgeName, slogger)

	zfm, err := newSharedZoneFlowManager(policy.ZoneFlowManagerConfig{
		BridgeName:     bridgeName,
		FlowController: fc,
		PortController: fc,
		Plan:           plan,
		Zones:          resolvedZones,
		Logger:         slogger,
		Terminal:       terminal,
	})
	if err != nil {
		slogger.Warn("sdn policy: zone flow manager unavailable, zone flow paths disabled",
			slog.String("error", err.Error()))
		zfm = nil
	}

	eng, err := policy.NewEngine(policy.Config{
		BridgeName:      bridgeName,
		FlowController:  fc,
		PortController:  fc,
		ZoneFlowManager: zfm,
		Zones:           resolvedZones,
		Logger:          slogger,
		Terminal:        terminal,
	})
	if err != nil {
		slogger.Error("sdn policy: failed to build policy engine",
			slog.String("error", err.Error()))
		return nil
	}

	slogger.Info("sdn flow policy initialized",
		slog.String("bridge", bridgeName),
		slog.Bool("zone_flow_manager", zfm != nil),
		slog.Int("resolved_zones", len(resolvedZones)))

	return &sdnPolicyComponents{
		Engine:          eng,
		ZoneFlowManager: zfm,
		ResolvedZones:   resolvedZones,
	}
}

// newSharedZoneFlowManager builds the zone flow manager initSDNPolicy
// shares with the policy engine, the quarantine loop and the PXE backend.
// It compiles the inter-zone matrix of cfg.Zones into cfg.Matrix: the
// AllowTo paths of the resolved zones are part of enforcement, and a
// manager with the zero matrix denies every inter-zone pair on every port
// it moves (#1896 F48).
func newSharedZoneFlowManager(cfg policy.ZoneFlowManagerConfig) (*policy.ZoneFlowManager, error) {
	return newSharedZoneFlowManagerWithPXE(cfg, platformPXEServiceConfig(cfg.Plan))
}

// platformPXEServiceConfig is the effective PXE service configuration
// platformd's provisioning enforcement follows: the one the PXE service
// derives from the network plan (pxe.NewServiceConfig), whose iPXE server
// configuration names the boot bind host and HTTP port and whose ACME and
// DNS server lists name the provisioning servers. platformd's own
// configuration carries no PXE section, so the plan is the only source. It
// is nil without a plan holding provisioning and quarantine zones, when the
// allowlist keeps its defaults.
func platformPXEServiceConfig(plan *netplan.Plan) *pxe.ServiceConfig {
	if plan == nil {
		return nil
	}
	cfg, err := pxe.NewServiceConfig(plan)
	if err != nil {
		return nil
	}
	return cfg
}

// newSharedZoneFlowManagerWithPXE is newSharedZoneFlowManager with the
// provisioning allowlists taken from the effective PXE service
// configuration (provisioningAllowlistFrom); nil keeps the platform
// defaults.
func newSharedZoneFlowManagerWithPXE(cfg policy.ZoneFlowManagerConfig, pxeCfg *pxe.ServiceConfig) (*policy.ZoneFlowManager, error) {
	ownGenerators := cfg.GeneratorSet == nil
	if ownGenerators {
		// Quarantined nodes resolve through the per-VRF host-services address only.
		// Templates and matrix share one conntrack zone: a template
		// permit commits the connection the matrix's return rules pass
		// the replies of (#2541).
		if cfg.ReturnCTZone == 0 {
			cfg.ReturnCTZone = zoneflows.PlatformReturnCTZone
		}
		cfg.GeneratorSet = zoneflows.NewGeneratorSet(zoneflows.ZoneFlowConfig{
			BridgeName:   cfg.BridgeName,
			Terminal:     cfg.Terminal,
			ReturnCTZone: cfg.ReturnCTZone,
			Quarantine:   zoneflows.QuarantineConfig{DNSServerIP: net.IP(netplan.HostServices4.AsSlice())},
		})
	}
	cfg.Matrix = zone.CompileMatrix(cfg.Zones)
	zfm, err := policy.NewZoneFlowManager(cfg)
	if err != nil || !ownGenerators {
		return zfm, err
	}
	// Provisioning admits boot, DNS and ACME traffic only to the servers
	// the generator names (#1694): with none, a provisioning port gets DHCP
	// and neighbor discovery and nothing else. The PXE service
	// configuration names them (#2541); what it leaves empty the platform
	// serves: TFTP and the boot ports open to the address the iPXE server
	// advertises (configured, or detected on this host: never assumed to
	// be the provisioning gateway, the router address the PXE host need
	// not own) and, with an empty bind host, to the provisioning zone's
	// gateway of a family it does not cover, ACME follows
	// the boot servers, and DNS goes to the per-VRF host-services
	// resolver, as for quarantine.
	allow := provisioningAllowlistFrom(pxeCfg)
	zfm.AllowProvisioningBootPorts(allow.bindHost, allow.advertised, allow.ports...)
	zfm.AllowProvisioningServers(allow.acme, allow.dns)
	return zfm, nil
}

// provisioningAllowlist is what the provisioning template opens: the boot
// server's bind host and ports, and the ACME and DNS servers.
type provisioningAllowlist struct {
	bindHost string
	// advertised is the address the iPXE server advertises in its boot
	// URLs and DHCP TFTP option (ipxe.ServerConfig.GetServerIP); nil when
	// there is no iPXE configuration or it resolves none.
	advertised net.IP
	ports      []uint16
	acme       []net.IP
	dns        []net.IP
}

// provisioningAllowlistFrom derives the provisioning allowlists from the
// effective PXE service configuration: the iPXE bind host and HTTP port
// (with the NBD port beside it), and the ACME and DNS servers. Every field
// the configuration leaves empty, or a nil configuration, falls back to the
// platform default: the provisioning gateway (empty bind host), the boot
// ports defaultProvisioningBootPorts, ACME on the boot servers (nil) and
// DNS on the per-VRF host-services resolver. It reads no file (#2541).
func provisioningAllowlistFrom(pxeCfg *pxe.ServiceConfig) provisioningAllowlist {
	allow := provisioningAllowlist{
		ports: append([]uint16(nil), defaultProvisioningBootPorts...),
		dns:   []net.IP{net.IP(netplan.HostServices4.AsSlice())},
	}
	if pxeCfg == nil {
		return allow
	}
	if ipxeCfg := pxeCfg.IPXEConfig; ipxeCfg != nil {
		allow.bindHost = ipxeCfg.BindHost
		// The boot servers are reached at the address the server
		// advertises, whatever it resolves to (#2541 Codex P1).
		if s, err := ipxeCfg.GetServerIP(); err == nil {
			allow.advertised = net.ParseIP(s)
		}
		// The bootstrap device-script server listens one above the HTTP
		// port, as in the defaults.
		if p := ipxeCfg.HTTPPort; p > 0 && p < 65535 {
			allow.ports = []uint16{uint16(p), uint16(p + 1), provisioningNBDPort}
		}
	}
	if len(pxeCfg.ACMEServerIPs) > 0 {
		allow.acme = append([]net.IP(nil), pxeCfg.ACMEServerIPs...)
	}
	if len(pxeCfg.DNSServerIPs) > 0 {
		allow.dns = append([]net.IP(nil), pxeCfg.DNSServerIPs...)
	}
	return allow
}

// defaultProvisioningBootPorts are the TCP ports a provisioning device
// boots through with the default PXE configuration: the iPXE HTTP server
// (ipxe.DefaultHTTPPort), the bootstrap device-script server one above
// it, and the NBD root export (pkg/bootstrap/nbd.DefaultPort).
var defaultProvisioningBootPorts = []uint16{8080, 8081, provisioningNBDPort}

// provisioningNBDPort is the NBD root export's port
// (pkg/bootstrap/nbd.DefaultPort), open whatever HTTP port the PXE service
// configures.
const provisioningNBDPort uint16 = 10809

// wireQuarantineObserver constructs the QuarantineManager on the shared SDN
// policy components and connects it to the attestation service as an
// observer. It is a no-op when either the attestation service or the SDN
// policy machinery is unavailable, so boot behavior is unchanged on nodes
// without OVS or without attestation storage.
//
// The ZoneFlowManager provides the zone flow enforcement path for
// Warning-severity violations. When unavailable, Severe violations
// (BlockPort) still function; Warning violations will log an error via the
// observer.
//
// It returns the manager it registered, or nil when it registered none; the
// operator Enable/Disable Device flow (#250) enforces through the same manager.
func wireQuarantineObserver(
	svcs *attestationServices,
	sdnPolicy *sdnPolicyComponents,
	deviceService device.DeviceService,
	logger *logging.Logger,
) *policy.QuarantineManager {
	if svcs == nil || svcs.Service == nil {
		return nil
	}
	if sdnPolicy == nil || sdnPolicy.Engine == nil {
		return nil
	}
	if deviceService == nil {
		return nil
	}

	slogger := logger.Slog()

	store := &deviceStateStoreAdapter{svc: deviceService}
	manager, err := policy.NewQuarantineManager(policy.QuarantineManagerConfig{
		PolicyEngine:     sdnPolicy.Engine,
		ZoneFlowManager:  sdnPolicy.ZoneFlowManager,
		ResolvedZones:    sdnPolicy.ResolvedZones,
		DeviceStateStore: store,
		Logger:           slogger,
	})
	if err != nil {
		slogger.Error("quarantine observer: failed to construct manager, observer not registered",
			slog.String("error", err.Error()))
		return nil
	}

	obs := &quarantineObserver{
		manager:     manager,
		deviceStore: store,
		logger:      slogger,
	}
	resolver := &deviceResolverAdapter{svc: deviceService, logger: slogger}

	svcs.Service.SetDeviceResolver(resolver)
	svcs.Service.RegisterObserver(obs)

	slogger.Info("quarantine observer registered",
		slog.Bool("zone_flow_manager", sdnPolicy.ZoneFlowManager != nil),
		slog.Int("resolved_zones", len(sdnPolicy.ResolvedZones)))
	return manager
}

// pipelineTerminalForBridge reports the terminal platformd's allow rules
// end in on bridge. It reads the gatewayd pipeline owner from the bridge's
// external_ids and logs it, but returns the dormant TerminalNormal until
// the owner-change reconcile exists (#567, #557): a hand-off to a table
// that gatewayd later empties would blackhole every admitted port.
func pipelineTerminalForBridge(ctx context.Context, client ovs.ClientInterface, bridge string, logger *slog.Logger) zoneflows.Terminal {
	if client == nil || bridge == "" {
		return zoneflows.TerminalNormal
	}
	ids, err := client.GetBridgeExternalIDs(ctx, bridge)
	if err != nil {
		logger.Debug("sdn policy: pipeline owner unreadable, allow rules terminate in normal",
			slog.String("bridge", bridge), slog.String("error", err.Error()))
		return zoneflows.TerminalNormal
	}
	if want, owner := zoneflows.TerminalForBridge(ids); want == zoneflows.TerminalGatewayPipeline {
		logger.Info("sdn policy: a gatewayd pipeline owns this bridge; the platformd hand-off to table 10 stays dormant until owner-change reconcile lands (#567)",
			slog.String("bridge", bridge), slog.String("owner", owner))
	}
	return zoneflows.TerminalNormal
}
