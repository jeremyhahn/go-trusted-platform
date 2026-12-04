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

package zoneflows

import (
	"fmt"
	"net"
	"slices"
	"strings"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
)

// OpenFlow protocol constants. Values match the OVS match string syntax used
// by ovs-ofctl.
const (
	portDHCPClient = uint16(68)
	portDHCPServer = uint16(67)
	// DHCPv6 (RFC 8415) client and server ports.
	portDHCP6Client = uint16(546)
	portDHCP6Server = uint16(547)
	portDNS         = uint16(53)
	portDNSAlt1     = uint16(8053)
	portDNSAlt2     = uint16(9053)
	portTFTP        = uint16(69)
	portHTTP        = uint16(80)
	portHTTPS       = uint16(443)
	portHTTPSAlt1   = uint16(8443)
	portHTTPSAlt2   = uint16(9443)
	// Owner ruling Q6 per-service ports.
	portHTTPBoot    = uint16(8080)
	portHTTPBootAlt = uint16(8081)
	portNBD         = uint16(10809)
	portVXLAN       = uint16(4789)
	portBGP         = uint16(179)
	portIKE         = uint16(500)
	portIKENATT     = uint16(4500)
	protoESP        = 50
	portLibvirtTLS  = uint16(16514)
	portNVMeTCP     = uint16(4420)
	// Live-migration data ports tcp/49152-49215 as one masked match.
	migrationPortsMasked = "0xc000/0xffc0"

	// Priority offsets relative to basePriority (1000). Chosen to mirror the
	// per-zone rule sets in docs/architecture/reference-network.md.
	prioBase         = 1000
	prioARP          = prioBase + 900 // 1900
	prioDHCP         = prioBase + 850 // 1850
	prioDNS          = prioBase + 800 // 1800
	prioTFTP         = prioBase + 750 // 1750
	prioACME         = prioBase + 700 // 1700 — provisioning: ACME/HTTPS
	prioPackageRepo  = prioBase + 650 // 1650 — provisioning: package repos
	prioScanning     = prioBase + 700 // 1700 — quarantine: scanning servers
	prioRemediation  = prioBase + 650 // 1650 — quarantine: remediation servers
	prioNotification = prioBase + 600 // 1600 — quarantine: notification portal
	prioEastWest     = 100            // intra-zone east-west (per doc: priority=100)
	prioMatrixDeny   = 200            // inter-zone deny flows
	prioMatrixAllow  = 100            // inter-zone allow flows
	// prioMatrixServiceAllow is a service-scoped pair's permits: above
	// the pair's destination deny at prioMatrixDeny (#1896).
	prioMatrixServiceAllow = 210

	// Conntrack return-traffic rules of a service-scoped pair (#1694): the
	// gate sends untracked traffic through ct() back into table 0 above
	// everything else of the pair, invalid drops, established/related
	// forwards above the permits, and a pair the reverse of which is
	// scoped commits all its traffic above its own (unscoped) permits.
	prioMatrixCTGate    = 230
	prioMatrixCTInvalid = 225
	prioMatrixCTEstRel  = 220
	prioMatrixCommitAll = 215
	// The provisioning and quarantine templates' own conntrack return
	// path (ZoneFlowConfig.ReturnCTZone non-zero): below every template
	// permit (lowest 1600) and above both template default drops (1100,
	// 900), so a reply on a connection the matrix tracked passes the port
	// before the default drop (#2541).
	prioTemplateCTGate    = prioBase + 400 // 1400
	prioTemplateCTInvalid = prioBase + 350 // 1350
	prioTemplateCTEstRel  = prioBase + 300 // 1300
	prioDefaultDrop       = prioBase - 100 // 900 — provisioning default drop
	prioQDropDefault      = prioBase + 100 // 1100 — quarantine default drop (per doc: priority=100 relative to base)
)

// GeneratorSet holds per-zone generators selected by map dispatch.
type GeneratorSet struct {
	cfg        ZoneFlowConfig
	generators map[zone.Zone]generator
}

// NewGeneratorSet constructs a GeneratorSet from the supplied ZoneFlowConfig.
// The lifecycle templates (quarantine, provisioning) and the OOB management
// template are pre-registered, and so is the east-west template for every
// built-in zone whose reference policy opens traffic inside the zone
// (fabric, hypervisor, control-plane, storage, backup). Transit and
// owner-defined zones receive generic matrix-driven rules only.
func NewGeneratorSet(cfg ZoneFlowConfig) *GeneratorSet {
	gs := &GeneratorSet{
		cfg:        cfg,
		generators: make(map[zone.Zone]generator, 8),
	}
	gs.generators[zone.ZoneQuarantine] = gs.quarantine
	gs.generators[zone.ZoneProvisioning] = gs.provisioning
	gs.generators[zone.ZoneManagement] = gs.management
	for _, z := range eastWestZones {
		gs.generators[z] = gs.eastWest
	}
	return gs
}

// eastWestZones are the built-in zones whose reference policy opens traffic
// between members of the zone: VTEPs on fabric, live migration on
// hypervisor, Raft and the CP APIs on control-plane, storage clients and
// targets, backup streams.
var eastWestZones = []zone.Zone{
	zone.ZoneFabric,
	zone.ZoneHypervisor,
	zone.ZoneControlPlane,
	zone.ZoneStorage,
	zone.ZoneBackup,
}

// Generate returns the complete set of OpenFlow rules for portID in zone z
// with the given VLAN ID. When z maps to a built-in generator its template
// rules are returned; user-defined zones without a built-in template return
// an empty slice (only matrix rules apply at that point, emitted separately by
// CompileMatrixRules).
// AddProvisioningBootHTTPPorts adds TCP ports to the provisioning
// template's boot-server allowances; zero and already-listed ports are
// skipped. It is not safe for concurrent use with Generate: the caller
// serialises the two (ZoneFlowManager holds its lock across both).
func (gs *GeneratorSet) AddProvisioningBootHTTPPorts(ports ...uint16) {
	for _, p := range ports {
		if p == 0 || slices.Contains(gs.cfg.Provisioning.BootHTTPPorts, p) {
			continue
		}
		gs.cfg.Provisioning.BootHTTPPorts = append(gs.cfg.Provisioning.BootHTTPPorts, p)
	}
}

// SetProvisioningBootServers replaces the addresses the provisioning
// template's boot ports are open to; nil addresses are skipped, and an empty
// list leaves the boot ports closed. It is not safe for concurrent use with
// Generate: the caller serialises the two (ZoneFlowManager holds its lock
// across both).
func (gs *GeneratorSet) SetProvisioningBootServers(ips ...net.IP) {
	servers := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		servers = append(servers, ip)
	}
	gs.cfg.Provisioning.BootServerIPs = servers
}

// ProvisioningBootServers returns a copy of the addresses the provisioning
// template's boot ports are open to. Like SetProvisioningBootServers it is
// not safe for concurrent use with Generate or the setters.
func (gs *GeneratorSet) ProvisioningBootServers() []net.IP {
	return append([]net.IP(nil), gs.cfg.Provisioning.BootServerIPs...)
}

// TemplateServers returns, per template zone, the server addresses whose
// permits commit their connections (permitAction), for
// MatrixRuleConfig.TemplateServers: the provisioning boot, DNS, ACME and
// package repository servers and the quarantine DNS server. Without a
// return conntrack zone the permits commit nothing, so it returns nil.
func (gs *GeneratorSet) TemplateServers() map[zone.Zone][]net.IP {
	if gs.cfg.ReturnCTZone == 0 {
		return nil
	}
	out := make(map[zone.Zone][]net.IP, 2)
	add := func(z zone.Zone, ips ...net.IP) {
		for _, ip := range ips {
			if ip == nil {
				continue
			}
			dup := false
			for _, have := range out[z] {
				if have.Equal(ip) {
					dup = true
					break
				}
			}
			if !dup {
				out[z] = append(out[z], ip)
			}
		}
	}
	p := gs.cfg.Provisioning
	add(zone.ZoneProvisioning, p.BootServerIPs...)
	add(zone.ZoneProvisioning, p.DNSServerIPs...)
	add(zone.ZoneProvisioning, p.ACMEServerIPs...)
	add(zone.ZoneProvisioning, p.PackageRepoIPs...)
	add(zone.ZoneQuarantine, gs.cfg.Quarantine.DNSServerIP)
	return out
}

// SetProvisioningServers replaces the ACME (TCP 443) and DNS (port 53)
// server addresses the provisioning template opens; nil addresses are
// skipped, and an empty list leaves that service closed (fail closed). It is
// not safe for concurrent use with Generate: the caller serialises the two
// (ZoneFlowManager holds its lock across both).
func (gs *GeneratorSet) SetProvisioningServers(acme, dns []net.IP) {
	keep := func(ips []net.IP) []net.IP {
		out := make([]net.IP, 0, len(ips))
		for _, ip := range ips {
			if ip != nil {
				out = append(out, ip)
			}
		}
		return out
	}
	gs.cfg.Provisioning.ACMEServerIPs = keep(acme)
	gs.cfg.Provisioning.DNSServerIPs = keep(dns)
}

func (gs *GeneratorSet) Generate(portID string, z zone.Zone, in Ingress) []FlowRule {
	gen, ok := gs.generators[z]
	if !ok || gen == nil {
		return nil
	}
	return ApplyTerminal(gen(portID, in), gs.cfg.Terminal)
}

// CompileMatrixRules derives inter-zone allow/deny OpenFlow rules from the
// compiled zone.Matrix and the network summaries in cfg. The emitted rules
// implement the default-deny inter-zone posture documented in the reference
// architecture:
//
//   - For each denied (from, to) pair where both zones have a known VLAN and
//     subnet: emit a priority=200 drop rule matching dl_vlan=<from_vlan>
//     ip,nw_dst=<to_subnet>.
//   - For each allowed (from, to) pair with a service allowlist: emit
//     priority=100 allow rules scoped to the declared service ports where the
//     existing rule vocabulary supports it.
//   - Allowed pairs with an empty service list (all services allowed) are
//     covered by the per-zone template's catch-all normal rule and do not need
//     a separate matrix rule.
//
// The management zone is OOB and never appears as a matrix destination here —
// its isolation is enforced by the management template (no routes to data zones).
//
// These rules match tagged ingress only (dl_vlan): traffic arriving on a
// trunk's tagged zones. Traffic that reaches the flow tables untagged, from
// an access port or on a trunk's native VLAN, needs the per-port variant,
// CompileMatrixRulesForPort.
func CompileMatrixRules(cfg MatrixRuleConfig) []FlowRule {
	return compileMatrix(cfg, "", func(n NetworkSummary) string {
		return Tagged(n.VLAN).Match()
	})
}

// CompileMatrixRulesForPort derives the inter-zone rules of one source zone
// for traffic that reaches the flow tables untagged on portID: an access
// port's zone, or a trunk's native zone.
//
// CompileMatrixRules keys every rule on dl_vlan=<source VLAN>, which only
// matches frames that arrive 802.1Q-tagged (a trunk's tagged zones). OVS
// applies a port's tag and native VLAN only in the NORMAL action, so the
// flow tables see an access port's frames, and a trunk's native-VLAN frames,
// without a VLAN header (see Ingress). Those frames are identified by their
// ingress port instead: the same verdicts, keyed on
// in_port=<port>,vlan_tci=0x0000/0x1fff. The rules carry in_port, so the
// per-port flow cleanup removes them with the port's template rules.
func CompileMatrixRulesForPort(cfg MatrixRuleConfig, portID string, from zone.Zone) []FlowRule {
	if portID == "" || from == "" {
		return nil
	}
	return compileMatrix(cfg, from, func(NetworkSummary) string {
		return fmt.Sprintf("in_port=%s,%s", portID, untaggedMatch)
	})
}

// compileMatrix emits the matrix rules of every source zone (or only of
// onlyFrom when it is set), each keyed on the ingress match ingress returns
// for the source zone's network.
func compileMatrix(cfg MatrixRuleConfig, onlyFrom zone.Zone, ingress func(NetworkSummary) string) []FlowRule {
	var flows []FlowRule

	for _, from := range cfg.Zones {
		if onlyFrom != "" && from.Name != onlyFrom {
			continue
		}
		fromNet, ok := cfg.NetworksByZone[from.Name]
		if !ok || fromNet.VLAN == 0 {
			continue
		}
		in := ingress(fromNet)

		for _, to := range cfg.Zones {
			if from.Name == to.Name {
				continue // intra-zone handled by per-zone template
			}

			toNet, ok := cfg.NetworksByZone[to.Name]
			if !ok {
				continue
			}

			verdict := cfg.Matrix.Allowed(from.Name, to.Name)

			// One rule per address family the destination network has a
			// prefix for (#554).
			for _, f := range families {
				toSubnet, ok := toNet.subnetFor(f)
				if !ok {
					continue
				}

				deny := FlowRule{
					Table:    0,
					Priority: prioMatrixDeny,
					Match:    fmt.Sprintf("%s,%s", in, f.ipMatch(f.toDst(toSubnet))),
					Actions:  "drop",
				}
				reverseScoped := false
				if _, ok := fromNet.subnetFor(f); ok && toNet.VLAN != 0 {
					reverseScoped = serviceScoped(f, cfg.Matrix.Allowed(to.Name, from.Name))
				}
				dst := f.ipMatch(f.toDst(toSubnet))
				if !verdict.Allowed {
					// Emit a deny rule for this (from→to) pair. When
					// the reverse pair is service-scoped it commits its
					// connections, so the denied pair is tracked too:
					// the conntrack gate, the invalid drop and the
					// established/related forwards sit above the deny,
					// and only new connections reach it (#1694).
					if reverseScoped {
						flows = append(flows, matrixCTRules(in, dst, cfg.ReturnCTZone)...)
					} else {
						// The destination's template permits requests
						// to a server in this zone and commits them:
						// track the replies from that server alone.
						for _, src := range templateServersIn(cfg, to.Name, fromNet, f) {
							flows = append(flows, matrixCTRules(in, dst+","+src, cfg.ReturnCTZone)...)
						}
					}
					flows = append(flows, deny)
					continue
				}

				// Allowed pair with a service scope: per-service permits
				// above the matrix deny, then the destination deny, so
				// only the listed services reach the destination and a
				// template catch-all below 200 forwards nothing else
				// (#1896). The destination deny is emitted only when
				// every listed service compiled to permits: a pair with
				// a service that has no port mapping keeps the
				// pre-#1896 behaviour (permits, no deny) until every
				// service has a mapping (owner ruling Q6 (c), #2488).
				// Pairs without a service scope (nil/empty Services)
				// need no additional matrix rule — the template's
				// normal action covers them.
				//
				// A service-scoped pair is tracked in conntrack: its
				// permits commit the connection, and the replies of a
				// connection the reverse pair opened pass above the deny
				// as established/related (#1694). A pair the reverse of
				// which is service-scoped commits its own traffic, so
				// the replies to it pass the reverse deny. A denied pair
				// the reverse of which is service-scoped is tracked as
				// well (above).
				scoped := serviceScoped(f, verdict)
				commit := fmt.Sprintf("ct(commit,zone=%d),normal", cfg.ReturnCTZone)
				if scoped || reverseScoped {
					flows = append(flows, matrixCTRules(in, dst, cfg.ReturnCTZone)...)
				}
				if !scoped {
					for _, svc := range verdict.Services {
						flows = append(flows, serviceFlowRules(f, in, toSubnet, svc, prioMatrixServiceAllow)...)
					}
					if reverseScoped {
						// The pair allows every service: commit it all.
						flows = append(flows, FlowRule{
							Table:    0,
							Priority: prioMatrixCommitAll,
							Match:    fmt.Sprintf("ct_state=+trk,%s,%s", in, dst),
							Actions:  commit,
						})
					}
					continue
				}
				for _, svc := range verdict.Services {
					for _, r := range serviceFlowRules(f, in, toSubnet, svc, prioMatrixServiceAllow) {
						r.Actions = commit
						flows = append(flows, r)
					}
				}
				flows = append(flows, deny)
			}
		}
	}

	return ApplyTerminal(flows, cfg.Terminal)
}

// serviceScoped reports whether compileMatrix emits a destination deny for a
// pair with verdict v on family f: the pair is allowed, names services, and
// every one of them compiles to permits (owner ruling Q6 (c)).
func serviceScoped(f family, v zone.Verdict) bool {
	if !v.Allowed || len(v.Services) == 0 {
		return false
	}
	for _, svc := range v.Services {
		if len(serviceFlowRules(f, "", "", svc, 0)) == 0 {
			return false
		}
	}
	return true
}

// templateServersIn returns the source-address matches, in family f, of the
// servers template zone to permits (MatrixRuleConfig.TemplateServers) that
// lie inside the network from, whose ingress their replies arrive on.
func templateServersIn(cfg MatrixRuleConfig, to zone.Zone, from NetworkSummary, f family) []string {
	servers := cfg.TemplateServers[to]
	if len(servers) == 0 {
		return nil
	}
	subnet, ok := from.subnetFor(f)
	if !ok {
		return nil
	}
	_, ipnet, err := net.ParseCIDR(subnet)
	if err != nil {
		return nil
	}
	src := "nw_src="
	if f.name == ipv6.name {
		src = "ipv6_src="
	}
	var out []string
	for _, ip := range servers {
		if familyOf(ip).name != f.name || !ipnet.Contains(ip) {
			continue
		}
		out = append(out, src+ip.String())
	}
	return out
}

// matrixCTRules sends a tracked pair's untracked IP traffic through
// conntrack zone ctZone and back into table 0, drops what conntrack calls
// invalid, and forwards established and related traffic above the pair's
// permits and destination deny (#1694).
func matrixCTRules(ingress, dst string, ctZone uint16) []FlowRule {
	// The established/related forwards match the reply direction only
	// (+rpl). Conntrack entries outlive a flow replacement (a port's
	// zone move, a matrix change), so an original-direction packet of
	// an established connection is checked against the pair's current
	// permits below: a connection the current placement no longer
	// permits meets the destination deny, and only its replies, which
	// cannot advance it, still pass (#2541, Codex P1).
	return []FlowRule{
		{
			Table:    0,
			Priority: prioMatrixCTGate,
			Match:    fmt.Sprintf("ct_state=-trk,%s,%s", ingress, dst),
			Actions:  fmt.Sprintf("ct(table=0,zone=%d)", ctZone),
		},
		{
			Table:    0,
			Priority: prioMatrixCTInvalid,
			Match:    fmt.Sprintf("ct_state=+inv+trk,%s,%s", ingress, dst),
			Actions:  "drop",
		},
		{
			Table:    0,
			Priority: prioMatrixCTEstRel,
			Match:    fmt.Sprintf("ct_state=+est+rpl+trk,%s,%s", ingress, dst),
			Actions:  "normal",
		},
		{
			Table:    0,
			Priority: prioMatrixCTEstRel,
			Match:    fmt.Sprintf("ct_state=+rel+rpl+trk,%s,%s", ingress, dst),
			Actions:  "normal",
		},
	}
}

// Conntrack pipeline table numbers. These mirror the overlay pipeline
// tables declared in pkg/sdn/gateway/modes (TableCTGate, TableCTVerdict,
// TableMACLearning); they are re-declared here because zoneflows sits below
// the gateway layer and must not import it.
const (
	tableCTGate    = 20 // conntrack gate: send IP traffic through ct()
	tableCTVerdict = 21 // conntrack verdict: allow/deny per ct_state + matrix
	tableAfterCT   = 30 // continue the overlay pipeline (MAC learning)
)

// Conntrack pipeline priorities for table 20 (gate) and table 21 (verdict).
const (
	prioCTGateIP  = 100 // per-zone ip → ct() gate flows
	prioCTGateND  = 200 // ICMPv6 neighbor discovery bypasses conntrack
	prioCTInvalid = 400 // drop invalid tracked connections
	prioCTEstRel  = 300 // fast-path established/related connections
	prioCTMiss    = 0   // verdict-table miss (DefaultPolicy)
)

// DefaultPolicyAllow is the MatrixRuleConfig.DefaultPolicy value that makes
// the conntrack verdict table-miss continue the pipeline instead of dropping.
const DefaultPolicyAllow = "allow"

// QuarantineCookie tags the quarantine default-drop rule. The switch takes
// only a numeric cookie, so it sits in the 0xF1BE owner family next to the
// gateway pipeline (0x0000), firewall (0x0001), NAT (0x0002), load
// balancer (0x0003), NAT64 (0x0004), overlay (0x0005, 0x0006), the ovs
// generation tests (0x0007, 0x0008) and perf (0x00FF) owners.
const QuarantineCookie = "0xF1BE000900000000"

// PortHoldCookie marks the table-0 in_port drop that holds a port while its
// per-port rules are swapped (zone move, class move). The hold is installed
// at the top priority before the per-port delete, survives that delete
// (which skips flows with this bit set) and is removed only after the new
// rules are installed; a failed rollback leaves it in place. Bit 58 is clear
// in every 0xF1BE-family cookie, including QuarantineCookie (bit 63 set), so
// a delete masked on this bit never keeps a quarantine or pipeline flow.
const PortHoldCookie = "0x0400000000000000"

// CompileStatefulMatrixRules derives the conntrack-based stateful firewall
// rule set from the compiled zone.Matrix. It emits rules for the ct
// pipeline installed by the gateway firewall service:
//
//	table 20 (gate):    per-zone "ip in VLAN" flows send traffic through
//	                    ct(table=21, zone=<ct zone of the source zone>);
//	                    non-IP traffic skips conntrack through the gateway
//	                    pipeline's table-20 miss (goto table 30).
//	table 21 (verdict): established/related tracked connections fast-path to
//	                    table 30; invalid connections drop; new connections
//	                    consult the inter-zone matrix — allowed pairs commit
//	                    the connection and continue, denied pairs drop. The
//	                    table miss applies cfg.DefaultPolicy.
//
// ctZones maps each zone name to its allocated conntrack zone ID; zones
// without an entry (or without a VLAN-backed network) are skipped, leaving
// their traffic on the non-IP bypass path. Unlike CompileMatrixRules,
// intra-zone (from == to) pairs are emitted too: once traffic is gated
// through conntrack, intra-zone connections also need a commit verdict.
//
// The rules key on dl_vlan, i.e. on tagged ingress. That is correct for the
// gateway datapath this pipeline runs on: the gateway port class is a trunk
// with no native VLAN, so every zone's traffic from the switch arrives
// tagged. Untagged ingress (an access port's zone, a native VLAN) is not
// classified here and takes the non-IP bypass of table 20.
func CompileStatefulMatrixRules(cfg MatrixRuleConfig, ctZones map[zone.Zone]uint16) []FlowRule {
	// Non-IP and unclassified traffic bypasses conntrack through the
	// gateway pipeline's table-20 miss (goto table 30). It is not emitted
	// here: every gateway service gates into table 20, so the miss belongs
	// to the pipeline that all of them share (#614).
	var flows []FlowRule

	// Per source zone: ct gate + tracked-state scaffolding.
	for _, from := range cfg.Zones {
		fromNet, ok := cfg.NetworksByZone[from.Name]
		if !ok || fromNet.VLAN == 0 {
			continue
		}
		ctZone, ok := ctZones[from.Name]
		if !ok {
			continue
		}

		// Gate: send this zone's IP traffic, both families, through its
		// conntrack zone. Neighbor discovery is not gated: ND has no
		// connection to track and a segment cannot resolve its gateway
		// without it.
		for _, f := range families {
			flows = append(flows, FlowRule{
				Table:    tableCTGate,
				Priority: prioCTGateIP,
				Match:    fmt.Sprintf("dl_vlan=%d,%s", fromNet.VLAN, f.dlType),
				Actions:  fmt.Sprintf("ct(table=%d,zone=%d)", tableCTVerdict, ctZone),
			})
		}
		for _, t := range icmpv6NDTypes {
			flows = append(flows, FlowRule{
				Table:    tableCTGate,
				Priority: prioCTGateND,
				Match:    fmt.Sprintf("dl_vlan=%d,%s", fromNet.VLAN, ipv6.ipMatch(fmt.Sprintf("nw_proto=%d,icmp_type=%d", ipv6.icmpProto, t))),
				Actions:  fmt.Sprintf("goto_table:%d", tableAfterCT),
			})
		}

		// Verdict scaffolding: invalid drops, established/related fast-path.
		flows = append(flows,
			FlowRule{
				Table:    tableCTVerdict,
				Priority: prioCTInvalid,
				Match:    fmt.Sprintf("ct_state=+inv+trk,dl_vlan=%d", fromNet.VLAN),
				Actions:  "drop",
			},
			FlowRule{
				Table:    tableCTVerdict,
				Priority: prioCTEstRel,
				Match:    fmt.Sprintf("ct_state=+est+trk,dl_vlan=%d", fromNet.VLAN),
				Actions:  fmt.Sprintf("goto_table:%d", tableAfterCT),
			},
			FlowRule{
				Table:    tableCTVerdict,
				Priority: prioCTEstRel,
				Match:    fmt.Sprintf("ct_state=+rel+trk,dl_vlan=%d", fromNet.VLAN),
				Actions:  fmt.Sprintf("goto_table:%d", tableAfterCT),
			},
		)

		// Matrix verdicts for new connections from this zone, one per
		// address family the destination network has a prefix for.
		for _, to := range cfg.Zones {
			toNet, ok := cfg.NetworksByZone[to.Name]
			if !ok {
				continue
			}
			allowed := cfg.Matrix.Allowed(from.Name, to.Name).Allowed

			for _, f := range families {
				toSubnet, ok := toNet.subnetFor(f)
				if !ok {
					continue
				}
				match := fmt.Sprintf("ct_state=+new+trk,dl_vlan=%d,%s",
					fromNet.VLAN, f.ipMatch(f.toDst(toSubnet)))

				if allowed {
					flows = append(flows, FlowRule{
						Table:    tableCTVerdict,
						Priority: prioMatrixAllow,
						Match:    match,
						Actions:  fmt.Sprintf("ct(commit,zone=%d),goto_table:%d", ctZone, tableAfterCT),
					})
					continue
				}

				flows = append(flows, FlowRule{
					Table:    tableCTVerdict,
					Priority: prioMatrixDeny,
					Match:    match,
					Actions:  "drop",
				})
			}
		}
	}

	// Verdict table miss: DefaultPolicy.
	missActions := "drop"
	if cfg.DefaultPolicy == DefaultPolicyAllow {
		missActions = fmt.Sprintf("goto_table:%d", tableAfterCT)
	}
	flows = append(flows, FlowRule{
		Table:    tableCTVerdict,
		Priority: prioCTMiss,
		Actions:  missActions,
	})

	return flows
}

// serviceFlowRules maps service names from the zone.ZonePath vocabulary to
// OpenFlow rules for one address family: destination-scoped "normal"
// permits at priority. Every service in the vocabulary has a port mapping
// (owner ruling Q6) except "backup", which returns no rules, so a pair that
// declares it keeps its allowance (no destination deny, Q6 (c)).
func serviceFlowRules(f family, ingress string, toSubnet, service string, priority int) []FlowRule {
	var flows []FlowRule

	switch service {
	case "dhcp":
		// Unicast DHCP only toward the destination zone: the permit sits
		// above the matrix denies, so an unscoped match would open the
		// server port toward every denied zone too (#1896). A client
		// without a lease sends to the all-servers broadcast (DHCPv4) or
		// multicast group (DHCPv6), which no zone subnet contains.
		client, server, bcast := portDHCPClient, portDHCPServer, "255.255.255.255"
		if f.name == ipv6.name {
			client, server, bcast = portDHCP6Client, portDHCP6Server, "ff02::1:2"
		}
		ports := fmt.Sprintf("nw_proto=17,tp_src=%d,tp_dst=%d", client, server)
		for _, dst := range []string{toSubnet, bcast} {
			flows = append(flows,
				FlowRule{
					Table:    0,
					Priority: priority,
					Match:    fmt.Sprintf("%s,%s", ingress, f.ipMatch(ports, f.toDst(dst))),
					Actions:  "normal",
				},
			)
		}
	case "dns":
		for _, p := range []uint16{portDNS, portDNSAlt1, portDNSAlt2} {
			flows = append(flows,
				FlowRule{
					Table:    0,
					Priority: priority,
					Match:    fmt.Sprintf("%s,%s", ingress, f.ipMatch("nw_proto=17", f.toDst(toSubnet), fmt.Sprintf("tp_dst=%d", p))),
					Actions:  "normal",
				},
				FlowRule{
					Table:    0,
					Priority: priority,
					Match:    fmt.Sprintf("%s,%s", ingress, f.ipMatch("nw_proto=6", f.toDst(toSubnet), fmt.Sprintf("tp_dst=%d", p))),
					Actions:  "normal",
				},
			)
		}
	case "acme":
		for _, p := range []uint16{portHTTPS, portHTTPSAlt1, portHTTPSAlt2} {
			flows = append(flows,
				FlowRule{
					Table:    0,
					Priority: priority,
					Match:    fmt.Sprintf("%s,%s", ingress, f.ipMatch("nw_proto=6", f.toDst(toSubnet), fmt.Sprintf("tp_dst=%d", p))),
					Actions:  "normal",
				},
			)
		}
	case "tftp":
		flows = append(flows,
			FlowRule{
				Table:    0,
				Priority: priority,
				Match:    fmt.Sprintf("%s,%s", ingress, f.ipMatch("nw_proto=17", f.toDst(toSubnet), fmt.Sprintf("tp_dst=%d", portTFTP))),
				Actions:  "normal",
			},
		)
	case "http":
		flows = append(flows, tcpPermits(f, ingress, toSubnet, priority,
			portHTTP, portHTTPS, portHTTPBoot, portHTTPBootAlt, portNBD)...)
	case "vxlan":
		flows = append(flows, portPermit(f, ingress, toSubnet, priority, "nw_proto=17", fmt.Sprintf("tp_dst=%d", portVXLAN)))
	case "bgp":
		flows = append(flows, tcpPermits(f, ingress, toSubnet, priority, portBGP)...)
	case "ipsec":
		for _, p := range []uint16{portIKE, portIKENATT} {
			flows = append(flows, portPermit(f, ingress, toSubnet, priority, "nw_proto=17", fmt.Sprintf("tp_dst=%d", p)))
		}
		flows = append(flows, portPermit(f, ingress, toSubnet, priority, fmt.Sprintf("nw_proto=%d", protoESP), ""))
	case "auth", "remediation":
		flows = append(flows, tcpPermits(f, ingress, toSubnet, priority, portHTTPS)...)
	case "migration":
		flows = append(flows, tcpPermits(f, ingress, toSubnet, priority, portLibvirtTLS)...)
		flows = append(flows, portPermit(f, ingress, toSubnet, priority, "nw_proto=6", "tp_dst="+migrationPortsMasked))
	case "storage":
		flows = append(flows, tcpPermits(f, ingress, toSubnet, priority, portNVMeTCP, portHTTPS)...)
	default:
		// backup is the one unmapped service (owner ruling Q6): it returns
		// no rules, so the pair keeps its allowance (Q6 (c)).
	}

	return flows
}

// portPermit is one destination-scoped "normal" permit for f; port is the
// tp_dst field, or "" for a protocol-only match (ESP).
func portPermit(f family, ingress, toSubnet string, priority int, proto, port string) FlowRule {
	extra := []string{proto, f.toDst(toSubnet)}
	if port != "" {
		extra = append(extra, port)
	}
	return FlowRule{
		Table:    0,
		Priority: priority,
		Match:    fmt.Sprintf("%s,%s", ingress, f.ipMatch(extra...)),
		Actions:  "normal",
	}
}

// tcpPermits is one destination-scoped TCP permit per port.
func tcpPermits(f family, ingress, toSubnet string, priority int, ports ...uint16) []FlowRule {
	flows := make([]FlowRule, 0, len(ports))
	for _, p := range ports {
		flows = append(flows, portPermit(f, ingress, toSubnet, priority, "nw_proto=6", fmt.Sprintf("tp_dst=%d", p)))
	}
	return flows
}

// --------------------------------------------------------------------------
// Per-zone template generators (keyed by zone.Zone via map dispatch)
// --------------------------------------------------------------------------

// quarantine implements the quarantine zone flow template.
//
// Rule set (from docs/architecture/reference-network.md):
//
//	ARP             priority=1900
//	DHCP            priority=1850
//	DNS to dns_ip   priority=1800
//	auth/remediation HTTPS to remediation_ip  priority=1700/1650
//	default drop    priority=1100
func (gs *GeneratorSet) quarantine(portID string, in Ingress) []FlowRule {
	var flows []FlowRule

	// ARP, and its IPv6 counterpart: neighbor discovery.
	flows = append(flows, FlowRule{
		Table:    0,
		Priority: prioARP,
		Match:    matchInVLAN(portID, in, "dl_type=0x0806"),
		Actions:  "normal",
	})
	flows = append(flows, neighborDiscoveryRules(portID, in, prioARP)...)

	// DHCP client→server, both families.
	for _, f := range families {
		flows = append(flows, FlowRule{
			Table:    0,
			Priority: prioDHCP,
			Match:    matchInVLAN(portID, in, f.dhcpMatch()),
			Actions:  "normal",
		})
	}

	// DNS only to the configured server; none configured opens nothing
	// (fail closed): an allow with no destination at prioDNS would outrank
	// the inter-zone denies at prioMatrixDeny.
	cfg := gs.cfg.Quarantine
	if cfg.DNSServerIP != nil {
		f := familyOf(cfg.DNSServerIP)
		flows = append(flows, FlowRule{
			Table:    0,
			Priority: prioDNS,
			Match:    matchInVLAN(portID, in, f.ipMatch("nw_proto=17", f.toDst(cfg.DNSServerIP.String()), fmt.Sprintf("tp_dst=%d", portDNS))),
			Actions:  gs.permitAction(),
		})
	}

	// Remediation servers (auth + remediation): HTTPS only by default
	remPorts := cfg.AllowedPorts
	if len(remPorts) == 0 {
		remPorts = []uint16{portHTTPS}
	}
	for _, ip := range cfg.RemediationServerIPs {
		f := familyOf(ip)
		for _, p := range remPorts {
			flows = append(flows, FlowRule{
				Table:    0,
				Priority: prioRemediation,
				Match:    matchInVLAN(portID, in, f.ipMatch("nw_proto=6", f.toDst(ip.String()), fmt.Sprintf("tp_dst=%d", p))),
				Actions:  "normal",
			})
		}
	}

	// Scanning servers
	for _, ip := range cfg.ScanningServerIPs {
		f := familyOf(ip)
		flows = append(flows, FlowRule{
			Table:    0,
			Priority: prioScanning,
			Match:    matchInVLAN(portID, in, f.ipMatch(f.toDst(ip.String()))),
			Actions:  "normal",
		})
	}

	// Notification portal (HTTP + HTTPS)
	if cfg.NotificationServerIP != nil {
		f := familyOf(cfg.NotificationServerIP)
		for _, p := range []uint16{portHTTP, portHTTPS} {
			flows = append(flows, FlowRule{
				Table:    0,
				Priority: prioNotification,
				Match:    matchInVLAN(portID, in, f.ipMatch("nw_proto=6", f.toDst(cfg.NotificationServerIP.String()), fmt.Sprintf("tp_dst=%d", p))),
				Actions:  "normal",
			})
		}
	}

	flows = append(flows, gs.returnCTRules(portID, in)...)

	// Default drop (lowest priority for quarantine)
	flows = append(flows, FlowRule{
		Table:    0,
		Priority: prioQDropDefault,
		Match:    matchInVLAN(portID, in, ""),
		Actions:  "drop",
		Cookie:   QuarantineCookie,
	})

	return flows
}

// provisioning implements the provisioning zone flow template.
//
// Rule set (from docs/architecture/reference-network.md):
//
//	ARP           priority=1900
//	DHCP          priority=1850
//	DNS           priority=1800
//	TFTP          priority=1750
//	ACME/HTTPS    priority=1700
//	package repos priority=1650
//	default drop  priority=900
func (gs *GeneratorSet) provisioning(portID string, in Ingress) []FlowRule {
	var flows []FlowRule

	// ARP, and its IPv6 counterpart: neighbor discovery.
	flows = append(flows, FlowRule{
		Table:    0,
		Priority: prioARP,
		Match:    matchInVLAN(portID, in, "dl_type=0x0806"),
		Actions:  "normal",
	})
	flows = append(flows, neighborDiscoveryRules(portID, in, prioARP)...)

	// DHCP, both families.
	for _, f := range families {
		flows = append(flows, FlowRule{
			Table:    0,
			Priority: prioDHCP,
			Match:    matchInVLAN(portID, in, f.dhcpMatch()),
			Actions:  "normal",
		})
	}

	cfg := gs.cfg.Provisioning

	// DNS, only to the configured DNS servers; none configured opens nothing.
	flows = append(flows, gs.serverRules(portID, in, prioDNS, "nw_proto=17",
		cfg.DNSServerIPs, []uint16{portDNS, portDNSAlt1, portDNSAlt2})...)
	// DNS falls back to TCP for an answer too large for UDP (RFC 7766),
	// so the same servers and ports are open on TCP too (#1694).
	flows = append(flows, gs.serverRules(portID, in, prioDNS, "nw_proto=6",
		cfg.DNSServerIPs, []uint16{portDNS, portDNSAlt1, portDNSAlt2})...)

	// TFTP (PXE boot), only to the boot servers SetProvisioningBootServers
	// set; none configured opens nothing, so the inter-zone denies hold on
	// UDP 69.
	flows = append(flows, gs.serverRules(portID, in, prioTFTP, "nw_proto=17", cfg.BootServerIPs, []uint16{portTFTP})...)

	// TFTP transfers ride port 69 too: the PXE TFTP server runs in
	// single-port mode, so no other UDP port to a boot server opens.

	// PXE boot server ports (iPXE boot script and payloads, NBD), each only
	// to a boot server in its own family. A destination-unrestricted allow
	// at this priority would outrank the matrix deny at prioMatrixDeny, so
	// the ports are open only to the boot server, and with no boot server
	// they stay closed.
	for _, p := range cfg.BootHTTPPorts {
		for _, ip := range cfg.BootServerIPs {
			f := familyOf(ip)
			flows = append(flows, FlowRule{
				Table:    0,
				Priority: prioTFTP,
				Match:    matchInVLAN(portID, in, f.ipMatch("nw_proto=6", f.toDst(ip.String()), fmt.Sprintf("tp_dst=%d", p))),
				Actions:  gs.permitAction(),
			})
		}
	}

	// ACME / HTTPS, only to the configured ACME servers; none configured
	// opens nothing.
	flows = append(flows, gs.serverRules(portID, in, prioACME, "nw_proto=6",
		cfg.ACMEServerIPs, []uint16{portHTTPS, portHTTPSAlt1, portHTTPSAlt2})...)

	// Package repos (HTTP + HTTPS), only to the configured repositories;
	// none configured opens nothing.
	flows = append(flows, gs.serverRules(portID, in, prioPackageRepo, "nw_proto=6",
		cfg.PackageRepoIPs, []uint16{portHTTP, portHTTPS})...)

	// ICMP if configured: ICMP for IPv4, ICMPv6 for IPv6.
	if cfg.AllowICMP {
		for _, f := range families {
			flows = append(flows, FlowRule{
				Table:    0,
				Priority: prioPackageRepo - 50,
				Match:    matchInVLAN(portID, in, f.ipMatch(fmt.Sprintf("nw_proto=%d", f.icmpProto))),
				Actions:  "normal",
			})
		}
	}

	flows = append(flows, gs.returnCTRules(portID, in)...)

	// Default drop
	flows = append(flows, FlowRule{
		Table:    0,
		Priority: prioDefaultDrop,
		Match:    matchInVLAN(portID, in, ""),
		Actions:  "drop",
	})

	return flows
}

// serverRules emits the "reach these servers on these ports" allowances a
// provisioning-style template uses. Each address gets rules in its own family
// only. With no server addresses configured it emits nothing: the ports stay
// closed (fail closed, like the boot ports), because a destination-unrestricted
// allow at these priorities would outrank the inter-zone denies at
// prioMatrixDeny and forward traffic to a zone the matrix denies.
func (gs *GeneratorSet) serverRules(portID string, in Ingress, priority int, proto string, servers []net.IP, ports []uint16) []FlowRule {
	if len(servers) == 0 {
		return nil
	}
	var flows []FlowRule
	for _, ip := range servers {
		f := familyOf(ip)
		for _, p := range ports {
			flows = append(flows, FlowRule{
				Table:    0,
				Priority: priority,
				Match:    matchInVLAN(portID, in, f.ipMatch(proto, f.toDst(ip.String()), fmt.Sprintf("tp_dst=%d", p))),
				Actions:  gs.permitAction(),
			})
		}
	}
	return flows
}

// permitAction is the action of a template server permit: with a return
// conntrack zone the permit commits its connection there, so its replies
// pass as established at the server's port (#2541); without one it
// forwards as before.
func (gs *GeneratorSet) permitAction() string {
	if z := gs.cfg.ReturnCTZone; z != 0 {
		return fmt.Sprintf("ct(commit,zone=%d),normal", z)
	}
	return "normal"
}

// returnCTRules are a template port's conntrack return path, emitted only
// with a return conntrack zone: an untracked IP packet recirculates through
// conntrack in that zone, an invalid one drops, and an established or
// related one in the reply direction (+rpl: the port answers a connection
// another zone opened toward it) forwards, all above the template's default
// drop. A new connection still falls to the default drop (#2541).
//
// The port's own connections (original direction, -rpl) are not let
// through by conntrack state: they pass only by a permit of the current
// template, which outranks these rules. Conntrack entries outlive a zone
// move (ApplyZoneFlows replaces flows, not the conntrack table, and every
// zone shares the one conntrack zone), so an "established" match without
// +rpl would keep a connection the earlier placement permitted, such as a
// provisioning boot or NBD session, open after a move to quarantine
// (#2541 Codex P1).
func (gs *GeneratorSet) returnCTRules(portID string, in Ingress) []FlowRule {
	z := gs.cfg.ReturnCTZone
	if z == 0 {
		return nil
	}
	var flows []FlowRule
	for _, f := range families {
		flows = append(flows,
			FlowRule{
				Table:    0,
				Priority: prioTemplateCTGate,
				Match:    matchInVLAN(portID, in, f.ipMatch("ct_state=-trk")),
				Actions:  fmt.Sprintf("ct(table=0,zone=%d)", z),
			},
			FlowRule{
				Table:    0,
				Priority: prioTemplateCTInvalid,
				Match:    matchInVLAN(portID, in, f.ipMatch("ct_state=+inv+trk")),
				Actions:  "drop",
			},
			FlowRule{
				Table:    0,
				Priority: prioTemplateCTEstRel,
				Match:    matchInVLAN(portID, in, f.ipMatch("ct_state=+est+rpl+trk")),
				Actions:  "normal",
			},
			FlowRule{
				Table:    0,
				Priority: prioTemplateCTEstRel,
				Match:    matchInVLAN(portID, in, f.ipMatch("ct_state=+rel+rpl+trk")),
				Actions:  "normal",
			},
		)
	}
	return flows
}

// eastWest implements the intra-zone template of the zones in
// eastWestZones: members of the zone reach each other. The matrix rules
// compiled by CompileMatrixRules deny the other zones' subnets above it.
//
//	priority=100  in_port=<port>,dl_vlan=<zone>,actions=normal
func (gs *GeneratorSet) eastWest(portID string, in Ingress) []FlowRule {
	return []FlowRule{
		{
			Table:    0,
			Priority: prioEastWest,
			Match:    matchInVLAN(portID, in, ""),
			Actions:  "normal",
		},
	}
}

// management implements the management zone flow template.
//
// Management is OOB (BMCs only) and must never route to any data zone. The
// template forwards on the management VLAN itself; the matrix rules drop
// every other zone's subnet above it.
func (gs *GeneratorSet) management(portID string, in Ingress) []FlowRule {
	return []FlowRule{
		{
			Table:    0,
			Priority: 100,
			Match:    matchInVLAN(portID, in, ""),
			Actions:  "normal",
		},
	}
}

// --------------------------------------------------------------------------
// Match string helpers
// --------------------------------------------------------------------------

// matchInVLAN builds an OpenFlow match string scoped to portID and to the
// way the zone's frames arrive on it (see Ingress). When extra is non-empty
// it is appended, comma-separated.
func matchInVLAN(portID string, in Ingress, extra string) string {
	parts := []string{
		fmt.Sprintf("in_port=%s", portID),
		in.Match(),
	}
	if extra != "" {
		parts = append(parts, extra)
	}
	return strings.Join(parts, ",")
}

// --------------------------------------------------------------------------
// Address families
// --------------------------------------------------------------------------

// family names one IP address family in OVS match syntax. Every rule that
// matches on an IP header is compiled once per family (#554): the IPv4
// rule and its IPv6 twin differ only in these fields, so a policy that is
// address-family-neutral cannot be enforced for one family and skipped for
// the other.
type family struct {
	// name is the family's short name, used in test output.
	name string
	// dlType is the EtherType match: dl_type=0x0800 or dl_type=0x86dd.
	dlType string
	// dst is the destination address field: nw_dst or ipv6_dst.
	dst string
	// icmpProto is the IP protocol number carrying the family's ICMP.
	icmpProto uint8
}

var (
	ipv4 = family{name: "ipv4", dlType: "dl_type=0x0800", dst: "nw_dst", icmpProto: 1}
	ipv6 = family{name: "ipv6", dlType: "dl_type=0x86dd", dst: "ipv6_dst", icmpProto: 58}
)

// families is the compile order: IPv4 first, then its IPv6 twin.
var families = []family{ipv4, ipv6}

// familyOf reports the family an address belongs to.
func familyOf(ip net.IP) family {
	if ip.To4() != nil {
		return ipv4
	}
	return ipv6
}

// familyOfPrefix reports the family a CIDR string belongs to; an
// unparseable string is treated as IPv4 so a legacy caller's rule is
// emitted unchanged rather than silently dropped.
func familyOfPrefix(cidr string) family {
	if strings.Contains(cidr, ":") {
		return ipv6
	}
	return ipv4
}

// subnetFor returns the summary's subnet for the family and whether it has
// one.
func (n NetworkSummary) subnetFor(f family) (string, bool) {
	if f.name == ipv6.name {
		return n.Subnet6, n.Subnet6 != ""
	}
	return n.Subnet, n.Subnet != ""
}

// ipMatch renders "dl_type=…" followed by the optional extra match fields.
func (f family) ipMatch(extra ...string) string {
	parts := append([]string{f.dlType}, extra...)
	return strings.Join(parts, ",")
}

// toDst renders the family's destination-address match for cidr.
func (f family) toDst(cidr string) string {
	return f.dst + "=" + cidr
}

// dhcpMatch renders the family's DHCP client→server exchange.
func (f family) dhcpMatch() string {
	if f.name == ipv6.name {
		return f.ipMatch(fmt.Sprintf("nw_proto=17,tp_src=%d,tp_dst=%d", portDHCP6Client, portDHCP6Server))
	}
	return f.ipMatch(fmt.Sprintf("nw_proto=17,tp_src=%d,tp_dst=%d", portDHCPClient, portDHCPServer))
}

// icmpv6NDTypes are the ICMPv6 Neighbor Discovery messages (RFC 4861) an
// IPv6 segment cannot function without: router solicitation and
// advertisement, neighbor solicitation and advertisement, redirect. They
// are permitted wherever ARP is.
var icmpv6NDTypes = []uint8{133, 134, 135, 136, 137}

// neighborDiscoveryRules returns the ICMPv6 ND allowances that pair with an
// ARP allowance on a port.
func neighborDiscoveryRules(portID string, in Ingress, priority int) []FlowRule {
	flows := make([]FlowRule, 0, len(icmpv6NDTypes))
	for _, t := range icmpv6NDTypes {
		flows = append(flows, FlowRule{
			Table:    0,
			Priority: priority,
			Match:    matchInVLAN(portID, in, ipv6.ipMatch(fmt.Sprintf("nw_proto=%d,icmp_type=%d", ipv6.icmpProto, t))),
			Actions:  "normal",
		})
	}
	return flows
}
