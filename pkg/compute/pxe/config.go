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

package pxe

import (
	"fmt"
	"net"
	"os"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/ipxe"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/netplan"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
)

const (
	// DefaultMaxRetries is the default number of retry attempts.
	DefaultMaxRetries = 3

	// DefaultInstallTimeout is the default timeout for OS installation.
	//
	// Deprecated: nothing in the PXE service reads InstallTimeout; it is
	// kept so existing Go callers keep compiling.
	DefaultInstallTimeout = 30 * time.Minute

	// DefaultEnrollmentTimeout is the default timeout for device enrollment.
	//
	// Deprecated: nothing in the PXE service reads EnrollmentTimeout.
	DefaultEnrollmentTimeout = 5 * time.Minute

	// DefaultISORef is the default ISO registry reference.
	//
	// Deprecated: nothing in the PXE service reads DefaultISORef.
	DefaultISORef = "iso/platform:latest"

	// DefaultUpstreamFirmwareURL is the default URL for upstream iPXE firmware.
	DefaultUpstreamFirmwareURL = "https://boot.ipxe.org/ipxe.efi"

	// FirmwareSourceUpstream indicates firmware is fetched from upstream.
	FirmwareSourceUpstream = "upstream"

	// FirmwareSourceCustom indicates firmware is loaded from a custom path.
	FirmwareSourceCustom = "custom"

	// FirmwareSourceEmbedded indicates firmware is embedded in the binary.
	FirmwareSourceEmbedded = "embedded"

	// MinVLANID is the minimum valid VLAN ID per IEEE 802.1Q.
	MinVLANID uint16 = 1

	// MaxVLANID is the maximum valid VLAN ID per IEEE 802.1Q.
	MaxVLANID uint16 = netplan.MaxVLAN
)

// ServiceConfig holds all configuration for the PXE provisioning service.
type ServiceConfig struct {
	// IPXEConfig is the underlying iPXE server configuration.
	IPXEConfig *ipxe.ServerConfig

	// BridgeName is the OVS bridge name for VLAN management.
	BridgeName string

	// QuarantineVLAN is the VLAN ID of the quarantine zone, from the
	// network plan (NewServiceConfig).
	QuarantineVLAN uint16

	// ProvisioningVLAN is the VLAN ID of the provisioning zone, from the
	// network plan (NewServiceConfig).
	ProvisioningVLAN uint16

	// Firmware contains UEFI firmware verification configuration.
	Firmware *FirmwareConfig

	// RegistryAddr is the ISO registry endpoint address.
	//
	// Deprecated: nothing in the PXE service reads it, and platformd's
	// pxe: section has no key for it. Kept for existing Go callers.
	RegistryAddr string

	// DefaultISORef is the default ISO registry reference.
	//
	// Deprecated: nothing in the PXE service reads it, and platformd's
	// pxe: section has no key for it. Kept for existing Go callers.
	DefaultISORef string

	// ACMEServerIPs are the IP addresses of ACME servers accessible during provisioning.
	ACMEServerIPs []net.IP

	// DNSServerIPs are the IP addresses of DNS servers accessible during provisioning.
	DNSServerIPs []net.IP

	// MaxRetries is the maximum number of retry attempts (default: 3).
	MaxRetries int

	// InstallTimeout is the timeout for OS installation.
	//
	// Deprecated: nothing in the PXE service reads it, and platformd's
	// pxe: section has no key for it. Kept for existing Go callers.
	InstallTimeout time.Duration

	// EnrollmentTimeout is the timeout for device enrollment.
	//
	// Deprecated: nothing in the PXE service reads it, and platformd's
	// pxe: section has no key for it. Kept for existing Go callers.
	EnrollmentTimeout time.Duration

	// EnableAutoQuarantine enables automatic quarantine on security events (default: true).
	EnableAutoQuarantine bool

	// WebhookEnabled mounts the install-completion webhook,
	// POST /api/v1/pxe/webhook/complete (default: false). When false the
	// route is not served at all. When true it admits only reports signed
	// with WebhookSecret.
	WebhookEnabled bool

	// WebhookSecret authenticates install-completion webhooks (#240). Each
	// report carries X-PXE-Webhook-Signature: "sha256=" and the hex
	// HMAC-SHA256 of the raw request body under this secret; a missing or
	// wrong signature answers 401 (pkg/webservice/v1/rest/pxe/webhook_auth.go).
	//
	// The HMAC proves the sender holds the secret. It does not bind a report
	// to one machine, and a captured report can be replayed; what a node
	// presents beyond a shared secret is #238.
	WebhookSecret string
}

// FirmwareConfig holds configuration for UEFI firmware verification.
type FirmwareConfig struct {
	// Source specifies the firmware source: "upstream", "custom", or "embedded".
	Source string

	// UpstreamURL is the URL for fetching upstream firmware (default: "https://boot.ipxe.org/ipxe.efi").
	UpstreamURL string

	// ExpectedDigest is the expected SHA256 digest of verified firmware (required for upstream source).
	ExpectedDigest string

	// CustomPath is the filesystem path for custom firmware (required for custom source).
	CustomPath string

	// RequireSecureBoot indicates whether UEFI Secure Boot is required (default: true).
	RequireSecureBoot bool
}

// NewServiceConfig returns a ServiceConfig with sensible defaults and the
// quarantine and provisioning VLANs of the network plan. There is no VLAN
// default: a nil plan is ErrNetworkPlanRequired.
func NewServiceConfig(plan *netplan.Plan) (*ServiceConfig, error) {
	if plan == nil {
		return nil, ErrNetworkPlanRequired{}
	}
	quarantine, err := plan.MustZone(zone.ZoneQuarantine)
	if err != nil {
		return nil, &WrappedError{Msg: "quarantine zone", Err: err}
	}
	provisioning, err := plan.MustZone(zone.ZoneProvisioning)
	if err != nil {
		return nil, &WrappedError{Msg: "provisioning zone", Err: err}
	}
	// DHCPServerIP stays empty: the plan's provisioning gateway is the
	// router (VRRP) address, which the PXE host need not own, so the
	// server advertises the address it is configured with or detects
	// (ipxe.ServerConfig.GetServerIP), and the provisioning allowlist
	// opens that same address (#2541 Codex P1).
	return &ServiceConfig{
		IPXEConfig:           ipxe.DefaultServerConfig(),
		BridgeName:           "",
		QuarantineVLAN:       quarantine.VLAN,
		ProvisioningVLAN:     provisioning.VLAN,
		Firmware:             DefaultFirmwareConfig(),
		DefaultISORef:        DefaultISORef,
		InstallTimeout:       DefaultInstallTimeout,
		EnrollmentTimeout:    DefaultEnrollmentTimeout,
		ACMEServerIPs:        nil,
		DNSServerIPs:         nil,
		MaxRetries:           DefaultMaxRetries,
		EnableAutoQuarantine: true,
		WebhookEnabled:       false,
		WebhookSecret:        "",
	}, nil
}

// DaemonConfig is the daemon's optional `pxe:` section (#1694). It is off
// by default: with no section, or with enabled: false, the daemon builds no
// PXE backend and every PXE RPC answers SERVICE_NOT_CONFIGURED. Fields left
// at their zero value keep the NewServiceConfig defaults.
type DaemonConfig struct {
	// Enabled turns the PXE backend on.
	Enabled bool `yaml:"enabled" json:"enabled" mapstructure:"enabled"`

	// BridgeName is the OVS bridge for VLAN management (required when enabled).
	BridgeName string `yaml:"bridge-name,omitempty" json:"bridge-name,omitempty" mapstructure:"bridge-name"`

	// MaxRetries is the maximum number of retry attempts. An absent key
	// keeps DefaultMaxRetries; an explicit 0 permits no retry.
	MaxRetries *int `yaml:"max-retries,omitempty" json:"max-retries,omitempty" mapstructure:"max-retries"`

	// WebhookEnabled mounts the install-completion webhook; it needs WebhookSecret.
	WebhookEnabled bool `yaml:"webhook-enabled,omitempty" json:"webhook-enabled,omitempty" mapstructure:"webhook-enabled"`

	// WebhookSecret is the HMAC key for install-completion webhooks.
	WebhookSecret string `yaml:"webhook-secret,omitempty" json:"webhook-secret,omitempty" mapstructure:"webhook-secret"`

	// BindHost is the iPXE server bind address.
	BindHost string `yaml:"bind-host,omitempty" json:"bind-host,omitempty" mapstructure:"bind-host"`

	// HTTPPort is the iPXE HTTP server port; zero keeps ipxe.DefaultHTTPPort.
	HTTPPort int `yaml:"http-port,omitempty" json:"http-port,omitempty" mapstructure:"http-port"`

	// LocalFilesDir is the iPXE server's local files directory.
	LocalFilesDir string `yaml:"local-files-dir,omitempty" json:"local-files-dir,omitempty" mapstructure:"local-files-dir"`

	// InstallsDir is the iPXE server's installs directory.
	InstallsDir string `yaml:"installs-dir,omitempty" json:"installs-dir,omitempty" mapstructure:"installs-dir"`

	// StateFile is where the backend keeps each device's provisioning
	// state and IDevID binding across restarts; empty keeps
	// DefaultStateFile. It must not be under a directory the iPXE server
	// serves.
	StateFile string `yaml:"state-file,omitempty" json:"state-file,omitempty" mapstructure:"state-file"`

	// FirmwareDir is the iPXE server's firmware directory.
	FirmwareDir string `yaml:"firmware-dir,omitempty" json:"firmware-dir,omitempty" mapstructure:"firmware-dir"`

	// FirmwareOffline serves firmware from FirmwareDir without fetching it.
	FirmwareOffline bool `yaml:"firmware-offline,omitempty" json:"firmware-offline,omitempty" mapstructure:"firmware-offline"`

	// ProxyAllowedHosts are the repository hosts the listener's /proxy/
	// may fetch from beyond the boot-entry asset URLs (for example the CDN
	// a kernel URL redirects to). Empty allows only the boot-entry URLs.
	ProxyAllowedHosts []string `yaml:"proxy-allowed-hosts,omitempty" json:"proxy-allowed-hosts,omitempty" mapstructure:"proxy-allowed-hosts"`

	// BootEntries are the iPXE boot menu entries.
	BootEntries []ipxe.BootEntry `yaml:"boot-entries,omitempty" json:"boot-entries,omitempty" mapstructure:"boot-entries"`

	// ACMEServers are the ACME server addresses a provisioning device may
	// reach on TCP 443. Empty means the boot server addresses.
	ACMEServers []string `yaml:"acme-servers,omitempty" json:"acme-servers,omitempty" mapstructure:"acme-servers"`

	// DNSServers are the DNS resolver addresses a provisioning device may
	// reach on port 53. Empty keeps provisioning DNS closed.
	DNSServers []string `yaml:"dns-servers,omitempty" json:"dns-servers,omitempty" mapstructure:"dns-servers"`
}

// parseServerIPs parses a pxe: section address list, naming the key in the
// error for the first entry that is not an IP address.
func parseServerIPs(field string, values []string) ([]net.IP, error) {
	if len(values) == 0 {
		return nil, nil
	}
	ips := make([]net.IP, 0, len(values))
	for _, v := range values {
		ip := net.ParseIP(v)
		if ip == nil {
			return nil, ErrInvalidConfiguration{Field: field, Reason: "not an IP address: " + v}
		}
		ips = append(ips, ip)
	}
	return ips, nil
}

// Webhook returns whether the install-completion webhook is served and the
// HMAC key it verifies reports with. It is served only when the section and
// its webhook are both enabled; a nil section serves nothing (#1694).
func (c *DaemonConfig) Webhook() (enabled bool, secret string) {
	if c == nil || !c.Enabled || !c.WebhookEnabled {
		return false, ""
	}
	return true, c.WebhookSecret
}

// ToServiceConfig builds the PXE ServiceConfig for an enabled section. A nil
// or disabled section returns nil and no error: no backend is built. An
// enabled section starts from NewServiceConfig(plan), takes the fields it
// sets, and returns Validate's typed error unchanged when it is invalid.
func (d *DaemonConfig) ToServiceConfig(plan *netplan.Plan) (*ServiceConfig, error) {
	if d == nil || !d.Enabled {
		return nil, nil
	}
	cfg, err := NewServiceConfig(plan)
	if err != nil {
		return nil, err
	}
	cfg.BridgeName = d.BridgeName
	if d.MaxRetries != nil {
		cfg.MaxRetries = *d.MaxRetries
	}
	cfg.WebhookEnabled = d.WebhookEnabled
	cfg.WebhookSecret = d.WebhookSecret
	if cfg.IPXEConfig == nil {
		cfg.IPXEConfig = ipxe.DefaultServerConfig()
	}
	// platformd's listener is reached by booting machines on the
	// provisioning segment: no bootstrap-only routes, and /proxy/ fetches
	// only the configured boot assets and the named repository hosts.
	cfg.IPXEConfig.DeviceFacing = true
	cfg.IPXEConfig.UnauthenticatedConfigWrites = false
	cfg.IPXEConfig.ProxyAllowedHosts = append([]string(nil), d.ProxyAllowedHosts...)
	if d.BindHost != "" {
		cfg.IPXEConfig.BindHost = d.BindHost
	}
	if d.HTTPPort != 0 {
		if d.HTTPPort < 0 || d.HTTPPort > 65535 {
			return nil, &SentinelCauseError{Sentinel: ErrInvalidConfig, Cause: &MessageError{Msg: fmt.Sprintf("http-port must be between 1 and 65535, got %d", d.HTTPPort)}}
		}
		if d.HTTPPort > 65534 {
			return nil, &SentinelCauseError{Sentinel: ErrInvalidConfig, Cause: &MessageError{Msg: "http-port must be between 1 and 65534: the device-script server listens on http-port+1"}}
		}
		cfg.IPXEConfig.HTTPPort = d.HTTPPort
	}
	if d.LocalFilesDir != "" {
		cfg.IPXEConfig.LocalFilesDir = d.LocalFilesDir
	}
	if d.InstallsDir != "" {
		cfg.IPXEConfig.InstallsDir = d.InstallsDir
	}
	if d.FirmwareDir != "" {
		cfg.IPXEConfig.FirmwareDir = d.FirmwareDir
	}
	if d.FirmwareOffline {
		cfg.IPXEConfig.FirmwareOffline = true
	}
	if len(d.BootEntries) > 0 {
		cfg.IPXEConfig.BootEntries = d.BootEntries
	}
	if cfg.ACMEServerIPs, err = parseServerIPs("pxe.acme-servers", d.ACMEServers); err != nil {
		return nil, err
	}
	if cfg.DNSServerIPs, err = parseServerIPs("pxe.dns-servers", d.DNSServers); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// DefaultFirmwareConfig returns a FirmwareConfig with sensible defaults.
func DefaultFirmwareConfig() *FirmwareConfig {
	return &FirmwareConfig{
		Source:            FirmwareSourceEmbedded,
		UpstreamURL:       DefaultUpstreamFirmwareURL,
		ExpectedDigest:    "",
		CustomPath:        "",
		RequireSecureBoot: true,
	}
}

// Validate validates the ServiceConfig and returns an error if invalid.
func (c *ServiceConfig) Validate() error {
	// IPXEConfig must be set
	if c.IPXEConfig == nil {
		return &SentinelCauseError{Sentinel: ErrInvalidConfig, Cause: &MessageError{Msg: "IPXEConfig is required"}}
	}

	// BridgeName must not be empty
	if c.BridgeName == "" {
		return &SentinelCauseError{Sentinel: ErrInvalidConfig, Cause: &MessageError{Msg: "BridgeName is required"}}
	}

	// Validate VLAN IDs are in valid range (1-4094)
	if c.QuarantineVLAN < MinVLANID || c.QuarantineVLAN > MaxVLANID {
		return &SentinelCauseError{Sentinel: ErrInvalidVLAN, Cause: &MessageError{Msg: fmt.Sprintf("QuarantineVLAN must be between %d and %d, got %d", MinVLANID, MaxVLANID, c.QuarantineVLAN)}}
	}

	if c.ProvisioningVLAN < MinVLANID || c.ProvisioningVLAN > MaxVLANID {
		return &SentinelCauseError{Sentinel: ErrInvalidVLAN, Cause: &MessageError{Msg: fmt.Sprintf("ProvisioningVLAN must be between %d and %d, got %d", MinVLANID, MaxVLANID, c.ProvisioningVLAN)}}
	}

	// QuarantineVLAN must not equal ProvisioningVLAN
	if c.QuarantineVLAN == c.ProvisioningVLAN {
		return &SentinelCauseError{Sentinel: ErrInvalidVLAN, Cause: &MessageError{Msg: "QuarantineVLAN and ProvisioningVLAN must be different"}}
	}

	// Validate firmware config if present
	if c.Firmware != nil {
		if err := c.Firmware.Validate(); err != nil {
			return &WrappedError{Msg: "firmware config", Err: err}
		}
	}

	// Validate MaxRetries is non-negative
	if c.MaxRetries < 0 {
		return &SentinelCauseError{Sentinel: ErrInvalidConfig, Cause: &MessageError{Msg: "MaxRetries must be non-negative"}}
	}

	// Require WebhookSecret when webhooks are enabled: it is the HMAC key
	// every report is verified with, and an enabled webhook without one
	// refuses every report.
	if c.WebhookEnabled && c.WebhookSecret == "" {
		return &SentinelCauseError{Sentinel: ErrInvalidConfig, Cause: &MessageError{
			Msg: "WebhookSecret is required when WebhookEnabled is true: it is the " +
				"HMAC-SHA256 key every install-completion report is signed with"}}
	}

	return nil
}

// Validate validates the FirmwareConfig and returns an error if invalid.
func (f *FirmwareConfig) Validate() error {
	switch f.Source {
	case FirmwareSourceUpstream:
		// ExpectedDigest is required for upstream source
		if f.ExpectedDigest == "" {
			return &SentinelCauseError{Sentinel: ErrInvalidFirmwareConfig, Cause: &MessageError{Msg: "ExpectedDigest is required for upstream firmware source"}}
		}

		// UpstreamURL should be set (defaults to DefaultUpstreamFirmwareURL)
		if f.UpstreamURL == "" {
			return &SentinelCauseError{Sentinel: ErrInvalidFirmwareConfig, Cause: &MessageError{Msg: "UpstreamURL is required for upstream firmware source"}}
		}

	case FirmwareSourceCustom:
		// CustomPath must exist for custom source
		if f.CustomPath == "" {
			return &SentinelCauseError{Sentinel: ErrInvalidFirmwareConfig, Cause: &MessageError{Msg: "CustomPath is required for custom firmware source"}}
		}

		// Verify the custom path exists
		if _, err := os.Stat(f.CustomPath); os.IsNotExist(err) {
			return &SentinelCauseError{Sentinel: ErrFirmwareNotFound, Cause: &MessageError{Msg: fmt.Sprintf("CustomPath does not exist: %s", f.CustomPath)}}
		}

	case FirmwareSourceEmbedded:
		// No additional validation required for embedded source

	case "":
		return &SentinelCauseError{Sentinel: ErrInvalidFirmwareConfig, Cause: &MessageError{Msg: "Source is required"}}

	default:
		return &SentinelCauseError{Sentinel: ErrInvalidFirmwareConfig, Cause: &MessageError{Msg: fmt.Sprintf("unknown firmware source: %s", f.Source)}}
	}

	return nil
}
