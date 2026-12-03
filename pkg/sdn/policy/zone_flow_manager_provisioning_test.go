package policy

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/netplan"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy/zoneflows"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
)

// provisioningPermit returns the highest-priority forwarding rule ("normal",
// or "ct(commit),normal" for a permit that commits its connection) whose match
// carries every fragment, or false.
func provisioningPermit(rules []zoneflows.FlowRule, fragments ...string) (zoneflows.FlowRule, bool) {
	var best zoneflows.FlowRule
	found := false
	for _, r := range rules {
		if r.Actions != "normal" && r.Actions != "ct(commit),normal" {
			continue
		}
		ok := true
		for _, f := range fragments {
			if !strings.Contains(r.Match, f) {
				ok = false
				break
			}
		}
		if ok && (!found || r.Priority > best.Priority) {
			best, found = r, true
		}
	}
	return best, found
}

// maxDropPriority is the highest priority of the installed drop rules.
func maxDropPriority(rules []zoneflows.FlowRule) int {
	max := -1
	for _, r := range rules {
		// The zone-move guard is removed once the move completes.
		if r.Cookie == ZoneMoveCookie {
			continue
		}
		if r.Actions == "drop" && r.Priority > max {
			max = r.Priority
		}
	}
	return max
}

// With the PXE backend disabled nothing calls AllowProvisioningBootPorts or
// AllowProvisioningServers; a provisioning port must still reach DNS (the
// per-VRF host services and the zone's own address) and ACME (the zone's
// own address) above the provisioning default drop.
func TestZoneFlowManager_ProvisioningServersWithoutPXE(t *testing.T) {
	ctrl, m := newPartialInstallZFM(t)
	require.NoError(t, m.ApplyZoneFlows(context.Background(), "tap0", zone.ZoneProvisioning))

	z, ok := m.plan.Zone(zone.ZoneProvisioning)
	require.True(t, ok)
	require.True(t, z.Gateway.IsValid())
	gw := net.IP(z.Gateway.AsSlice()).String()
	drop := maxDropPriority(ctrl.live)
	require.GreaterOrEqual(t, drop, 0, "the provisioning template installs its default drop")

	for _, tc := range []struct {
		name  string
		match []string
	}{
		{"dns to host services", []string{"nw_dst=" + netplan.HostServices4.String(), "tp_dst=53"}},
		{"dns to zone gateway", []string{"nw_dst=" + gw, "tp_dst=53"}},
		{"acme to zone gateway", []string{"nw_proto=6", "nw_dst=" + gw, "tp_dst=443"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, ok := provisioningPermit(ctrl.live, tc.match...)
			require.True(t, ok, "no permit matching %v in %d rules", tc.match, len(ctrl.live))
			require.Greater(t, r.Priority, drop, "the permit outranks every drop: %s", r.Match)
		})
	}
}

// TestZoneFlowManager_ProvisioningBootPortsWithoutPXE pins #2590 review item
// 7: with the local PXE backend off, a provisioning port still reaches the
// default boot ports (iPXE HTTP 8080, device script 8081, NBD 10809) on the
// provisioning zone's own addresses, and they outrank the template's drop.
func TestZoneFlowManager_ProvisioningBootPortsWithoutPXE(t *testing.T) {
	ctrl, m := newPartialInstallZFM(t)
	require.NoError(t, m.ApplyZoneFlows(context.Background(), "tap0", zone.ZoneProvisioning))

	z, ok := m.plan.Zone(zone.ZoneProvisioning)
	require.True(t, ok)
	gw := net.IP(z.Gateway.AsSlice()).String()
	drop := maxDropPriority(ctrl.live)
	for _, port := range []string{"8080", "8081", "10809"} {
		t.Run(port, func(t *testing.T) {
			match := []string{"nw_proto=6", "nw_dst=" + gw, "tp_dst=" + port}
			r, ok := provisioningPermit(ctrl.live, match...)
			require.True(t, ok, "no permit matching %v in %d rules", match, len(ctrl.live))
			require.Greater(t, r.Priority, drop, "the permit outranks every drop: %s", r.Match)
		})
	}
}

// The daemon's PXE wiring with no pxe.dns-servers keeps the default DNS
// destinations instead of closing provisioning DNS.
func TestZoneFlowManager_AllowProvisioningServersEmptyDNSKeepsDefault(t *testing.T) {
	ctrl, m := newPartialInstallZFM(t)
	m.AllowProvisioningBootPorts("", 8080)
	m.AllowProvisioningServers(nil, nil)
	require.NoError(t, m.ApplyZoneFlows(context.Background(), "tap0", zone.ZoneProvisioning))

	_, ok := provisioningPermit(ctrl.live, "nw_dst="+netplan.HostServices4.String(), "tp_dst=53")
	require.True(t, ok, "provisioning DNS stays open to the host services")

	dns := net.ParseIP("192.0.2.53")
	m.AllowProvisioningServers(nil, []net.IP{dns})
	require.NoError(t, m.ApplyZoneFlows(context.Background(), "tap0", zone.ZoneQuarantine))
	require.NoError(t, m.ApplyZoneFlows(context.Background(), "tap0", zone.ZoneProvisioning))
	_, ok = provisioningPermit(ctrl.live, fmt.Sprintf("nw_dst=%s", dns), "tp_dst=53")
	require.True(t, ok, "configured DNS servers replace the default")
	_, ok = provisioningPermit(ctrl.live, "nw_dst="+netplan.HostServices4.String(), "tp_dst=53")
	require.False(t, ok, "configured DNS servers replace the default")
}

// On a dual-stack provisioning subnet the default DNS and ACME destinations
// are the subnet's IPv6 gateway (its first host), never the network address.
func TestZoneFlowManager_DefaultServersUseIPv6Gateway(t *testing.T) {
	plan, err := netplan.New(netplan.Environment{ID: 4, ULA: netip.MustParsePrefix("fd12:3456:789a::/48")}, zone.Defaults())
	require.NoError(t, err)
	ctrl, m := newPartialInstallZFMWith(t, ZoneFlowManagerConfig{Plan: plan})
	require.NoError(t, m.ApplyZoneFlows(context.Background(), "tap0", zone.ZoneProvisioning))

	z, ok := m.plan.Zone(zone.ZoneProvisioning)
	require.True(t, ok)
	require.True(t, z.Subnet6.IsValid(), "the ULA plan gives provisioning an IPv6 subnet")
	gw6, err := netplan.Gateway(z.Subnet6)
	require.NoError(t, err)
	drop := maxDropPriority(ctrl.live)
	require.GreaterOrEqual(t, drop, 0, "the provisioning template installs its default drop")

	for _, tc := range []struct {
		name  string
		match []string
	}{
		{"dns to the IPv6 gateway", []string{"ipv6_dst=" + gw6.String() + ",", "tp_dst=53"}},
		{"acme to the IPv6 gateway", []string{"nw_proto=6", "ipv6_dst=" + gw6.String() + ",", "tp_dst=443"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, ok := provisioningPermit(ctrl.live, tc.match...)
			require.True(t, ok, "no permit matching %v in %d rules", tc.match, len(ctrl.live))
			require.Greater(t, r.Priority, drop, "the permit outranks every drop: %s", r.Match)
		})
	}
	base := "ipv6_dst=" + z.Subnet6.Addr().String() + ","
	for _, r := range ctrl.live {
		require.NotContains(t, r.Match, base, "the subnet's network address is no server")
	}
}
