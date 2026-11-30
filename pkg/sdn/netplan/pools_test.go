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

package netplan_test

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/netplan"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
)

// TestRanges pins the split of the IPAM /17 and checks the ranges tile
// inside it without overlapping.
func TestRanges(t *testing.T) {
	p := referencePlan(t)
	want := map[netplan.RangeKind]string{
		netplan.RangeTunnelP2P:     "10.4.128.0/22",
		netplan.RangeLoopbacks:     "10.4.132.0/22",
		netplan.RangeServiceVIPs:   "10.4.136.0/21",
		netplan.RangePlatformHosts: "10.4.144.0/20",
		netplan.RangeTenantDefault: "10.4.192.0/18",
	}
	ipam := p.IPAMPool()
	kinds := netplan.RangeKinds()
	require.Len(t, kinds, len(want))
	for i, k := range kinds {
		r, ok := p.Range(k)
		require.True(t, ok)
		assert.Equal(t, want[k], r.String(), "range %s", k)
		assert.True(t, ipam.Contains(r.Addr()) && ipam.Contains(r.Addr().Next()), "range %s inside %s", k, ipam)
		for _, other := range kinds[i+1:] {
			o, _ := p.Range(other)
			assert.False(t, r.Overlaps(o), "%s overlaps %s", k, other)
		}
	}
	_, ok := p.Range("nowhere")
	assert.False(t, ok)
}

// TestZonePool derives a zone's pool: gateway .1 reserved, DHCP .50-.254.
func TestZonePool(t *testing.T) {
	p := referencePlan(t)
	pool, ok := p.ZonePool(zone.ZoneProvisioning)
	require.True(t, ok)
	assert.Equal(t, "provisioning", pool.Name)
	assert.Equal(t, zone.ZoneProvisioning, pool.Zone)
	assert.Empty(t, pool.Range)
	assert.Equal(t, "192.0.2.0/24", pool.Prefix.String())
	assert.Equal(t, "192.0.2.1", pool.Gateway.String())
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}, pool.Reserved)
	require.True(t, pool.HasDynamicRange())
	assert.Equal(t, "192.0.2.50", pool.RangeStart.String())
	assert.Equal(t, "192.0.2.254", pool.RangeEnd.String())

	_, ok = p.ZonePool("lab")
	assert.False(t, ok)
}

// TestZonePool_WiderAndNarrowerSubnets covers a /22 fabric (DHCP to the
// end of the /22) and the smallest accepted zone, a /26 (DHCP .50-.62), and
// refuses a /27: it could not hold the static host bands and a DHCP range,
// so dynamic allocation would hand out static addresses.
func TestZonePool_WiderAndNarrowerSubnets(t *testing.T) {
	env := netplan.Environment{ID: 4, Overrides: []netplan.Override{
		{Zone: zone.ZoneFabric, Subnet: netip.MustParsePrefix("10.4.100.0/22")},
		{Zone: zone.ZoneBackup, Subnet: netip.MustParsePrefix("10.4.8.0/26")},
	}}
	p, err := netplan.New(env, zone.Defaults())
	require.NoError(t, err)

	fabric, _ := p.ZonePool(zone.ZoneFabric)
	assert.Equal(t, "10.4.100.50", fabric.RangeStart.String())
	assert.Equal(t, "10.4.103.254", fabric.RangeEnd.String())

	backup, _ := p.ZonePool(zone.ZoneBackup)
	require.True(t, backup.HasDynamicRange())
	assert.Equal(t, "10.4.8.50", backup.RangeStart.String())
	assert.Equal(t, "10.4.8.62", backup.RangeEnd.String())

	_, err = netplan.New(netplan.Environment{ID: 4, Overrides: []netplan.Override{
		{Zone: zone.ZoneBackup, Subnet: netip.MustParsePrefix("10.4.8.0/27")},
	}}, zone.Defaults())
	var overrideErr netplan.ErrOverride
	require.True(t, errors.As(err, &overrideErr), "got %v", err)
}

// TestRangePool covers the tunnel range's reserved HA sync /31 and a plain
// range.
func TestRangePool(t *testing.T) {
	p := referencePlan(t)
	tun, ok := p.RangePool(netplan.RangeTunnelP2P)
	require.True(t, ok)
	assert.Equal(t, "10.4.128.0/31", p.GatewayHASync().String())
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("10.4.128.0/31")}, tun.Reserved)
	assert.Equal(t, "10.4.128.2", tun.RangeStart.String())
	assert.Equal(t, "10.4.131.255", tun.RangeEnd.String())

	hosts, ok := p.RangePool(netplan.RangePlatformHosts)
	require.True(t, ok)
	assert.Empty(t, hosts.Reserved)
	assert.Equal(t, "10.4.144.0", hosts.RangeStart.String())
	assert.Equal(t, "10.4.159.255", hosts.RangeEnd.String())

	_, ok = p.RangePool("nowhere")
	assert.False(t, ok)
}

func TestPlatformHost(t *testing.T) {
	p := referencePlan(t)
	tests := []struct {
		name string
		n    int
		want string
	}{
		{"first host", 1, "10.4.144.1"},
		{"second host", 2, "10.4.144.2"},
		{"crosses an octet", 256, "10.4.145.0"},
		{"last host", 4094, "10.4.159.254"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, err := p.PlatformHost(tt.n)
			require.NoError(t, err)
			assert.Equal(t, tt.want, a.String())

			n, err := p.PlatformHostNumber(a)
			require.NoError(t, err)
			assert.Equal(t, tt.n, n)
		})
	}
}

func TestPlatformHost_Refused(t *testing.T) {
	p := referencePlan(t)
	for _, n := range []int{-1, 0, 4095, 4096, 1 << 20} {
		_, err := p.PlatformHost(n)
		var hostErr netplan.ErrPlatformHost
		require.Error(t, err, "host %d", n)
		require.True(t, errors.As(err, &hostErr), "host %d: %v", n, err)
		assert.Equal(t, n, hostErr.Host)
		assert.Equal(t, "10.4.144.0/20", hostErr.Range.String())
	}
}

func TestPlatformHostNumber_Refused(t *testing.T) {
	p := referencePlan(t)
	for _, s := range []string{
		"10.4.144.0",        // network address
		"10.4.159.255",      // broadcast address
		"10.4.143.255",      // just below the range
		"10.4.160.0",        // just above the range
		"10.5.144.1",        // another environment
		"192.0.2.1",         // outside the plan
		"2001:db8::1",       // IPv6
		"::ffff:10.4.144.1", // IPv4-mapped IPv6
	} {
		_, err := p.PlatformHostNumber(netip.MustParseAddr(s))
		var hostErr netplan.ErrPlatformHost
		require.Error(t, err, s)
		require.True(t, errors.As(err, &hostErr), "%s: %v", s, err)
		assert.Equal(t, s, hostErr.Addr.String())
	}
	_, err := p.PlatformHostNumber(netip.Addr{})
	var hostErr netplan.ErrPlatformHost
	require.True(t, errors.As(err, &hostErr), "zero address: %v", err)
}

func TestErrPlatformHost_Error(t *testing.T) {
	r := netip.MustParsePrefix("10.4.144.0/20")
	assert.Contains(t, netplan.ErrPlatformHost{Range: r, Host: 0}.Error(), "host 0")
	assert.Contains(t, netplan.ErrPlatformHost{Range: r, Host: 0}.Error(), "10.4.144.0/20")
	msg := netplan.ErrPlatformHost{Range: r, Addr: netip.MustParseAddr("192.0.2.1")}.Error()
	assert.Contains(t, msg, "192.0.2.1")
	assert.Contains(t, msg, "10.4.144.0/20")
}

// TestPools lists one pool per zone, then one per range, leaving out the
// tenant default range (tenant subnets are carved from it).
func TestPools(t *testing.T) {
	pools := referencePlan(t).Pools()
	require.Len(t, pools, 9+4)
	assert.Equal(t, "transit", pools[0].Name)
	assert.Equal(t, "backup", pools[8].Name)
	assert.Equal(t, "tunnel-p2p", pools[9].Name)
	assert.Equal(t, "platform-hosts", pools[12].Name)
	for _, p := range pools {
		assert.NotEqual(t, netplan.RangeTenantDefault, p.Range)
	}
	tenant, ok := referencePlan(t).RangePool(netplan.RangeTenantDefault)
	require.True(t, ok)
	assert.Equal(t, "10.4.192.0/18", tenant.Prefix.String())
}

// TestReserved lists the never-allocatable ranges.
func TestReserved(t *testing.T) {
	p := referencePlan(t)
	reserved := p.Reserved()
	assert.Contains(t, reserved, netip.MustParsePrefix("10.4.128.0/31"))
	assert.Contains(t, reserved, netip.MustParsePrefix("169.254.169.253/32"))
	assert.Contains(t, reserved, netip.MustParsePrefix("fd12:3456:789a:ffff::/64"))
	assert.Contains(t, reserved, netip.MustParsePrefix("10.4.6.1/32"))

	for _, a := range []string{"10.4.128.1", "169.254.169.253", "fd12:3456:789a:ffff::53", "10.4.1.1"} {
		assert.True(t, p.IsReserved(netip.MustParseAddr(a)), a)
	}
	for _, a := range []string{"10.4.128.2", "10.4.1.10", "169.254.169.254"} {
		assert.False(t, p.IsReserved(netip.MustParseAddr(a)), a)
	}

	hs6, ok := p.HostServices6()
	require.True(t, ok)
	assert.Equal(t, "fd12:3456:789a:ffff::/64", hs6.String())
}
