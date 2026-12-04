package ovs

import (
	"net"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/openflow"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy/zoneflows"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestConvertToOpenFlow_ZoneFlowRules feeds every rule the zone generators
// emit for an OpenFlow port number through the encoder: a rule the switch
// cannot take (a named in_port, a non-numeric cookie) fails the whole batch
// a device registration installs (#1694).
func TestConvertToOpenFlow_ZoneFlowRules(t *testing.T) {
	gs := zoneflows.NewGeneratorSet(zoneflows.ZoneFlowConfig{
		BridgeName: "br0",
		Quarantine: zoneflows.QuarantineConfig{
			DNSServerIP:          net.ParseIP("10.0.0.53"),
			NotificationServerIP: net.ParseIP("10.0.0.80"),
			ScanningServerIPs:    []net.IP{net.ParseIP("10.0.0.90")},
			RemediationServerIPs: []net.IP{net.ParseIP("10.0.0.91")},
		},
	})
	gs.AddProvisioningBootHTTPPorts(8080, 8081, 10809)

	zones := []zone.Zone{
		zone.ZoneQuarantine,
		zone.ZoneProvisioning,
		zone.ZoneControlPlane,
		zone.ZoneManagement,
	}
	ingresses := []zoneflows.Ingress{zoneflows.Untagged(100), zoneflows.Tagged(100)}
	for _, z := range zones {
		for _, in := range ingresses {
			rules := gs.Generate("7", z, in)
			if len(rules) == 0 {
				t.Fatalf("zone %s: no rules generated", z)
			}
			for _, r := range rules {
				_, err := convertToOpenFlow(&FlowMod{
					Table:    r.Table,
					Priority: r.Priority,
					Match:    r.Match,
					Actions:  r.Actions,
					Cookie:   r.Cookie,
				})
				if err != nil {
					t.Errorf("zone %s: rule match=%q actions=%q cookie=%q: %v",
						z, r.Match, r.Actions, r.Cookie, err)
				}
			}
		}
	}
}

// TestConvertToOpenFlow_MatrixConntrackRules encodes the service-scoped
// matrix's conntrack return-traffic rules (#1694): ct_state matches, the
// ct(table=0) gate and the ct(commit) permits, on both ingress forms.
func TestConvertToOpenFlow_MatrixConntrackRules(t *testing.T) {
	zones := []zone.ZoneConfig{
		{
			Name:    zone.ZoneProvisioning,
			Isolate: true,
			AllowTo: []zone.ZonePath{{Zone: zone.ZoneControlPlane, Services: []string{"dns", "http"}}},
		},
		{
			Name:    zone.ZoneControlPlane,
			Isolate: true,
			AllowTo: []zone.ZonePath{{Zone: zone.ZoneProvisioning, Services: []string{"dns"}}},
		},
	}
	cfg := zoneflows.MatrixRuleConfig{
		Matrix: zone.CompileMatrix(zones),
		Zones:  zones,
		NetworksByZone: map[zone.Zone]zoneflows.NetworkSummary{
			zone.ZoneProvisioning: {VLAN: 201, Subnet: "192.0.2.0/24", Subnet6: "2001:db8:1::/64"},
			zone.ZoneControlPlane: {VLAN: 200, Subnet: "10.4.6.0/24", Subnet6: "2001:db8:6::/64"},
		},
		ReturnCTZone: 9,
	}
	rules := append(zoneflows.CompileMatrixRules(cfg),
		zoneflows.CompileMatrixRulesForPort(cfg, "7", zone.ZoneProvisioning)...)
	tracked := 0
	for _, r := range rules {
		if strings.HasPrefix(r.Match, "ct_state=") {
			tracked++
		}
		if _, err := convertToOpenFlow(&FlowMod{
			Table: r.Table, Priority: r.Priority, Match: r.Match, Actions: r.Actions, Cookie: r.Cookie,
		}); err != nil {
			t.Errorf("rule match=%q actions=%q: %v", r.Match, r.Actions, err)
		}
	}
	if tracked == 0 {
		t.Fatal("no conntrack rules compiled for the service-scoped pairs")
	}
}

// TestParseMatchString_VLANTCI: vlan_tci's VID and CFI bits are OXM
// VLAN_VID (CFI is OFPVID_PRESENT), so the access-port spelling
// vlan_tci=0x0000/0x1fff is VLAN_VID=OFPVID_NONE; a full PCP mask on a
// tagged frame is an exact VLAN_PCP after its VLAN_VID prerequisite. A
// PCP of zero is only encodable on a frame known to be untagged (the CFI
// bit masked and clear, whose TCI reads 0); a PCP match on a frame whose
// tag is not masked is refused, since dropping it would match every frame.
func TestParseMatchString_VLANTCI(t *testing.T) {
	type field struct {
		field uint8
		value []byte
		mask  []byte
	}
	cases := map[string][]field{
		"vlan_tci=0x0000/0x1fff": {{openflow.OFPXMTOFBVlanVid, []byte{0x00, 0x00}, nil}},
		"vlan_tci=0":             {{openflow.OFPXMTOFBVlanVid, []byte{0x00, 0x00}, nil}},
		"vlan_tci=0x1000/0x1000": {{openflow.OFPXMTOFBVlanVid, []byte{0x10, 0x00}, []byte{0x10, 0x00}}},
		"vlan_tci=0x1064/0x1fff": {{openflow.OFPXMTOFBVlanVid, []byte{0x10, 0x64}, nil}},
		"vlan_tci=0xb064": {
			{openflow.OFPXMTOFBVlanVid, []byte{0x10, 0x64}, nil},
			{openflow.OFPXMTOFBVlanPcp, []byte{0x05}, nil},
		},
		"vlan_tci=0x0000/0x0000": nil,
		// The CFI bit masked and clear: an untagged frame, PCP 0.
		"vlan_tci=0x0000/0xf000": {{openflow.OFPXMTOFBVlanVid, []byte{0x00, 0x00}, []byte{0x10, 0x00}}},
	}
	for spec, want := range cases {
		t.Run(spec, func(t *testing.T) {
			m := openflow.NewMatch()
			require.NoError(t, parseMatchString(m, spec))
			var got []field
			for _, f := range m.Fields {
				if f.Class == openflow.OFPXMCOpenflowBasic {
					got = append(got, field{f.Field, f.Value, f.Mask})
				}
			}
			assert.Equal(t, want, got)
		})
	}

	for _, bad := range []string{
		"vlan_tci=zz",
		"vlan_tci=0x10000",
		"vlan_tci=0x2000/0x2000", // partial PCP mask
		"vlan_tci=0xa000/0xe000", // a PCP with no tag to carry it
		"vlan_tci=0x0000/0xe000", // PCP 0 on a frame not known to be untagged
	} {
		assert.Error(t, parseMatchString(openflow.NewMatch(), bad), bad)
	}
}

// TestFormatMatchString_VLANTCIRoundTrip: GetFlowStats renders a vlan_tci
// match so that it reparses to the same OXM fields (Codex P1, round 11):
// the PCP survives as dl_vlan_pcp, and OFPVID_NONE is an untagged match,
// never dl_vlan=0, a tagged VLAN 0.
func TestFormatMatchString_VLANTCIRoundTrip(t *testing.T) {
	cases := map[string]string{
		"vlan_tci=0xb064":        "dl_vlan=100,dl_vlan_pcp=5",
		"vlan_tci=0x0000/0x1fff": "vlan_vid=0x0000",
		"vlan_tci=0x1064/0x1fff": "dl_vlan=100",
		"vlan_tci=0x1000/0x1000": "vlan_vid=0x1000/0x1000",
		"vlan_tci=0x0000/0xf000": "vlan_vid=0x0/0x1000",
		"vlan_tci=0xf001":        "dl_vlan=1,dl_vlan_pcp=7",
	}
	for spec, rendered := range cases {
		t.Run(spec, func(t *testing.T) {
			m := openflow.NewMatch()
			require.NoError(t, parseMatchString(m, spec))
			got := formatMatchString(m)
			assert.Equal(t, rendered, got)

			again := openflow.NewMatch()
			require.NoError(t, parseMatchString(again, got))
			assert.Equal(t, m.Fields, again.Fields)

			want, err := CanonicalMatch(spec)
			require.NoError(t, err)
			have, err := CanonicalMatch(got)
			require.NoError(t, err)
			assert.Equal(t, want, have)
		})
	}

	// A distinct PCP or an untagged match is a distinct entry.
	tagged0, err := CanonicalMatch(formatMatchString(mustMatch(t, "dl_vlan=0")))
	require.NoError(t, err)
	untagged, err := CanonicalMatch(formatMatchString(mustMatch(t, "vlan_tci=0x0000/0x1fff")))
	require.NoError(t, err)
	assert.NotEqual(t, tagged0, untagged)
	pcp5, err := CanonicalMatch(formatMatchString(mustMatch(t, "vlan_tci=0xb064")))
	require.NoError(t, err)
	pcp0, err := CanonicalMatch(formatMatchString(mustMatch(t, "vlan_tci=0x1064")))
	require.NoError(t, err)
	assert.NotEqual(t, pcp5, pcp0)

	// The PCP needs a tagged VLAN_VID before it.
	for _, bad := range []string{
		"dl_vlan_pcp=5",
		"vlan_vid=0x0000,dl_vlan_pcp=5",
		"vlan_vid=0x1000/0x0fff,dl_vlan_pcp=5",
		"dl_vlan=100,dl_vlan_pcp=8",
	} {
		assert.Error(t, parseMatchString(openflow.NewMatch(), bad), bad)
	}
}

func mustMatch(t *testing.T, spec string) *openflow.Match {
	t.Helper()
	m := openflow.NewMatch()
	require.NoError(t, parseMatchString(m, spec))
	return m
}
