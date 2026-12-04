package zoneflows_test

import (
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy/zoneflows"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
)

// TestQuarantine_CookiesAreNumeric checks every quarantine rule's cookie is
// a decimal or hex uint64: the OpenFlow encoder rejects anything else and
// fails the whole quarantine batch (#1694).
func TestQuarantine_CookiesAreNumeric(t *testing.T) {
	gs := zoneflows.NewGeneratorSet(zoneflows.ZoneFlowConfig{})
	var cookies int
	for _, r := range gs.Generate("7", zone.ZoneQuarantine, zoneflows.Untagged(100)) {
		if r.Cookie == "" {
			continue
		}
		cookies++
		if _, err := strconv.ParseUint(r.Cookie, 0, 64); err != nil {
			t.Errorf("cookie %q of rule %q is not a uint64: %v", r.Cookie, r.Match, err)
		}
	}
	if cookies == 0 {
		t.Fatal("the quarantine default drop carries no cookie")
	}
}

// TestProvisioning_BootPortsReachOnlyBootServers pins that the PXE boot
// ports are open only to the boot servers: with none set they stay closed,
// with servers set every allowance names one, and an explicit inter-zone
// deny at matrix priority still wins for any other destination.
func TestProvisioning_BootPortsReachOnlyBootServers(t *testing.T) {
	ports := []uint16{8080, 8081, 10809}
	gs := zoneflows.NewGeneratorSet(zoneflows.ZoneFlowConfig{})
	gs.AddProvisioningBootHTTPPorts(ports...)

	portRules := func(rules []zoneflows.FlowRule, p uint16) []zoneflows.FlowRule {
		var out []zoneflows.FlowRule
		for _, r := range rules {
			if r.Actions == "drop" {
				continue
			}
			if v, ok := matchFields(r.Match)["tp_dst"]; ok && v == strconv.Itoa(int(p)) {
				out = append(out, r)
			}
		}
		return out
	}

	closed := gs.Generate("7", zone.ZoneProvisioning, zoneflows.Untagged(100))
	for _, p := range ports {
		if rs := portRules(closed, p); len(rs) != 0 {
			t.Errorf("no boot server set, yet port %d is allowed by %q", p, rs[0].Match)
		}
	}

	gs.SetProvisioningBootServers(net.ParseIP("192.0.2.10"), net.ParseIP("2001:db8:1::10"))
	rules := gs.Generate("7", zone.ZoneProvisioning, zoneflows.Untagged(100))
	for _, p := range ports {
		var v4, v6 int
		for _, r := range portRules(rules, p) {
			f := matchFields(r.Match)
			switch {
			case f["nw_dst"] == "192.0.2.10":
				v4++
			case f["ipv6_dst"] == "2001:db8:1::10":
				v6++
			default:
				t.Errorf("port %d allowance %q is not scoped to a boot server", p, r.Match)
			}
		}
		if v4 == 0 || v6 == 0 {
			t.Errorf("port %d: want one allowance per boot server, got v4=%d v6=%d", p, v4, v6)
		}
	}

	deny := zoneflows.FlowRule{Table: 0, Priority: 200,
		Match: "in_port=7,dl_vlan=100,dl_type=0x0800,nw_dst=198.51.100.0/24", Actions: "drop"}
	rules = append(rules, deny)
	for _, p := range ports {
		pkt := map[string]string{"dl_type": "0x0800", "nw_proto": "6",
			"nw_dst": "198.51.100.7", "tp_dst": strconv.Itoa(int(p))}
		w, ok := winner(rules, pkt)
		if !ok {
			t.Fatalf("port %d: no rule matches the denied packet", p)
		}
		// The deny, or the zone's own default drop above it, must win: no
		// normal rule may forward the denied destination.
		if w.Actions != "drop" {
			t.Errorf("port %d: denied destination forwarded by %q (%s, priority %d), want a drop",
				p, w.Match, w.Actions, w.Priority)
		}
	}
}

// TestProvisioning_ServerPortsFailClosedWithoutServers pins that the
// provisioning template's DNS, ACME and package-repository allowances name a
// destination: with no server addresses configured they open nothing, so the
// inter-zone denies below them still drop traffic to a denied zone (#1896
// Codex round 1).
func TestProvisioning_ServerPortsFailClosedWithoutServers(t *testing.T) {
	type svcPort struct {
		proto string
		port  uint16
	}
	ports := []svcPort{
		{"6", 80}, {"6", 443}, {"6", 8443}, {"6", 9443},
		{"17", 53}, {"17", 8053}, {"17", 9053},
	}
	deny := zoneflows.FlowRule{Table: 0, Priority: 200,
		Match: "in_port=7,dl_vlan=100,dl_type=0x0800,nw_dst=198.51.100.0/24", Actions: "drop"}
	denied := func(p svcPort, dst string) map[string]string {
		return map[string]string{"dl_type": "0x0800", "nw_proto": p.proto,
			"nw_dst": dst, "tp_dst": strconv.Itoa(int(p.port))}
	}

	gs := zoneflows.NewGeneratorSet(zoneflows.ZoneFlowConfig{})
	rules := append(gs.Generate("7", zone.ZoneProvisioning, zoneflows.Untagged(100)), deny)
	for _, p := range ports {
		for _, r := range rules {
			if r.Actions == "drop" {
				continue
			}
			f := matchFields(r.Match)
			if f["tp_dst"] != strconv.Itoa(int(p.port)) {
				continue
			}
			if _, v4 := f["nw_dst"]; !v4 {
				if _, v6 := f["ipv6_dst"]; !v6 {
					t.Errorf("no server configured, yet port %d is open to any destination by %q (priority %d)",
						p.port, r.Match, r.Priority)
				}
			}
		}
		w, ok := winner(rules, denied(p, "198.51.100.7"))
		if !ok {
			t.Fatalf("port %d: no rule matches the denied packet", p.port)
		}
		if w.Actions != "drop" {
			t.Errorf("port %d: denied destination forwarded by %q (%s, priority %d), want a drop",
				p.port, w.Match, w.Actions, w.Priority)
		}
	}

	gs = zoneflows.NewGeneratorSet(zoneflows.ZoneFlowConfig{
		Provisioning: zoneflows.ProvisioningConfig{ACMEServerIPs: []net.IP{net.ParseIP("192.0.2.20")}},
	})
	rules = append(gs.Generate("7", zone.ZoneProvisioning, zoneflows.Untagged(100)), deny)
	https := svcPort{"6", 443}
	if w, ok := winner(rules, denied(https, "192.0.2.20")); !ok || w.Actions != "normal" {
		t.Errorf("TCP 443 to the configured ACME server: winner %q (%s), want a normal rule", w.Match, w.Actions)
	}
	if w, ok := winner(rules, denied(https, "198.51.100.7")); !ok || w.Actions != "drop" {
		t.Errorf("TCP 443 to a denied destination with an ACME server set: winner %q (%s), want a drop", w.Match, w.Actions)
	}
}

// TestQuarantine_DNSFailsClosedWithoutServer: the quarantine DNS allow sits
// above the inter-zone denies, so it may only reach the configured DNS
// server; with none configured it opens nothing.
func TestQuarantine_DNSFailsClosedWithoutServer(t *testing.T) {
	deny := zoneflows.FlowRule{Table: 0, Priority: 200,
		Match: "in_port=7,dl_vlan=100,dl_type=0x0800,nw_dst=198.51.100.0/24", Actions: "drop"}
	dns := func(dst string) map[string]string {
		return map[string]string{"dl_type": "0x0800", "nw_proto": "17", "nw_dst": dst, "tp_dst": "53"}
	}

	gs := zoneflows.NewGeneratorSet(zoneflows.ZoneFlowConfig{})
	rules := append(gs.Generate("7", zone.ZoneQuarantine, zoneflows.Untagged(100)), deny)
	for _, r := range rules {
		if r.Actions == "drop" {
			continue
		}
		f := matchFields(r.Match)
		if f["tp_dst"] != "53" {
			continue
		}
		_, v4 := f["nw_dst"]
		_, v6 := f["ipv6_dst"]
		if !v4 && !v6 {
			t.Errorf("no DNS server configured, yet UDP 53 is open to any destination by %q (priority %d)", r.Match, r.Priority)
		}
	}
	if w, ok := winner(rules, dns("198.51.100.7")); !ok || w.Actions != "drop" {
		t.Errorf("UDP 53 to a denied destination with no DNS server: winner %q (%s), want a drop", w.Match, w.Actions)
	}

	gs = zoneflows.NewGeneratorSet(zoneflows.ZoneFlowConfig{
		Quarantine: zoneflows.QuarantineConfig{DNSServerIP: net.ParseIP("192.0.2.53")},
	})
	rules = append(gs.Generate("7", zone.ZoneQuarantine, zoneflows.Untagged(100)), deny)
	if w, ok := winner(rules, dns("192.0.2.53")); !ok || w.Actions != "normal" {
		t.Errorf("UDP 53 to the configured DNS server: winner %q (%s), want a normal rule", w.Match, w.Actions)
	}
	if w, ok := winner(rules, dns("198.51.100.7")); !ok || w.Actions != "drop" {
		t.Errorf("UDP 53 to a denied destination with a DNS server set: winner %q (%s), want a drop", w.Match, w.Actions)
	}
}

// TestProvisioning_TFTPReachesOnlyBootServers: the provisioning TFTP allow
// sits above the inter-zone denies, so it may only reach the boot servers;
// with none configured it opens nothing.
func TestProvisioning_TFTPReachesOnlyBootServers(t *testing.T) {
	deny := zoneflows.FlowRule{Table: 0, Priority: 200,
		Match: "in_port=7,dl_vlan=100,dl_type=0x0800,nw_dst=198.51.100.0/24", Actions: "drop"}
	tftp := func(dst string) map[string]string {
		return map[string]string{"dl_type": "0x0800", "nw_proto": "17", "nw_dst": dst, "tp_dst": "69"}
	}

	gs := zoneflows.NewGeneratorSet(zoneflows.ZoneFlowConfig{})
	rules := append(gs.Generate("7", zone.ZoneProvisioning, zoneflows.Untagged(100)), deny)
	for _, r := range rules {
		if r.Actions != "drop" && matchFields(r.Match)["tp_dst"] == "69" {
			t.Errorf("no boot server configured, yet UDP 69 is open by %q (priority %d)", r.Match, r.Priority)
		}
	}
	if w, ok := winner(rules, tftp("198.51.100.7")); !ok || w.Actions != "drop" {
		t.Errorf("UDP 69 to a denied destination with no boot server: winner %q (%s), want a drop", w.Match, w.Actions)
	}

	gs.SetProvisioningBootServers(net.ParseIP("192.0.2.10"), net.ParseIP("2001:db8::10"))
	rules = append(gs.Generate("7", zone.ZoneProvisioning, zoneflows.Untagged(100)), deny)
	for _, r := range rules {
		if r.Actions == "drop" {
			continue
		}
		f := matchFields(r.Match)
		if f["tp_dst"] != "69" {
			continue
		}
		if f["nw_dst"] != "192.0.2.10" && f["ipv6_dst"] != "2001:db8::10" {
			t.Errorf("UDP 69 allowed beyond the boot servers by %q (priority %d)", r.Match, r.Priority)
		}
	}
	if w, ok := winner(rules, tftp("192.0.2.10")); !ok || w.Actions != "normal" {
		t.Errorf("UDP 69 to the boot server: winner %q (%s), want a normal rule", w.Match, w.Actions)
	}
	if w, ok := winner(rules, tftp("198.51.100.7")); !ok || w.Actions != "drop" {
		t.Errorf("UDP 69 to a denied destination with a boot server set: winner %q (%s), want a drop", w.Match, w.Actions)
	}
}

// The TFTP server answers each transfer from an ephemeral UDP port, so the
// device's ACKs to that port need an allowance: UDP 1024-65535, to the boot
// servers only.
func TestProvisioning_UnrelatedUDPToBootServerDenied(t *testing.T) {
	deny := zoneflows.FlowRule{Table: 0, Priority: 200,
		Match: "in_port=7,dl_vlan=100,dl_type=0x0800,nw_dst=198.51.100.0/24", Actions: "drop"}
	udp4 := func(dst, port string) map[string]string {
		return map[string]string{"dl_type": "0x0800", "nw_proto": "17", "nw_dst": dst, "tp_dst": port, "ct_state": "+new+trk"}
	}
	udp6 := func(dst, port string) map[string]string {
		return map[string]string{"dl_type": "0x86dd", "nw_proto": "17", "ipv6_dst": dst, "tp_dst": port, "ct_state": "+new+trk"}
	}

	gs := zoneflows.NewGeneratorSet(zoneflows.ZoneFlowConfig{})
	rules := append(gs.Generate("7", zone.ZoneProvisioning, zoneflows.Untagged(100)), deny)
	if w, ok := winner(rules, udp4("192.0.2.10", "49152")); !ok || w.Actions != "drop" {
		t.Errorf("UDP 49152 with no boot server: winner %q (%s), want a drop", w.Match, w.Actions)
	}

	gs.SetProvisioningBootServers(net.ParseIP("192.0.2.10"), net.ParseIP("2001:db8::10"))
	rules = append(gs.Generate("7", zone.ZoneProvisioning, zoneflows.Untagged(100)), deny)
	// The TFTP server answers every transfer from port 69, so 69 is the
	// only UDP port a provisioning device may reach on a boot server.
	if w, ok := winner(rules, udp4("192.0.2.10", "69")); !ok || w.Actions != "normal" {
		t.Errorf("UDP 69 to the IPv4 boot server: winner %q (%s), want a normal rule", w.Match, w.Actions)
	}
	if w, ok := winner(rules, udp6("2001:db8::10", "69")); !ok || w.Actions != "normal" {
		t.Errorf("UDP 69 to the IPv6 boot server: winner %q (%s), want a normal rule", w.Match, w.Actions)
	}
	for _, port := range []string{"4789", "9444", "49152", "1024", "65535"} {
		if w, ok := winner(rules, udp4("192.0.2.10", port)); !ok || w.Actions != "drop" {
			t.Errorf("UDP %s to the IPv4 boot server: winner %q (%s, priority %d), want a drop", port, w.Match, w.Actions, w.Priority)
		}
		if w, ok := winner(rules, udp6("2001:db8::10", port)); !ok || w.Actions != "drop" {
			t.Errorf("UDP %s to the IPv6 boot server: winner %q (%s, priority %d), want a drop", port, w.Match, w.Actions, w.Priority)
		}
	}
	if w, ok := winner(rules, udp4("198.51.100.7", "49152")); !ok || w.Actions != "drop" {
		t.Errorf("UDP 49152 to a denied destination: winner %q (%s), want a drop", w.Match, w.Actions)
	}
	tcp := map[string]string{"dl_type": "0x0800", "nw_proto": "6", "nw_dst": "192.0.2.10", "tp_dst": "49152"}
	if w, ok := winner(rules, tcp); !ok || w.Actions != "drop" {
		t.Errorf("TCP 49152 to the boot server: winner %q (%s), want a drop", w.Match, w.Actions)
	}
}

// TestMatrixServiceRules_ScopedToDestinationZone proves a service permit
// for one destination zone does not open the same service toward a zone
// the matrix denies: service permits sit above the destination denies, so
// each must carry its destination subnet. DHCP client broadcasts (to
// 255.255.255.255 and ff02::1:2) still match, since a client has no
// unicast destination before it holds a lease.
func TestMatrixServiceRules_ScopedToDestinationZone(t *testing.T) {
	zones := []zone.ZoneConfig{
		{
			Name:    zone.ZoneProvisioning,
			Isolate: true,
			AllowTo: []zone.ZonePath{
				{Zone: zone.ZoneStorage, Services: []string{"tftp", "dhcp"}},
			},
		},
		{Name: zone.ZoneStorage},
		{Name: zone.ZoneBackup},
	}
	nets := map[zone.Zone]zoneflows.NetworkSummary{
		zone.ZoneProvisioning: {VLAN: 201, Subnet: "192.0.2.0/24", Subnet6: "2001:db8:1::/64"},
		zone.ZoneStorage:      {VLAN: 202, Subnet: "198.51.100.0/24", Subnet6: "2001:db8:2::/64"},
		zone.ZoneBackup:       {VLAN: 203, Subnet: "203.0.113.0/24", Subnet6: "2001:db8:3::/64"},
	}
	rules := zoneflows.CompileMatrixRulesForPort(zoneflows.MatrixRuleConfig{
		Matrix:         zone.CompileMatrix(zones),
		Zones:          zones,
		NetworksByZone: nets,
	}, "7", zone.ZoneProvisioning)
	udp4 := func(dst, port string) map[string]string {
		return map[string]string{"dl_type": "0x0800", "nw_proto": "17", "nw_dst": dst, "tp_dst": port, "ct_state": "+new+trk"}
	}
	udp6 := func(dst, port string) map[string]string {
		return map[string]string{"dl_type": "0x86dd", "nw_proto": "17", "ipv6_dst": dst, "tp_dst": port, "ct_state": "+new+trk"}
	}

	for _, tc := range []struct {
		name string
		pkt  map[string]string
		want string
	}{
		{"IPv4 TFTP to the allowed zone", udp4("198.51.100.10", "69"), "normal"},
		{"IPv4 TFTP to the denied zone", udp4("203.0.113.10", "69"), "drop"},
		{"IPv6 TFTP to the allowed zone", udp6("2001:db8:2::10", "69"), "normal"},
		{"IPv6 TFTP to the denied zone", udp6("2001:db8:3::10", "69"), "drop"},
		{"DHCPv4 to the allowed zone", udp4("198.51.100.10", "67"), "normal"},
		{"DHCPv4 to the denied zone", udp4("203.0.113.10", "67"), "drop"},
		{"DHCPv6 to the allowed zone", udp6("2001:db8:2::10", "547"), "normal"},
		{"DHCPv6 to the denied zone", udp6("2001:db8:3::10", "547"), "drop"},
		{"DHCPv4 client broadcast", udp4("255.255.255.255", "67"), "normal"},
		{"DHCPv6 client multicast", udp6("ff02::1:2", "547"), "normal"},
	} {
		w, ok := winner(rules, tc.pkt)
		if !ok || strings.TrimPrefix(w.Actions, "ct(commit,zone=0),") != tc.want {
			t.Errorf("%s: winner %q (%s, priority %d), want %s", tc.name, w.Match, w.Actions, w.Priority, tc.want)
		}
	}
}

// matchFields splits an OVS match string into its key=value fields.
func matchFields(match string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(match, ",") {
		k, v, _ := strings.Cut(part, "=")
		if k != "" {
			out[k] = v
		}
	}
	return out
}

// winner returns the highest-priority rule whose dl_type, nw_proto, tp_dst,
// nw_dst and ipv6_dst fields all fit pkt; a field the rule omits matches
// anything, and a destination is a prefix or a single address.
func winner(rules []zoneflows.FlowRule, pkt map[string]string) (zoneflows.FlowRule, bool) {
	var best zoneflows.FlowRule
	found := false
	for _, r := range rules {
		f := matchFields(r.Match)
		fits := true
		for _, k := range []string{"dl_type", "nw_proto"} {
			if v, ok := f[k]; ok && v != pkt[k] {
				fits = false
			}
		}
		// Ingress is checked only when the packet names it.
		for _, k := range []string{"dl_vlan", "in_port"} {
			if pv, ok := pkt[k]; ok {
				if v, ok := f[k]; ok && v != pv {
					fits = false
				}
			}
		}
		if v, ok := f["ct_state"]; ok && !ctStateMatches(v, pkt["ct_state"]) {
			fits = false
		}
		if v, ok := f["tp_dst"]; ok && !tpDstMatches(v, pkt["tp_dst"]) {
			fits = false
		}
		for _, k := range []string{"nw_dst", "ipv6_dst", "nw_src", "ipv6_src"} {
			if v, ok := f[k]; ok && !dstContains(v, pkt[k]) {
				fits = false
			}
		}
		if fits && (!found || r.Priority > best.Priority) {
			best, found = r, true
		}
	}
	return best, found
}

// ctStateMatches reports whether a packet in conntrack state pkt (flags such
// as "+est+trk"; "" is an untracked packet, "-trk") meets a rule's ct_state
// match: every +flag of the rule is set in pkt and every -flag is not.
func ctStateMatches(rule, pkt string) bool {
	if pkt == "" {
		pkt = "-trk"
	}
	set := map[string]bool{}
	for _, flag := range ctFlags(pkt) {
		set[flag[1:]] = flag[0] == '+'
	}
	for _, flag := range ctFlags(rule) {
		if set[flag[1:]] != (flag[0] == '+') {
			return false
		}
	}
	return true
}

// ctFlags splits "+est+trk" into ["+est", "+trk"].
func ctFlags(s string) []string {
	var out []string
	for i := 0; i < len(s); {
		j := i + 1
		for j < len(s) && s[j] != '+' && s[j] != '-' {
			j++
		}
		out = append(out, s[i:j])
		i = j
	}
	return out
}

// TestCompileMatrixRules_ServiceScopedRepliesPass covers a bidirectional
// exchange across service-scoped pairs (#1694 Codex round 1): a DNS query
// passes and commits its connection, its reply to the client's ephemeral
// port passes the reverse pair's destination deny as established, and a new
// connection to that port does not.
func TestCompileMatrixRules_ServiceScopedRepliesPass(t *testing.T) {
	commit := "ct(commit,zone=7),normal"
	gate := "ct(table=0,zone=7)"
	for _, tc := range []struct {
		name string
		// reverse is the services of control-plane → provisioning; nil is
		// an unscoped allowance.
		reverse []string
		// newReverse is the verdict on a new connection opened from
		// control-plane to the client's ephemeral port.
		newReverse string
		// reverseDenied leaves control-plane → provisioning default-denied
		// (no AllowTo): the replies to the scoped pair must still pass.
		reverseDenied bool
	}{
		{"both directions DNS-only", []string{"dns"}, "drop", false},
		{"reverse unscoped", nil, commit, false},
		{"reverse default-denied", nil, "drop", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reverseAllow := []zone.ZonePath{{Zone: zone.ZoneProvisioning, Services: tc.reverse}}
			if tc.reverseDenied {
				reverseAllow = nil
			}
			zones := []zone.ZoneConfig{
				{
					Name:    zone.ZoneProvisioning,
					Isolate: true,
					AllowTo: []zone.ZonePath{{Zone: zone.ZoneControlPlane, Services: []string{"dns"}}},
				},
				{
					Name:    zone.ZoneControlPlane,
					Isolate: true,
					AllowTo: reverseAllow,
				},
			}
			nets := map[zone.Zone]zoneflows.NetworkSummary{
				zone.ZoneProvisioning: {VLAN: 201, Subnet: "192.0.2.0/24", Subnet6: "2001:db8:1::/64"},
				zone.ZoneControlPlane: {VLAN: 200, Subnet: "10.4.6.0/24", Subnet6: "2001:db8:6::/64"},
			}
			rules := zoneflows.CompileMatrixRules(zoneflows.MatrixRuleConfig{
				Matrix:         zone.CompileMatrix(zones),
				Zones:          zones,
				NetworksByZone: nets,
				ReturnCTZone:   7,
			})
			pkt := func(vlan, ct, dst, port string) map[string]string {
				p := map[string]string{"dl_vlan": vlan, "nw_proto": "17", "tp_dst": port, "ct_state": ct}
				if strings.Contains(dst, ":") {
					p["dl_type"], p["ipv6_dst"] = "0x86dd", dst
				} else {
					p["dl_type"], p["nw_dst"] = "0x0800", dst
				}
				return p
			}
			for _, fam := range []struct{ server, client string }{
				{"10.4.6.53", "192.0.2.10"},
				{"2001:db8:6::53", "2001:db8:1::10"},
			} {
				for _, step := range []struct {
					name string
					pkt  map[string]string
					want string
				}{
					{"query before conntrack", pkt("201", "", fam.server, "53"), gate},
					{"new query", pkt("201", "+new+trk", fam.server, "53"), commit},
					{"query to another port", pkt("201", "+new+trk", fam.server, "22"), "drop"},
					{"reply before conntrack", pkt("200", "", fam.client, "40000"), gate},
					{"reply", pkt("200", "+est+rpl+trk", fam.client, "40000"), "normal"},
					{"related ICMP error", pkt("200", "+rel+rpl+trk", fam.client, "40000"), "normal"},
					{"established query", pkt("201", "+est+trk", fam.server, "53"), commit},
					{"established to an unpermitted port", pkt("201", "+est+trk", fam.server, "22"), "drop"},
					{"invalid", pkt("200", "+inv+trk", fam.client, "40000"), "drop"},
					{"new connection to the ephemeral port", pkt("200", "+new+trk", fam.client, "40000"), tc.newReverse},
				} {
					w, ok := winner(rules, step.pkt)
					if !ok || w.Actions != step.want {
						t.Errorf("%s %s: winner %q (%s, priority %d), want %s",
							fam.server, step.name, w.Match, w.Actions, w.Priority, step.want)
					}
				}
			}
		})
	}
}

// TestCompileMatrixRules_TemplateServerRepliesPass: a boot, DNS or ACME
// server the provisioning template permits that sits in another zone (here
// hypervisor, with the pair denied both ways) answers through that zone's
// matrix deny: the template commits the request, and the matrix tracks the
// replies from that server alone (#2541, Codex P1 round 11). A connection
// the server opens, and a reply from any other host of the zone, still drop.
func TestCompileMatrixRules_TemplateServerRepliesPass(t *testing.T) {
	commit := "ct(commit,zone=7),normal"
	gate := "ct(table=0,zone=7)"
	zones := []zone.ZoneConfig{
		{Name: zone.ZoneProvisioning, Isolate: true},
		{Name: zone.ZoneHypervisor, Isolate: true},
	}
	nets := map[zone.Zone]zoneflows.NetworkSummary{
		zone.ZoneProvisioning: {VLAN: 201, Subnet: "192.0.2.0/24", Subnet6: "2001:db8:1::/64"},
		zone.ZoneHypervisor:   {VLAN: 300, Subnet: "10.4.8.0/24", Subnet6: "2001:db8:8::/64"},
	}
	gs := zoneflows.NewGeneratorSet(zoneflows.ZoneFlowConfig{ReturnCTZone: 7})
	gs.AddProvisioningBootHTTPPorts(8080)
	gs.SetProvisioningBootServers(net.ParseIP("10.4.8.5"), net.ParseIP("2001:db8:8::5"))
	gs.SetProvisioningServers([]net.IP{net.ParseIP("10.4.8.5")}, []net.IP{net.ParseIP("2001:db8:8::53")})
	matrix := zoneflows.CompileMatrixRules(zoneflows.MatrixRuleConfig{
		Matrix:          zone.CompileMatrix(zones),
		Zones:           zones,
		NetworksByZone:  nets,
		ReturnCTZone:    7,
		TemplateServers: gs.TemplateServers(),
	})
	template := gs.Generate("5", zone.ZoneProvisioning, zoneflows.Tagged(201))

	pkt := func(vlan, ct, proto, src, dst, port string) map[string]string {
		p := map[string]string{"dl_vlan": vlan, "nw_proto": proto, "tp_dst": port, "ct_state": ct}
		if strings.Contains(dst, ":") {
			p["dl_type"], p["ipv6_src"], p["ipv6_dst"] = "0x86dd", src, dst
		} else {
			p["dl_type"], p["nw_src"], p["nw_dst"] = "0x0800", src, dst
		}
		return p
	}
	for _, ex := range []struct {
		name, server, other, client, proto, port string
	}{
		{"tftp", "10.4.8.5", "10.4.8.6", "192.0.2.10", "17", "69"},
		{"boot http", "10.4.8.5", "10.4.8.6", "192.0.2.10", "6", "8080"},
		{"acme", "10.4.8.5", "10.4.8.6", "192.0.2.10", "6", "443"},
		{"tftp v6", "2001:db8:8::5", "2001:db8:8::6", "2001:db8:1::10", "17", "69"},
		{"dns v6", "2001:db8:8::53", "2001:db8:8::6", "2001:db8:1::10", "17", "53"},
	} {
		// The request, at the provisioning port, is the template's.
		w, ok := winner(template, pkt("201", "", ex.proto, ex.client, ex.server, ex.port))
		if !ok || w.Actions != commit {
			t.Errorf("%s request: winner %q (%s), want %s", ex.name, w.Match, w.Actions, commit)
		}
		for _, step := range []struct {
			name string
			pkt  map[string]string
			want string
		}{
			{"reply before conntrack", pkt("300", "", ex.proto, ex.server, ex.client, "40000"), gate},
			{"reply", pkt("300", "+est+rpl+trk", ex.proto, ex.server, ex.client, "40000"), "normal"},
			{"related ICMP error", pkt("300", "+rel+rpl+trk", ex.proto, ex.server, ex.client, "40000"), "normal"},
			{"invalid", pkt("300", "+inv+trk", ex.proto, ex.server, ex.client, "40000"), "drop"},
			{"server opens a connection", pkt("300", "+new+trk", ex.proto, ex.server, ex.client, "22"), "drop"},
			{"another host's reply", pkt("300", "+est+rpl+trk", ex.proto, ex.other, ex.client, "40000"), "drop"},
		} {
			w, ok := winner(matrix, step.pkt)
			if !ok || w.Actions != step.want {
				t.Errorf("%s %s: winner %q (%s, priority %d), want %s",
					ex.name, step.name, w.Match, w.Actions, w.Priority, step.want)
			}
		}
	}

	// No return conntrack zone: the template commits nothing, so the
	// matrix tracks nothing for its servers.
	plain := zoneflows.NewGeneratorSet(zoneflows.ZoneFlowConfig{})
	plain.SetProvisioningBootServers(net.ParseIP("10.4.8.5"))
	if got := plain.TemplateServers(); got != nil {
		t.Errorf("TemplateServers without a return zone = %v, want nil", got)
	}
}

// TestCompileMatrixRules_MoveRevalidatesEstablished is the regression for
// #2541's Codex P1: conntrack entries outlive a flow replacement, so an HTTP
// connection committed while provisioning → control-plane allowed http keeps
// its tuple established after the pair narrows to DNS only. Its
// original-direction packets must meet the pair's current permits (and the
// destination deny), not an established forward above them; only its replies
// still pass, which cannot advance the connection.
func TestCompileMatrixRules_MoveRevalidatesEstablished(t *testing.T) {
	compile := func(services []string) []zoneflows.FlowRule {
		zones := []zone.ZoneConfig{
			{
				Name:    zone.ZoneProvisioning,
				Isolate: true,
				AllowTo: []zone.ZonePath{{Zone: zone.ZoneControlPlane, Services: services}},
			},
			{Name: zone.ZoneControlPlane, Isolate: true},
		}
		nets := map[zone.Zone]zoneflows.NetworkSummary{
			zone.ZoneProvisioning: {VLAN: 201, Subnet: "192.0.2.0/24", Subnet6: "2001:db8:1::/64"},
			zone.ZoneControlPlane: {VLAN: 200, Subnet: "10.4.6.0/24", Subnet6: "2001:db8:6::/64"},
		}
		return zoneflows.CompileMatrixRules(zoneflows.MatrixRuleConfig{
			Matrix:         zone.CompileMatrix(zones),
			Zones:          zones,
			NetworksByZone: nets,
			ReturnCTZone:   7,
		})
	}
	commit := "ct(commit,zone=7),normal"
	pkt := func(vlan, proto, ct, dst, port string) map[string]string {
		p := map[string]string{"dl_vlan": vlan, "nw_proto": proto, "tp_dst": port, "ct_state": ct}
		if strings.Contains(dst, ":") {
			p["dl_type"], p["ipv6_dst"] = "0x86dd", dst
		} else {
			p["dl_type"], p["nw_dst"] = "0x0800", dst
		}
		return p
	}
	before, after := compile([]string{"http"}), compile([]string{"dns"})
	for _, fam := range []struct{ server, client string }{
		{"10.4.6.80", "192.0.2.10"},
		{"2001:db8:6::80", "2001:db8:1::10"},
	} {
		for _, step := range []struct {
			name  string
			rules []zoneflows.FlowRule
			pkt   map[string]string
			want  string
		}{
			{"http established before the move", before, pkt("201", "6", "+est+trk", fam.server, "80"), commit},
			{"http established after the move", after, pkt("201", "6", "+est+trk", fam.server, "80"), "drop"},
			{"http related after the move", after, pkt("201", "6", "+rel+trk", fam.server, "80"), "drop"},
			{"dns established after the move", after, pkt("201", "17", "+est+trk", fam.server, "53"), commit},
			{"http reply after the move", after, pkt("200", "6", "+est+rpl+trk", fam.client, "40000"), "normal"},
			{"forged reply-less established toward provisioning", after, pkt("200", "6", "+est+trk", fam.client, "40000"), "drop"},
		} {
			w, ok := winner(step.rules, step.pkt)
			if !ok || w.Actions != step.want {
				t.Errorf("%s %s: winner %q (%s, priority %d), want %s",
					fam.server, step.name, w.Match, w.Actions, w.Priority, step.want)
			}
		}
	}
}

// tpDstMatches reports whether a rule's tp_dst field matches a probe port:
// an exact number compares as today, and the OVS masked form value/mask
// (hex) matches when port&mask == value&mask.
func tpDstMatches(rule, port string) bool {
	value, mask, masked := strings.Cut(rule, "/")
	if !masked {
		return rule == port
	}
	v, err1 := strconv.ParseUint(value, 0, 16)
	m, err2 := strconv.ParseUint(mask, 0, 16)
	p, err3 := strconv.ParseUint(port, 10, 16)
	if err1 != nil || err2 != nil || err3 != nil {
		return false
	}
	return p&m == v&m
}

// dstContains reports whether the rule destination dst covers addr.
func dstContains(dst, addr string) bool {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return false
	}
	if pfx, err := netip.ParsePrefix(dst); err == nil {
		return pfx.Contains(a)
	}
	d, err := netip.ParseAddr(dst)
	return err == nil && d == a
}

// TestProvisioning_SetProvisioningServersOpensOnlyThoseServers pins the
// setter the daemon uses to carry the pxe: section's ACME and DNS servers
// into the provisioning template: TCP 443 and UDP 53 win as normal to the
// configured servers and lose to a deny for any other destination.
func TestProvisioning_SetProvisioningServersOpensOnlyThoseServers(t *testing.T) {
	deny := zoneflows.FlowRule{Table: 0, Priority: 200,
		Match: "in_port=7,dl_vlan=100,dl_type=0x0800,nw_dst=198.51.100.0/24", Actions: "drop"}
	https := func(dst string) map[string]string {
		return map[string]string{"dl_type": "0x0800", "nw_proto": "6", "nw_dst": dst, "tp_dst": "443"}
	}
	dns := func(dst string) map[string]string {
		return map[string]string{"dl_type": "0x0800", "nw_proto": "17", "nw_dst": dst, "tp_dst": "53"}
	}

	gs := zoneflows.NewGeneratorSet(zoneflows.ZoneFlowConfig{})
	gs.SetProvisioningServers([]net.IP{net.ParseIP("192.0.2.10")}, []net.IP{net.ParseIP("192.0.2.53")})
	rules := append(gs.Generate("7", zone.ZoneProvisioning, zoneflows.Untagged(100)), deny)

	if w, ok := winner(rules, https("192.0.2.10")); !ok || w.Actions != "normal" {
		t.Errorf("TCP 443 to the ACME server: winner %q (%s), want a normal rule", w.Match, w.Actions)
	}
	if w, ok := winner(rules, dns("192.0.2.53")); !ok || w.Actions != "normal" {
		t.Errorf("UDP 53 to the DNS server: winner %q (%s), want a normal rule", w.Match, w.Actions)
	}
	if w, ok := winner(rules, https("198.51.100.7")); !ok || w.Actions != "drop" {
		t.Errorf("TCP 443 to a denied destination: winner %q (%s), want a drop", w.Match, w.Actions)
	}
	if w, ok := winner(rules, dns("198.51.100.7")); !ok || w.Actions != "drop" {
		t.Errorf("UDP 53 to a denied destination: winner %q (%s), want a drop", w.Match, w.Actions)
	}
}

// TestMatrixServiceRules_Q6ServicePortMappings pins owner ruling Q6: every
// zone service but backup compiles to destination-scoped port permits above
// the priority-200 destination deny on each address family; backup stays
// unmapped, so a pair declaring it keeps its allowance (no destination deny).
func TestMatrixServiceRules_Q6ServicePortMappings(t *testing.T) {
	type want struct {
		proto string // nw_proto value
		port  string // tp_dst value; "" means no tp_dst field
	}
	tcp := func(p string) want { return want{proto: "6", port: p} }
	udp := func(p string) want { return want{proto: "17", port: p} }
	cases := []struct {
		service string
		wants   []want
		mapped  bool
	}{
		{"http", []want{tcp("80"), tcp("443"), tcp("8080"), tcp("8081"), tcp("10809")}, true},
		{"vxlan", []want{udp("4789")}, true},
		{"bgp", []want{tcp("179")}, true},
		{"ipsec", []want{udp("500"), udp("4500"), {proto: "50"}}, true},
		{"auth", []want{tcp("443")}, true},
		{"remediation", []want{tcp("443")}, true},
		{"migration", []want{tcp("16514"), tcp("0xc000/0xffc0")}, true},
		{"storage", []want{tcp("4420"), tcp("443")}, true},
		{"backup", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.service, func(t *testing.T) {
			zones := []zone.ZoneConfig{
				{
					Name:    zone.ZoneProvisioning,
					Isolate: true,
					AllowTo: []zone.ZonePath{
						{Zone: zone.ZoneControlPlane, Services: []string{tc.service}},
					},
				},
				{Name: zone.ZoneControlPlane},
			}
			nets := map[zone.Zone]zoneflows.NetworkSummary{
				zone.ZoneProvisioning: {VLAN: 201, Subnet: "192.0.2.0/24", Subnet6: "2001:db8:1::/64"},
				zone.ZoneControlPlane: {VLAN: 200, Subnet: "10.4.6.0/24", Subnet6: "2001:db8:6::/64"},
			}
			flows := zoneflows.CompileMatrixRules(zoneflows.MatrixRuleConfig{
				Matrix:         zone.CompileMatrix(zones),
				Zones:          zones,
				NetworksByZone: nets,
			})
			has := func(fields []string, v string) bool {
				for _, f := range fields {
					if f == v {
						return true
					}
				}
				return false
			}
			hasPrefix := func(fields []string, p string) bool {
				for _, f := range fields {
					if strings.HasPrefix(f, p) {
						return true
					}
				}
				return false
			}
			for _, dst := range []string{"nw_dst=10.4.6.0/24", "ipv6_dst=2001:db8:6::/64"} {
				drops := 0
				found := make([]bool, len(tc.wants))
				for _, f := range flows {
					fields := strings.Split(f.Match, ",")
					if !has(fields, dst) {
						continue
					}
					if f.Actions == "drop" && f.Priority == 200 {
						drops++
						continue
					}
					if f.Actions != "ct(commit,zone=0),normal" && f.Actions != "normal" {
						continue
					}
					for i, w := range tc.wants {
						if !has(fields, "nw_proto="+w.proto) {
							continue
						}
						if w.port == "" && !hasPrefix(fields, "tp_dst=") {
							found[i] = true
						}
						if w.port != "" && has(fields, "tp_dst="+w.port) {
							found[i] = true
						}
					}
				}
				for i, w := range tc.wants {
					if !found[i] {
						t.Errorf("%s %s: no normal permit with nw_proto=%s tp_dst=%q", tc.service, dst, w.proto, w.port)
					}
				}
				wantDrops := 0
				if tc.mapped {
					wantDrops = 1
				}
				if drops != wantDrops {
					t.Errorf("%s %s: %d priority-200 destination drops, want %d", tc.service, dst, drops, wantDrops)
				}
			}
		})
	}
}

// TestTemplates_KeepConntrackReturnTraffic compiles the provisioning and
// quarantine templates together with the matrix rules: the template permits
// sit far above the matrix conntrack gate, so (a) a provisioning DNS request
// must commit itself to conntrack, and (b) the replies a provisioning or
// quarantine device sends on a connection the control plane opened (the
// service-scoped reverse pair) must pass an established/related permit above
// the template's default drop, while a new connection still drops (#2541).
func TestTemplates_KeepConntrackReturnTraffic(t *testing.T) {
	const ctZone = 7
	commit := "ct(commit,zone=7),normal"
	gate := "ct(table=0,zone=7)"
	zones := []zone.ZoneConfig{
		{
			Name:    zone.ZoneProvisioning,
			Isolate: true,
			AllowTo: []zone.ZonePath{{Zone: zone.ZoneControlPlane, Services: []string{"dns"}}},
		},
		{Name: zone.ZoneQuarantine, Isolate: true},
		{
			Name:    zone.ZoneControlPlane,
			Isolate: true,
			AllowTo: []zone.ZonePath{
				{Zone: zone.ZoneProvisioning, Services: []string{"ssh"}},
				{Zone: zone.ZoneQuarantine, Services: []string{"ssh"}},
			},
		},
	}
	nets := map[zone.Zone]zoneflows.NetworkSummary{
		zone.ZoneProvisioning: {VLAN: 201, Subnet: "192.0.2.0/24", Subnet6: "2001:db8:1::/64"},
		zone.ZoneQuarantine:   {VLAN: 202, Subnet: "198.51.100.0/24", Subnet6: "2001:db8:2::/64"},
		zone.ZoneControlPlane: {VLAN: 200, Subnet: "10.4.6.0/24", Subnet6: "2001:db8:6::/64"},
	}
	matrix := zoneflows.CompileMatrixRules(zoneflows.MatrixRuleConfig{
		Matrix:         zone.CompileMatrix(zones),
		Zones:          zones,
		NetworksByZone: nets,
		ReturnCTZone:   ctZone,
	})

	for _, fam := range []struct{ dns, client string }{
		{"10.4.6.53", "10.4.6.20"},
		{"2001:db8:6::53", "2001:db8:6::20"},
	} {
		gs := zoneflows.NewGeneratorSet(zoneflows.ZoneFlowConfig{
			ReturnCTZone: ctZone,
			Quarantine:   zoneflows.QuarantineConfig{DNSServerIP: net.ParseIP(fam.dns)},
		})
		gs.SetProvisioningServers(nil, []net.IP{net.ParseIP(fam.dns)})

		pkt := func(port, vlan, proto, ct, dst, tp string) map[string]string {
			p := map[string]string{"in_port": port, "dl_vlan": vlan, "nw_proto": proto, "tp_dst": tp, "ct_state": ct}
			if strings.Contains(dst, ":") {
				p["dl_type"], p["ipv6_dst"] = "0x86dd", dst
			} else {
				p["dl_type"], p["nw_dst"] = "0x0800", dst
			}
			return p
		}

		for _, port := range []struct {
			name, id, vlan string
			z              zone.Zone
			wantDNS        string
		}{
			{"provisioning", "5", "201", zone.ZoneProvisioning, commit},
			{"quarantine", "6", "202", zone.ZoneQuarantine, commit},
		} {
			vlan, _ := strconv.Atoi(port.vlan)
			rules := append(gs.Generate(port.id, port.z, zoneflows.Tagged(uint16(vlan))), matrix...)
			for _, step := range []struct {
				name string
				pkt  map[string]string
				want string
			}{
				{"DNS request", pkt(port.id, port.vlan, "17", "", fam.dns, "53"), port.wantDNS},
				{"reply before conntrack", pkt(port.id, port.vlan, "6", "", fam.client, "40000"), gate},
				{"reply", pkt(port.id, port.vlan, "6", "+est+rpl+trk", fam.client, "40000"), "normal"},
				{"related ICMP error", pkt(port.id, port.vlan, "6", "+rel+rpl+trk", fam.client, "40000"), "normal"},
				// The port's own established connection with no permit
				// of this template (an earlier placement's) drops.
				{"own established, unpermitted", pkt(port.id, port.vlan, "6", "+est+trk", fam.client, "40000"), "drop"},
				{"own related, unpermitted", pkt(port.id, port.vlan, "6", "+rel+trk", fam.client, "40000"), "drop"},
				{"invalid", pkt(port.id, port.vlan, "6", "+inv+trk", fam.client, "40000"), "drop"},
				{"new connection", pkt(port.id, port.vlan, "6", "+new+trk", fam.client, "40000"), "drop"},
			} {
				w, ok := winner(rules, step.pkt)
				if !ok || w.Actions != step.want {
					t.Errorf("%s %s %s: winner %q (%s, priority %d), want %s",
						port.name, fam.dns, step.name, w.Match, w.Actions, w.Priority, step.want)
				}
			}
		}
	}
}

// TestTemplates_ZoneMoveDropsEarlierConnections pins #2541 Codex P1: a
// connection the provisioning template permitted (boot HTTP, NBD) stays
// established in conntrack after the port moves to quarantine, as the zone
// move replaces flows only. Quarantine must drop the device's further
// packets on it, while it still forwards the device's replies on a
// connection another zone opened toward it.
func TestTemplates_ZoneMoveDropsEarlierConnections(t *testing.T) {
	const ctZone = 7
	for _, fam := range []struct{ boot, dns, peer string }{
		{"192.0.2.10", "192.0.2.53", "10.4.6.20"},
		{"2001:db8:1::10", "2001:db8:1::53", "2001:db8:6::20"},
	} {
		gs := zoneflows.NewGeneratorSet(zoneflows.ZoneFlowConfig{
			ReturnCTZone: ctZone,
			Quarantine:   zoneflows.QuarantineConfig{DNSServerIP: net.ParseIP(fam.dns)},
		})
		gs.AddProvisioningBootHTTPPorts(8080, 10809)
		gs.SetProvisioningBootServers(net.ParseIP(fam.boot))

		pkt := func(ct, dst, tp string) map[string]string {
			p := map[string]string{"in_port": "5", "dl_vlan": "201", "nw_proto": "6", "tp_dst": tp, "ct_state": ct}
			if strings.Contains(dst, ":") {
				p["dl_type"], p["ipv6_dst"] = "0x86dd", dst
			} else {
				p["dl_type"], p["nw_dst"] = "0x0800", dst
			}
			return p
		}

		prov := gs.Generate("5", zone.ZoneProvisioning, zoneflows.Tagged(201))
		quar := gs.Generate("5", zone.ZoneQuarantine, zoneflows.Tagged(201))
		for _, step := range []struct {
			name  string
			rules []zoneflows.FlowRule
			pkt   map[string]string
			want  string
		}{
			{"provisioning NBD request", prov, pkt("", fam.boot, "10809"), "ct(commit,zone=7),normal"},
			{"provisioning NBD established", prov, pkt("+est+trk", fam.boot, "10809"), "ct(commit,zone=7),normal"},
			{"quarantine NBD established", quar, pkt("+est+trk", fam.boot, "10809"), "drop"},
			{"quarantine boot HTTP established", quar, pkt("+est+trk", fam.boot, "8080"), "drop"},
			{"quarantine NBD related", quar, pkt("+rel+trk", fam.boot, "10809"), "drop"},
			{"quarantine reply to an inbound connection", quar, pkt("+est+rpl+trk", fam.peer, "40000"), "normal"},
		} {
			w, ok := winner(step.rules, step.pkt)
			if !ok || w.Actions != step.want {
				t.Errorf("%s %s: winner %q (%s, priority %d), want %s",
					fam.boot, step.name, w.Match, w.Actions, w.Priority, step.want)
			}
		}
	}
}

// TestTemplates_NoReturnCTZoneUnchanged keeps the templates as they were
// when no return conntrack zone is configured: plain normal permits and no
// conntrack rule.
func TestTemplates_NoReturnCTZoneUnchanged(t *testing.T) {
	gs := zoneflows.NewGeneratorSet(zoneflows.ZoneFlowConfig{
		Quarantine: zoneflows.QuarantineConfig{DNSServerIP: net.ParseIP("10.4.6.53")},
	})
	gs.SetProvisioningServers(nil, []net.IP{net.ParseIP("10.4.6.53")})
	for _, z := range []zone.Zone{zone.ZoneProvisioning, zone.ZoneQuarantine} {
		for _, r := range gs.Generate("5", z, zoneflows.Tagged(201)) {
			if strings.Contains(r.Actions, "ct(") || strings.Contains(r.Match, "ct_state") {
				t.Errorf("%s: unexpected conntrack rule %q (%s)", z, r.Match, r.Actions)
			}
		}
	}
}
