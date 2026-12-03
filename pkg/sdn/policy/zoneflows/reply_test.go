package zoneflows_test

import (
	"net"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy/zoneflows"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
)

// replyWinner is winner over the table-0 rules with the source port
// matched too: reply hand-offs are told apart by tp_src.
func replyWinner(rules []zoneflows.FlowRule, pkt map[string]string) (zoneflows.FlowRule, bool) {
	var fits []zoneflows.FlowRule
	for _, r := range rules {
		if r.Table != 0 {
			continue
		}
		if v, ok := matchFields(r.Match)["tp_src"]; ok && !tpDstMatches(v, pkt["tp_src"]) {
			continue
		}
		fits = append(fits, r)
	}
	return winner(fits, pkt)
}

func replyTestRules(t *testing.T, zones []zone.ZoneConfig, from zone.Zone) []zoneflows.FlowRule {
	t.Helper()
	nets := map[zone.Zone]zoneflows.NetworkSummary{
		zone.ZoneProvisioning: {VLAN: 201, Subnet: "192.0.2.0/24", Subnet6: "2001:db8:1::/64"},
		zone.ZoneStorage:      {VLAN: 202, Subnet: "198.51.100.0/24", Subnet6: "2001:db8:2::/64"},
		zone.ZoneBackup:       {VLAN: 203, Subnet: "203.0.113.0/24", Subnet6: "2001:db8:3::/64"},
	}
	return zoneflows.CompileMatrixRulesForPort(zoneflows.MatrixRuleConfig{
		Matrix:         zone.CompileMatrix(zones),
		Zones:          zones,
		NetworksByZone: nets,
	}, "7", from)
}

func udpPkt(dst, src, dstPort string) map[string]string {
	return map[string]string{"dl_type": "0x0800", "nw_proto": "17", "nw_dst": dst, "tp_src": src, "tp_dst": dstPort}
}

// TestMatrixServiceRules_ReciprocalDNSQueryAndResponse proves a DNS query
// and its response both pass when two zones permit dns to each other: the
// response leaves the server's zone toward the client's ephemeral port, and
// the destination deny of the server zone's own dns-scoped pair must not
// drop it. Other traffic toward the client zone stays denied.
func TestMatrixServiceRules_ReciprocalDNSQueryAndResponse(t *testing.T) {
	zones := []zone.ZoneConfig{
		{Name: zone.ZoneProvisioning, Isolate: true, AllowTo: []zone.ZonePath{{Zone: zone.ZoneStorage, Services: []string{"dns"}}}},
		{Name: zone.ZoneStorage, Isolate: true, AllowTo: []zone.ZonePath{{Zone: zone.ZoneProvisioning, Services: []string{"dns"}}}},
		{Name: zone.ZoneBackup, Isolate: true},
	}
	client := replyTestRules(t, zones, zone.ZoneProvisioning)
	server := replyTestRules(t, zones, zone.ZoneStorage)

	for _, tc := range []struct {
		name  string
		rules []zoneflows.FlowRule
		pkt   map[string]string
		want  string
	}{
		{"query to the server zone", client, udpPkt("198.51.100.10", "40000", "53"), "normal"},
		{"response to the client", server, udpPkt("192.0.2.10", "53", "40000"), "ct(table=5)"},
		{"non-dns traffic to the client zone", server, udpPkt("192.0.2.10", "40001", "40000"), "drop"},
		{"non-dns traffic to the server zone", client, udpPkt("198.51.100.10", "40001", "40000"), "drop"},
		{"dns-sourced traffic to a denied zone", server, udpPkt("203.0.113.10", "53", "40000"), "drop"},
	} {
		w, ok := replyWinner(tc.rules, tc.pkt)
		if !ok || (w.Actions != tc.want && w.Actions != "ct(commit),"+tc.want) {
			t.Errorf("%s: winner %q (%s, priority %d), want %s", tc.name, w.Match, w.Actions, w.Priority, tc.want)
		}
	}
}

// TestMatrixServiceRules_DeniedReverseStillGetsReplies proves the response
// to a one-way dns allowance passes the reverse pair's matrix deny.
func TestMatrixServiceRules_DeniedReverseStillGetsReplies(t *testing.T) {
	zones := []zone.ZoneConfig{
		{Name: zone.ZoneProvisioning, Isolate: true, AllowTo: []zone.ZonePath{{Zone: zone.ZoneStorage, Services: []string{"dns"}}}},
		{Name: zone.ZoneStorage, Isolate: true},
		{Name: zone.ZoneBackup, Isolate: true},
	}
	server := replyTestRules(t, zones, zone.ZoneStorage)
	if w, ok := replyWinner(server, udpPkt("192.0.2.10", "53", "40000")); !ok || !isCTHandOff(w) {
		t.Errorf("response: winner %q (%s), want a conntrack hand-off", w.Match, w.Actions)
	}
	if w, ok := replyWinner(server, udpPkt("192.0.2.10", "40001", "53")); !ok || w.Actions != "drop" {
		t.Errorf("a storage-initiated query: winner %q (%s), want drop", w.Match, w.Actions)
	}
}

// TestMatrixServiceRules_OpenReverseKeepsNoDeny proves a reply to the open
// reverse pair's connection is not dropped at table 0 by the service-scoped
// pair's destination deny: it is handed to conntrack instead (see
// TestMatrixServiceRules_OpenReverseKeepsForwardDeny).
func TestMatrixServiceRules_OpenReverseKeepsNoDeny(t *testing.T) {
	zones := []zone.ZoneConfig{
		{Name: zone.ZoneProvisioning, Isolate: true, AllowTo: []zone.ZonePath{{Zone: zone.ZoneStorage, Services: []string{"dns"}}}},
		{Name: zone.ZoneStorage, Isolate: true, AllowTo: []zone.ZonePath{{Zone: zone.ZoneProvisioning}}},
		{Name: zone.ZoneBackup, Isolate: true},
	}
	client := replyTestRules(t, zones, zone.ZoneProvisioning)
	ssh := map[string]string{"dl_type": "0x0800", "nw_proto": "6", "nw_dst": "198.51.100.10", "tp_src": "22", "tp_dst": "50000"}
	if w, ok := replyWinner(client, ssh); ok && w.Actions == "drop" {
		t.Errorf("reply to a storage-initiated connection: winner %q (%s), want no drop", w.Match, w.Actions)
	}
}

// isCTHandOff reports whether r sends an untracked packet through
// conntrack instead of forwarding it.
func isCTHandOff(r zoneflows.FlowRule) bool {
	return strings.HasPrefix(r.Actions, "ct(table=") && strings.Contains(r.Match, "ct_state=-trk")
}

// forwards reports whether actions end the rule in the normal terminal.
func forwards(actions string) bool {
	return actions == "normal" || strings.HasSuffix(actions, ",normal")
}

// oneWayDNSZones: provisioning may query storage's DNS, storage is denied
// back.
func oneWayDNSZones() []zone.ZoneConfig {
	return []zone.ZoneConfig{
		{Name: zone.ZoneProvisioning, Isolate: true, AllowTo: []zone.ZonePath{{Zone: zone.ZoneStorage, Services: []string{"dns"}}}},
		{Name: zone.ZoneStorage, Isolate: true},
		{Name: zone.ZoneBackup, Isolate: true},
	}
}

// TestMatrixServiceRules_UnsolicitedServiceSourcePortIsNotForwarded: a host
// in the denied zone that picks a permitted service's source port must not
// reach the other zone: the reply match only hands the packet to conntrack,
// which drops it unless it answers a tracked request.
func TestMatrixServiceRules_UnsolicitedServiceSourcePortIsNotForwarded(t *testing.T) {
	server := replyTestRules(t, oneWayDNSZones(), zone.ZoneStorage)
	tcpSYN := map[string]string{"dl_type": "0x0800", "nw_proto": "6", "nw_dst": "192.0.2.10", "tp_src": "53", "tp_dst": "22"}
	for name, pkt := range map[string]map[string]string{
		"udp from port 53": udpPkt("192.0.2.10", "53", "40000"),
		"tcp from port 53": tcpSYN,
	} {
		w, ok := replyWinner(server, pkt)
		if !ok || forwards(w.Actions) || !isCTHandOff(w) {
			t.Errorf("%s: winner %q (%s), want a conntrack hand-off", name, w.Match, w.Actions)
		}
	}
	for _, r := range server {
		if r.Table == 0 && r.Actions == "normal" && matchFields(r.Match)["tp_src"] == "53" {
			t.Errorf("table-0 rule forwards on source port 53 alone: %q", r.Match)
		}
	}
}

// TestCompileMatrixRules_ReplyTableAdmitsOnlyTrackedConnections: service
// permits commit their connections, and the reply table forwards only
// established and related ones.
func TestCompileMatrixRules_ReplyTableAdmitsOnlyTrackedConnections(t *testing.T) {
	cfg := zoneflows.MatrixRuleConfig{
		Matrix: zone.CompileMatrix(oneWayDNSZones()),
		Zones:  oneWayDNSZones(),
		NetworksByZone: map[zone.Zone]zoneflows.NetworkSummary{
			zone.ZoneProvisioning: {VLAN: 201, Subnet: "192.0.2.0/24", Subnet6: "2001:db8:1::/64"},
			zone.ZoneStorage:      {VLAN: 202, Subnet: "198.51.100.0/24", Subnet6: "2001:db8:2::/64"},
			zone.ZoneBackup:       {VLAN: 203, Subnet: "203.0.113.0/24", Subnet6: "2001:db8:3::/64"},
		},
	}
	for _, term := range []zoneflows.Terminal{zoneflows.TerminalNormal, zoneflows.TerminalGatewayPipeline} {
		cfg.Terminal = term
		flows := zoneflows.CompileMatrixRules(cfg)
		permits := 0
		var reply []zoneflows.FlowRule
		for _, r := range flows {
			if r.Table == 5 {
				reply = append(reply, r)
				continue
			}
			if r.Priority == 210 && strings.Contains(r.Match, "tp_dst=") && !strings.Contains(r.Match, "ct_state") {
				permits++
				if r.Actions != "ct(commit),"+term.String() {
					t.Errorf("%s: service permit %q actions %q, want ct(commit),%s", term, r.Match, r.Actions, term)
				}
			}
		}
		if permits == 0 {
			t.Fatalf("%s: no service permits", term)
		}
		want := []zoneflows.FlowRule{
			{Table: 5, Priority: 300, Match: "ct_state=+est+trk", Actions: term.String()},
			{Table: 5, Priority: 300, Match: "ct_state=+rel+trk", Actions: term.String()},
			{Table: 5, Priority: 0, Actions: "drop"},
		}
		if len(reply) != len(want) {
			t.Fatalf("%s: reply table %v, want %v", term, reply, want)
		}
		for i := range want {
			if reply[i] != want[i] {
				t.Errorf("%s: reply table rule %d = %+v, want %+v", term, i, reply[i], want[i])
			}
		}
	}
}

// ctTableWinner is the highest-priority reply-table (table 5) rule that
// admits a packet in the given conntrack state.
func ctTableWinner(rules []zoneflows.FlowRule, state string) (zoneflows.FlowRule, bool) {
	var best zoneflows.FlowRule
	found := false
	for _, r := range rules {
		if r.Table != 5 {
			continue
		}
		if r.Match != "" && r.Match != "ct_state="+state {
			continue
		}
		if !found || r.Priority > best.Priority {
			best, found = r, true
		}
	}
	return best, found
}

// TestProvisioningExchange_TemplatePermitRepliesAreEstablished drives a
// full request/reply exchange with both the zone templates and the matrix
// installed: a provisioning client's request to a configured boot, DNS or
// ACME server wins a template permit, and that permit must commit the
// connection so the server's reply reaches the reply table as established.
func TestProvisioningExchange_TemplatePermitRepliesAreEstablished(t *testing.T) {
	zones := zone.Defaults()
	nets := map[zone.Zone]zoneflows.NetworkSummary{
		zone.ZoneProvisioning: {VLAN: 201, Subnet: "192.0.2.0/24", Subnet6: "2001:db8:1::/64"},
		zone.ZoneControlPlane: {VLAN: 200, Subnet: "198.51.100.0/24", Subnet6: "2001:db8:6::/64"},
	}
	cfg := zoneflows.MatrixRuleConfig{Matrix: zone.CompileMatrix(zones), Zones: zones, NetworksByZone: nets}
	server4, server6 := net.ParseIP("198.51.100.10"), net.ParseIP("2001:db8:6::10")
	servers := []net.IP{server4, server6}

	gs := zoneflows.NewGeneratorSet(zoneflows.ZoneFlowConfig{})
	gs.AddProvisioningBootHTTPPorts(8080)
	gs.SetProvisioningBootServers(servers...)
	gs.SetProvisioningServers(servers, servers)

	client := append(gs.Generate("7", zone.ZoneProvisioning, zoneflows.Untagged(201)),
		zoneflows.CompileMatrixRulesForPort(cfg, "7", zone.ZoneProvisioning)...)
	server := append(gs.Generate("8", zone.ZoneControlPlane, zoneflows.Untagged(200)),
		zoneflows.CompileMatrixRulesForPort(cfg, "8", zone.ZoneControlPlane)...)
	var replyTable []zoneflows.FlowRule
	for _, r := range zoneflows.CompileMatrixRules(cfg) {
		if r.Table == 5 {
			replyTable = append(replyTable, r)
		}
	}
	if len(replyTable) == 0 {
		t.Fatal("no reply table rules")
	}

	families := []struct {
		name, dlType, dstKey, client, server string
	}{
		{"ipv4", "0x0800", "nw_dst", "192.0.2.20", server4.String()},
		{"ipv6", "0x86dd", "ipv6_dst", "2001:db8:1::20", server6.String()},
	}
	exchanges := []struct {
		name, proto, port string
	}{
		{"dns", "17", "53"},
		{"tftp", "17", "69"},
		{"acme", "6", "443"},
		{"boot-http", "6", "8080"},
	}
	for _, fam := range families {
		for _, ex := range exchanges {
			t.Run(fam.name+"/"+ex.name, func(t *testing.T) {
				req := map[string]string{"dl_type": fam.dlType, "nw_proto": ex.proto,
					fam.dstKey: fam.server, "tp_src": "40000", "tp_dst": ex.port}
				w, ok := replyWinner(client, req)
				if !ok || !forwards(w.Actions) {
					t.Fatalf("request %v not forwarded: %+v", req, w)
				}
				committed := strings.HasPrefix(w.Actions, "ct(commit")
				if !committed {
					t.Errorf("request permit %q (priority %d) forwards %q without committing the connection", w.Match, w.Priority, w.Actions)
				}
				if ex.name == "dns" && w.Priority <= 210 {
					t.Errorf("dns request won priority %d, want the template permit above the matrix permits", w.Priority)
				}

				reply := map[string]string{"dl_type": fam.dlType, "nw_proto": ex.proto,
					fam.dstKey: fam.client, "tp_src": ex.port, "tp_dst": "40000"}
				r, ok := replyWinner(server, reply)
				if !ok {
					t.Fatalf("reply %v matches no rule", reply)
				}
				if !isCTHandOff(r) {
					if !forwards(r.Actions) {
						t.Errorf("reply %v dropped by %+v", reply, r)
					}
					return
				}
				state := "+new+trk"
				if committed {
					state = "+est+trk"
				}
				c, ok := ctTableWinner(replyTable, state)
				if !ok || !forwards(c.Actions) {
					t.Errorf("reply in state %s dropped by reply table rule %+v", state, c)
				}
			})
		}
	}
}
