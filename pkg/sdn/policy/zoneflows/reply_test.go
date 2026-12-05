package zoneflows_test

import (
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
