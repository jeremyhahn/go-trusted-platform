package zoneflows_test

import (
	"net"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy/zoneflows"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
)

func tcpPkt(dst, src, dstPort string) map[string]string {
	return map[string]string{"dl_type": "0x0800", "nw_proto": "6", "nw_dst": dst, "tp_src": src, "tp_dst": dstPort}
}

// TestMatrixServiceRules_OpenReverseKeepsForwardDeny: a service-scoped pair
// keeps its destination deny when the reverse pair is open without a
// service scope (or with an unmapped service). Replies to the reverse
// pair's connections are handed to conntrack, and the open reverse pair
// commits its connections so those replies are established.
func TestMatrixServiceRules_OpenReverseKeepsForwardDeny(t *testing.T) {
	for name, reverse := range map[string]zone.ZonePath{
		"unscoped reverse":         {Zone: zone.ZoneProvisioning},
		"unmapped-service reverse": {Zone: zone.ZoneProvisioning, Services: []string{"backup"}},
	} {
		t.Run(name, func(t *testing.T) {
			zones := []zone.ZoneConfig{
				{Name: zone.ZoneProvisioning, Isolate: true, AllowTo: []zone.ZonePath{{Zone: zone.ZoneStorage, Services: []string{"dns"}}}},
				{Name: zone.ZoneStorage, Isolate: true, AllowTo: []zone.ZonePath{reverse}},
				{Name: zone.ZoneBackup, Isolate: true},
			}
			client := replyTestRules(t, zones, zone.ZoneProvisioning)
			storage := replyTestRules(t, zones, zone.ZoneStorage)

			if w, ok := replyWinner(client, udpPkt("198.51.100.10", "40000", "53")); !ok || !forwards(w.Actions) {
				t.Errorf("dns query: winner %q (%s), want forward", w.Match, w.Actions)
			}
			if w, ok := replyWinner(client, tcpPkt("198.51.100.10", "40000", "22")); !ok || forwards(w.Actions) {
				t.Errorf("non-dns connection to storage: winner %q (%s), want it not forwarded", w.Match, w.Actions)
			}
			if w, ok := replyWinner(client, tcpPkt("198.51.100.10", "22", "50000")); !ok || !isCTHandOff(w) {
				t.Errorf("reply to a storage-initiated connection: winner %q (%s), want a conntrack hand-off", w.Match, w.Actions)
			}
			if w, ok := replyWinner(storage, tcpPkt("192.0.2.10", "50000", "22")); !ok || !forwards(w.Actions) || !strings.HasPrefix(w.Actions, "ct(commit") {
				t.Errorf("storage-initiated connection: winner %q (%s), want a committing forward", w.Match, w.Actions)
			}
		})
	}
}

// TestMatrixServiceRules_CustomBootPortRepliesHandedOff: the reply of a
// boot server on a custom boot HTTP port passes the server zone's deny as a
// conntrack hand-off, like the built-in http ports.
func TestMatrixServiceRules_CustomBootPortRepliesHandedOff(t *testing.T) {
	zones := []zone.ZoneConfig{
		{Name: zone.ZoneProvisioning, Isolate: true, AllowTo: []zone.ZonePath{{Zone: zone.ZoneStorage, Services: []string{"http"}}}},
		{Name: zone.ZoneStorage, Isolate: true},
		{Name: zone.ZoneBackup, Isolate: true},
	}
	nets := map[zone.Zone]zoneflows.NetworkSummary{
		zone.ZoneProvisioning: {VLAN: 201, Subnet: "192.0.2.0/24", Subnet6: "2001:db8:1::/64"},
		zone.ZoneStorage:      {VLAN: 202, Subnet: "198.51.100.0/24", Subnet6: "2001:db8:2::/64"},
		zone.ZoneBackup:       {VLAN: 203, Subnet: "203.0.113.0/24", Subnet6: "2001:db8:3::/64"},
	}
	cfg := zoneflows.MatrixRuleConfig{
		Matrix: zone.CompileMatrix(zones), Zones: zones, NetworksByZone: nets,
		BootHTTPPorts: []uint16{18089},
	}
	server := zoneflows.CompileMatrixRulesForPort(cfg, "8", zone.ZoneStorage)
	if w, ok := replyWinner(server, tcpPkt("192.0.2.10", "18089", "40000")); !ok || !isCTHandOff(w) {
		t.Errorf("custom boot port reply: winner %q (%s), want a conntrack hand-off", w.Match, w.Actions)
	}
	if w, ok := replyWinner(server, tcpPkt("192.0.2.10", "40000", "18089")); !ok || forwards(w.Actions) {
		t.Errorf("storage-initiated connection to the boot port: winner %q (%s), want it not forwarded", w.Match, w.Actions)
	}
}

// TestProvisioning_DNSOverTCPReachesServer: a DNS answer too large for UDP
// is retried over TCP, so the provisioning template opens TCP 53 to the
// configured DNS servers too, committed like the UDP permit.
func TestProvisioning_DNSOverTCPReachesServer(t *testing.T) {
	gs := zoneflows.NewGeneratorSet(zoneflows.ZoneFlowConfig{})
	dns := net.ParseIP("198.51.100.53")
	gs.SetProvisioningServers(nil, []net.IP{dns})
	rules := gs.Generate("7", zone.ZoneProvisioning, zoneflows.Untagged(201))
	w, ok := winner(rules, tcpPkt(dns.String(), "40000", "53"))
	if !ok || !forwards(w.Actions) || !strings.HasPrefix(w.Actions, "ct(commit") {
		t.Fatalf("tcp dns: winner %q (%s), want a committing forward", w.Match, w.Actions)
	}
	if w, ok := winner(rules, tcpPkt("198.51.100.54", "40000", "53")); ok && forwards(w.Actions) {
		t.Errorf("tcp dns to an unconfigured server forwards: %q", w.Match)
	}
}
