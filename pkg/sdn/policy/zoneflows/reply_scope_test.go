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

// TestProvisioning_DNSOverTCPReachesServer: a DNS answer too large for UDP
// is retried over TCP, so the provisioning template opens TCP 53 to the
// configured DNS servers too, committed like the UDP permit.
func TestProvisioning_DNSOverTCPReachesServer(t *testing.T) {
	gs := zoneflows.NewGeneratorSet(zoneflows.ZoneFlowConfig{ReturnCTZone: 7})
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
