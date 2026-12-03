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
	// prioMatrixReplyAny sits between the service permits and the deny:
	// the catch-all reply hand-off of a pair whose reverse is open beyond
	// mapped services, and the commit-all permit of an open pair whose
	// reverse is restricted.
	prioMatrixReplyAny = 205
	prioDefaultDrop    = prioBase - 100 // 900 — provisioning default drop
	prioQDropDefault   = prioBase + 100 // 1100 — quarantine default drop (per doc: priority=100 relative to base)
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
// DefaultProvisioningBootPorts returns the boot server's default TCP ports:
// the iPXE HTTP port, the device-script port and NBD (docs/SPEC.md ipxe).
func DefaultProvisioningBootPorts() []uint16 {
	return []uint16{portHTTPBoot, portHTTPBootAlt, portNBD}
}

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

// ProvisioningBootHTTPPorts returns a copy of the custom boot HTTP ports.
// Like AddProvisioningBootHTTPPorts it is not safe for concurrent use with
// Generate or the setters.
func (gs *GeneratorSet) ProvisioningBootHTTPPorts() []uint16 {
	return append([]uint16(nil), gs.cfg.Provisioning.BootHTTPPorts...)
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

// ProvisioningServers returns copies of the ACME and DNS server addresses
// the provisioning template opens. Like SetProvisioningServers it is not
// safe for concurrent use with Generate or the setters.
func (gs *GeneratorSet) ProvisioningServers() (acme, dns []net.IP) {
	return append([]net.IP(nil), gs.cfg.Provisioning.ACMEServerIPs...),
		append([]net.IP(nil), gs.cfg.Provisioning.DNSServerIPs...)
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
	flows := compileMatrix(cfg, "", func(n NetworkSummary) string {
		return Tagged(n.VLAN).Match()
	})
	if len(flows) == 0 {
		return flows
	}
	// The reply table the table-0 reply hand-offs recirculate into. It is
	// shared by every port, so it is emitted here and not by
	// CompileMatrixRulesForPort: a per-port cleanup never removes it.
	return append(flows, ApplyTerminal(matrixReplyTableRules(), cfg.Terminal)...)
}

// matrixReplyTableRules is the conntrack verdict of table tableMatrixReply:
// a packet the reply hand-off sent through ct() is forwarded only when
// conntrack ties it to a connection a committed service permit opened
// (established) or to one of its related flows; anything else, such as an
// unsolicited packet that merely carries a service's source port, drops.
func matrixReplyTableRules() []FlowRule {
	return []FlowRule{
		{Table: tableMatrixReply, Priority: prioCTEstRel, Match: "ct_state=+est+trk", Actions: "normal"},
		{Table: tableMatrixReply, Priority: prioCTEstRel, Match: "ct_state=+rel+trk", Actions: "normal"},
		{Table: tableMatrixReply, Priority: prioCTMiss, Actions: "drop"},
	}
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
				// Replies to the services the reverse pair (to→from)
				// permits leave this zone toward the destination and
				// must pass this pair's deny: they are handed to
				// conntrack and admitted only as established/related
				// connections, never by source port alone (#1896).
				replies := reverseReplyRules(cfg, from.Name, to.Name, f, in, toSubnet)
				if !verdict.Allowed {
					// Emit a deny rule for this (from→to) pair.
					flows = append(flows, replies...)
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
				if len(verdict.Services) == 0 {
					flows = append(flows, commitForReverse(cfg, from.Name, to.Name, f, in, toSubnet)...)
					continue
				}
				unmapped := false
				for _, svc := range verdict.Services {
					rules := serviceFlowRules(f, in, toSubnet, svc, prioMatrixServiceAllow)
					// Commit each permitted request so its replies are
					// established in the reply table.
					for i := range rules {
						rules[i].Actions = "ct(commit)," + rules[i].Actions
					}
					if len(rules) == 0 {
						unmapped = true
					}
					flows = append(flows, rules...)
				}
				// The deny holds whatever the reverse pair allows: replies
				// to its connections are handed to conntrack above the
				// deny (#1896, round 6).
				if !unmapped {
					flows = append(flows, replies...)
					flows = append(flows, deny)
				} else {
					flows = append(flows, commitForReverse(cfg, from.Name, to.Name, f, in, toSubnet)...)
				}
			}
		}
	}

	return ApplyTerminal(flows, cfg.Terminal)
}

// reverseReplyRules returns the reply hand-offs, on from's ingress toward
// toSubnet, for replies to the services the reverse pair (to→from) permits:
// each service permit with its source and destination ports swapped, at
// prioMatrixServiceAllow, matching only untracked packets and sending them
// through conntrack into tableMatrixReply. A source port alone never
// forwards: the reply table admits the packet only when conntrack ties it
// to a request a committed service permit forwarded (established/related).
// When the reverse pair is allowed with no service scope or with a service
// that has no port mapping, its replies cannot be told apart by port: one
// catch-all hand-off at prioMatrixReplyAny is returned instead, so the
// from→to deny still holds. A denied reverse pair needs no replies.
func reverseReplyRules(cfg MatrixRuleConfig, from, to zone.Zone, f family, in, toSubnet string) []FlowRule {
	reverse := cfg.Matrix.Allowed(to, from)
	if !reverse.Allowed {
		return nil
	}
	handOff := func(p FlowRule) FlowRule {
		p.Actions = fmt.Sprintf("ct(table=%d)", tableMatrixReply)
		return p
	}
	if !servicesMapped(reverse.Services) {
		// The reverse pair is open beyond mapped services: its replies
		// cannot be told apart by port, so every untracked packet toward
		// the destination is handed to conntrack below the service
		// permits and above the deny. commitForReverse commits the
		// reverse pair's connections so their replies are established.
		return []FlowRule{handOff(FlowRule{
			Table:    0,
			Priority: prioMatrixReplyAny,
			Match:    fmt.Sprintf("%s,%s,ct_state=-trk", in, f.ipMatch(f.toDst(toSubnet))),
		})}
	}
	var rules []FlowRule
	for _, svc := range reverse.Services {
		permits := serviceFlowRules(f, in, toSubnet, svc, prioMatrixServiceAllow)
		if svc == "http" {
			// A boot server's reply on a custom boot port (#1694).
			permits = append(permits, tcpPermits(f, in, toSubnet, prioMatrixServiceAllow, cfg.BootHTTPPorts...)...)
		}
		for _, p := range permits {
			p.Match = swapTransportPorts(p.Match) + ",ct_state=-trk"
			rules = append(rules, handOff(p))
		}
	}
	return rules
}

// servicesMapped reports whether services is a non-empty scope whose every
// service compiles to port permits: only then is the pair restricted to
// those permits by a destination deny.
func servicesMapped(services []string) bool {
	if len(services) == 0 {
		return false
	}
	for _, svc := range services {
		if len(serviceFlowRules(ipv4, "", "0.0.0.0/0", svc, 0)) == 0 {
			return false
		}
	}
	return true
}

// commitForReverse returns, for an allowed from→to pair that emits no
// destination deny, a permit that commits every connection toward
// toSubnet when the reverse pair (to→from) is restricted by a deny: the
// reverse pair's reply hand-off admits only established connections, so
// an uncommitted connection would get no replies. An unrestricted reverse
// pair needs no commit.
func commitForReverse(cfg MatrixRuleConfig, from, to zone.Zone, f family, in, toSubnet string) []FlowRule {
	reverse := cfg.Matrix.Allowed(to, from)
	if reverse.Allowed && !servicesMapped(reverse.Services) {
		return nil
	}
	return []FlowRule{{
		Table:    0,
		Priority: prioMatrixReplyAny,
		Match:    fmt.Sprintf("%s,%s", in, f.ipMatch(f.toDst(toSubnet))),
		Actions:  "ct(commit),normal",
	}}
}

// swapTransportPorts swaps the tp_src and tp_dst fields of a match, turning
// a request permit into its reply permit.
func swapTransportPorts(match string) string {
	parts := strings.Split(match, ",")
	for i, p := range parts {
		switch {
		case strings.HasPrefix(p, "tp_dst="):
			parts[i] = "tp_src=" + strings.TrimPrefix(p, "tp_dst=")
		case strings.HasPrefix(p, "tp_src="):
			parts[i] = "tp_dst=" + strings.TrimPrefix(p, "tp_src=")
		}
	}
	return strings.Join(parts, ",")
}

// Conntrack pipeline table numbers. These mirror the overlay pipeline
// tables declared in pkg/sdn/gateway/modes (TableCTGate, TableCTVerdict,
// TableMACLearning); they are re-declared here because zoneflows sits below
// the gateway layer and must not import it.
const (
	tableCTGate    = 20 // conntrack gate: send IP traffic through ct()
	tableCTVerdict = 21 // conntrack verdict: allow/deny per ct_state + matrix
	tableAfterCT   = 30 // continue the overlay pipeline (MAC learning)

	// tableMatrixReply is the reply table of the stateless matrix: the
	// table-0 reply hand-offs send service replies through ct() into it,
	// and it forwards only established/related connections. Tables 1-9
	// are unused by the gateway pipeline (0, 10, 20-30, 40, 60, 70). The
	// hand-off and the committing permits use the default conntrack zone
	// 0, which pkg/sdn/ct never allocates, so no gatewayd zone collides.
	tableMatrixReply = 5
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
			Actions:  "ct(commit),normal",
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
				Actions:  "ct(commit),normal",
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
			Actions:  "ct(commit),normal",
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
				Actions:  "ct(commit),normal",
			})
		}
	}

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

	// DNS, UDP and TCP (truncated answers retry over TCP), only to the
	// configured DNS servers; none configured opens nothing.
	for _, proto := range []string{"nw_proto=17", "nw_proto=6"} {
		flows = append(flows, gs.serverRules(portID, in, prioDNS, proto,
			cfg.DNSServerIPs, []uint16{portDNS, portDNSAlt1, portDNSAlt2})...)
	}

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
	// they stay closed. The permit commits the connection so the reply
	// hand-off's table 5 sees its reply as established.
	for _, p := range cfg.BootHTTPPorts {
		for _, ip := range cfg.BootServerIPs {
			f := familyOf(ip)
			flows = append(flows, FlowRule{
				Table:    0,
				Priority: prioTFTP,
				Match:    matchInVLAN(portID, in, f.ipMatch("nw_proto=6", f.toDst(ip.String()), fmt.Sprintf("tp_dst=%d", p))),
				Actions:  "ct(commit),normal",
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
// prioMatrixDeny and forward traffic to a zone the matrix denies. Each permit
// commits the connection so the reply hand-off's table 5 sees its reply as
// established.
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
				Actions:  "ct(commit),normal",
			})
		}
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
