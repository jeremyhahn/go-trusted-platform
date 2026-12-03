package policy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy/zoneflows"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
	"github.com/stretchr/testify/require"
)

// ofPortController is a port controller whose ports have OpenFlow numbers
// distinct from their names, as on a real switch.
type ofPortController struct {
	mu        sync.Mutex
	ofPorts   map[string]int32
	ofPortErr error
	deleted   []string
	vlanPorts []string
	trunks    []string
	installed []zoneflows.FlowRule
}

func (c *ofPortController) InstallFlow(string, int, string, string) error { return nil }

func (c *ofPortController) InstallFlows(_ string, rules []zoneflows.FlowRule) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.installed = append(c.installed, rules...)
	return nil
}

func (c *ofPortController) DeleteFlow(string, string) error { return nil }

func (c *ofPortController) DeleteFlowsByPortKeepHold(bridgeName, portID string) error {
	return c.DeleteFlowsByPort(bridgeName, portID)
}
func (c *ofPortController) DeleteHoldFlow(string, string) error { return nil }

func (c *ofPortController) DeleteFlowsByPort(_ string, portID string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deleted = append(c.deleted, portID)
	return nil
}

func (c *ofPortController) ListFlows(string) ([]string, error) { return nil, nil }

func (c *ofPortController) SetPortVLAN(_ context.Context, portName string, _ int64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.vlanPorts = append(c.vlanPorts, portName)
	return nil
}

func (c *ofPortController) SetPortTrunk(_ context.Context, portName string, _ []uint16, _ uint16) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.trunks = append(c.trunks, portName)
	return nil
}

func (c *ofPortController) SetPortState(context.Context, string, ovs.PortState) error { return nil }

func (c *ofPortController) GetOFPort(_ context.Context, portName string) (int32, error) {
	if c.ofPortErr != nil {
		return 0, c.ofPortErr
	}
	n, ok := c.ofPorts[portName]
	if !ok {
		return -1, nil
	}
	return n, nil
}

func newOFPortZFM(t *testing.T, ctrl *ofPortController) *ZoneFlowManager {
	t.Helper()
	m, err := NewZoneFlowManager(ZoneFlowManagerConfig{
		BridgeName:     "br0",
		FlowController: ctrl,
		PortController: ctrl,
		Plan:           testPlan(t),
	})
	require.NoError(t, err)
	return m
}

// assertPortRules checks every installed rule that names an input port
// names OpenFlow port 7 and never the interface name.
func assertPortRules(t *testing.T, rules []zoneflows.FlowRule) {
	t.Helper()
	require.NotEmpty(t, rules)
	var portRules int
	for _, r := range rules {
		require.NotContains(t, r.Match, "in_port=tap0", "rule %q", r.Match)
		if strings.Contains(r.Match, "in_port=") {
			require.Contains(t, r.Match, "in_port=7", "rule %q", r.Match)
			portRules++
		}
	}
	require.NotZero(t, portRules)
}

func TestZoneFlowManager_ApplyZoneFlows_UsesOpenFlowPortNumber(t *testing.T) {
	for _, z := range []zone.Zone{zone.ZoneQuarantine, zone.ZoneProvisioning, zone.ZoneControlPlane} {
		t.Run(string(z), func(t *testing.T) {
			ctrl := &ofPortController{ofPorts: map[string]int32{"tap0": 7}}
			m := newOFPortZFM(t, ctrl)

			require.NoError(t, m.ApplyZoneFlows(context.Background(), "tap0", z))

			require.Equal(t, []string{"7"}, ctrl.deleted)
			require.Equal(t, []string{"tap0"}, ctrl.vlanPorts)
			assertPortRules(t, ctrl.installed)
			got, err := m.GetPortZone("tap0")
			require.NoError(t, err)
			require.Equal(t, z, got)
		})
	}
}

func TestZoneFlowManager_ApplyPortClassFlows_UsesOpenFlowPortNumber(t *testing.T) {
	ctrl := &ofPortController{ofPorts: map[string]int32{"tap0": 7}}
	m := newOFPortZFM(t, ctrl)

	require.NoError(t, m.ApplyPortClassFlows(context.Background(), "tap0", zone.PortClassHypervisor))

	require.Equal(t, []string{"7"}, ctrl.deleted)
	require.Equal(t, []string{"tap0"}, ctrl.trunks)
	assertPortRules(t, ctrl.installed)
}

func TestZoneFlowManager_RemoveFlows_UsesOpenFlowPortNumber(t *testing.T) {
	ctrl := &ofPortController{ofPorts: map[string]int32{"tap0": 7}}
	m := newOFPortZFM(t, ctrl)
	require.NoError(t, m.ApplyZoneFlows(context.Background(), "tap0", zone.ZoneQuarantine))
	ctrl.deleted = nil

	require.NoError(t, m.RemoveFlows("tap0"))

	require.Equal(t, []string{"7"}, ctrl.deleted)
	_, err := m.GetPortZone("tap0")
	require.Error(t, err)
}

func TestZoneFlowManager_NoOpenFlowPort_Errors(t *testing.T) {
	lookupErr := errors.New("no such interface")
	cases := map[string]*ofPortController{
		"lookup error": {ofPortErr: lookupErr},
		"unassigned":   {ofPorts: map[string]int32{}},
		"zero":         {ofPorts: map[string]int32{"tap0": 0}},
	}
	for name, ctrl := range cases {
		t.Run(name, func(t *testing.T) {
			m := newOFPortZFM(t, ctrl)
			ctx := context.Background()

			require.Error(t, m.ApplyZoneFlows(ctx, "tap0", zone.ZoneQuarantine))
			require.Error(t, m.ApplyPortClassFlows(ctx, "tap0", zone.PortClassHypervisor))
			require.Error(t, m.RemoveFlows("tap0"))
			require.Empty(t, ctrl.deleted)
			require.Empty(t, ctrl.installed)
			require.Empty(t, ctrl.vlanPorts)
		})
	}
}

// bridgeCheckController is an ofPortController that also answers which
// ports are on bridge br0.
type bridgeCheckController struct {
	*ofPortController
	onBridge map[string]bool
	checkErr error
}

func (c *bridgeCheckController) PortOnBridge(_ context.Context, bridge, port string) (bool, error) {
	if c.checkErr != nil {
		return false, c.checkErr
	}
	return bridge == "br0" && c.onBridge[port], nil
}

func newBridgeCheckZFM(t *testing.T, ctrl *bridgeCheckController) *ZoneFlowManager {
	t.Helper()
	m, err := NewZoneFlowManager(ZoneFlowManagerConfig{
		BridgeName:     "br0",
		FlowController: ctrl,
		PortController: ctrl,
		Plan:           testPlan(t),
	})
	require.NoError(t, err)
	return m
}

func TestZoneFlowManager_PortNotOnBridge_Refused(t *testing.T) {
	cases := map[string]*bridgeCheckController{
		"other bridge": {
			ofPortController: &ofPortController{ofPorts: map[string]int32{"tap9": 7}},
			onBridge:         map[string]bool{},
		},
		"check error": {
			ofPortController: &ofPortController{ofPorts: map[string]int32{"tap9": 7}},
			onBridge:         map[string]bool{"tap9": true},
			checkErr:         errors.New("ovsdb down"),
		},
	}
	for name, ctrl := range cases {
		t.Run(name, func(t *testing.T) {
			m := newBridgeCheckZFM(t, ctrl)
			ctx := context.Background()

			errs := []error{
				m.ApplyZoneFlows(ctx, "tap9", zone.ZoneQuarantine),
				m.ApplyPortClassFlows(ctx, "tap9", zone.PortClassHypervisor),
				m.RemoveFlows("tap9"),
			}
			for _, err := range errs {
				require.Error(t, err)
				if name == "other bridge" {
					require.ErrorContains(t, err, "not on bridge")
				}
			}
			require.Empty(t, ctrl.deleted)
			require.Empty(t, ctrl.installed)
			require.Empty(t, ctrl.vlanPorts)
			require.Empty(t, ctrl.trunks)
		})
	}

	t.Run("on bridge", func(t *testing.T) {
		ctrl := &bridgeCheckController{
			ofPortController: &ofPortController{ofPorts: map[string]int32{"tap0": 7}},
			onBridge:         map[string]bool{"tap0": true},
		}
		m := newBridgeCheckZFM(t, ctrl)
		require.NoError(t, m.ApplyZoneFlows(context.Background(), "tap0", zone.ZoneQuarantine))
		require.Contains(t, ctrl.deleted, "7")
	})
}

// partialInstallController is an ofPortController whose switch state is
// tracked: the port's VLAN and the live flows. With failInstall set, a
// batch install leaves its first rule on the switch and then fails, as the
// real OpenFlow client allows partial batch success.
type partialInstallController struct {
	*ofPortController
	vlans          map[string]int64
	trunks         map[string]trunkState
	live           []zoneflows.FlowRule
	passInstalls   int // let the next n non-empty batches through before failInstalls applies
	failInstalls   int // fail the next n non-empty InstallFlows batches
	failVLANAt     int // fail the n-th SetPortVLAN call (1-based); 0 never
	failVLANFrom   int // fail every SetPortVLAN call from the n-th on (1-based); 0 never
	vlanCalls      int
	partial        *zoneflows.FlowRule
	down           map[string]bool // admin state per port name; absent = up
	deletesWhileUp int             // DeleteFlowsByPort calls made while the port was up
	calls          []string        // flow and port-state calls in order (see record)
	failStateUp    bool            // SetPortState(Up) fails (the attempt is still recorded)
	failStateDown  bool            // SetPortState(Down) fails (the attempt is still recorded)
}

// testPortHoldCookie is the cookie of the OpenFlow drop that holds a port
// while its rules are replaced.
const testPortHoldCookie = zoneflows.PortHoldCookie

// isPortHold reports whether r is the hold drop of OpenFlow port ofPort.
func isPortHold(r zoneflows.FlowRule, ofPort string) bool {
	return r.Table == 0 && r.Priority == portBlockPriority && r.Match == "in_port="+ofPort &&
		r.Actions == "drop" && r.Cookie == testPortHoldCookie
}

// install adds rules as an OpenFlow add does: a rule with the same table,
// priority and match replaces the live one. The caller holds c.mu.
func (c *partialInstallController) install(rules []zoneflows.FlowRule) {
	for _, r := range rules {
		replaced := false
		for i, l := range c.live {
			if l.Table == r.Table && l.Priority == r.Priority && l.Match == r.Match {
				c.live[i] = r
				replaced = true
				break
			}
		}
		if !replaced {
			c.live = append(c.live, r)
		}
	}
}

// DeleteFlowsByPortKeepHold removes the port's live flows except its hold
// drop.
func (c *partialInstallController) DeleteFlowsByPortKeepHold(_ string, ofPort string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, "delete-port-keep-hold")
	for name, n := range c.ofPorts {
		if strconv.Itoa(int(n)) == ofPort && !c.down[name] {
			c.deletesWhileUp++
		}
	}
	kept := c.live[:0]
	for _, r := range c.live {
		if !matchesInPort(r.Match, ofPort) || isPortHold(r, ofPort) {
			kept = append(kept, r)
		}
	}
	c.live = kept
	return nil
}

// DeleteHoldFlow removes the port's hold drop.
func (c *partialInstallController) DeleteHoldFlow(_ string, ofPort string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, "release-hold")
	kept := c.live[:0]
	for _, r := range c.live {
		if !isPortHold(r, ofPort) {
			kept = append(kept, r)
		}
	}
	c.live = kept
	return nil
}

// SetPortState records the port's admin state, overriding the no-op of the
// embedded ofPortController.
func (c *partialInstallController) SetPortState(_ context.Context, portName string, s ovs.PortState) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, "state:"+string(s))
	if s == ovs.PortStateUp && c.failStateUp {
		return errors.New("set port up failed")
	}
	if s == ovs.PortStateDown && c.failStateDown {
		return errors.New("set port down failed")
	}
	if c.down == nil {
		c.down = map[string]bool{}
	}
	c.down[portName] = s == ovs.PortStateDown
	return nil
}

// trunkState is a port's trunk placement as OVSDB holds it.
type trunkState struct {
	allowed []uint16
	native  uint16
}

// SetPortTrunk records the port as a trunk; SetPortVLAN makes it an access
// port again, as the OVSDB controller clears trunks there.
func (c *partialInstallController) SetPortTrunk(_ context.Context, portName string, allowed []uint16, native uint16) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.trunks[portName] = trunkState{allowed: append([]uint16(nil), allowed...), native: native}
	delete(c.vlans, portName)
	return nil
}

func (c *partialInstallController) InstallFlows(bridge string, rules []zoneflows.FlowRule) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	// A hold drop is recorded on its own and is never failed or counted by
	// passInstalls/failInstalls, which count the rule batches of a move.
	if len(rules) == 1 && rules[0].Cookie == testPortHoldCookie {
		c.calls = append(c.calls, "hold:"+rules[0].Match)
		c.install(rules)
		return nil
	}
	c.calls = append(c.calls, "install")
	if c.passInstalls > 0 && len(rules) > 0 {
		c.passInstalls--
		c.install(rules)
		return nil
	}
	if c.failInstalls > 0 && len(rules) > 0 {
		c.failInstalls--
		r := rules[0]
		c.partial = &r
		c.install([]zoneflows.FlowRule{r})
		return errors.New("batch rejected after the first flow mod")
	}
	c.install(rules)
	return nil
}

func (c *partialInstallController) DeleteFlow(_ string, match string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	kept := c.live[:0]
	for _, r := range c.live {
		if r.Match != match {
			kept = append(kept, r)
		}
	}
	c.live = kept
	return nil
}

// DeleteFlowsByPort removes every live flow that matches on the port, as
// ovs-ofctl del-flows in_port=N does: the move really deletes the port's
// earlier rules, so a rollback that does not reinstall them leaves none.
func (c *partialInstallController) DeleteFlowsByPort(_ string, ofPort string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, "delete-port")
	for name, n := range c.ofPorts {
		if strconv.Itoa(int(n)) == ofPort && !c.down[name] {
			c.deletesWhileUp++
		}
	}
	kept := c.live[:0]
	for _, r := range c.live {
		if !matchesInPort(r.Match, ofPort) {
			kept = append(kept, r)
		}
	}
	c.live = kept
	return nil
}

func matchesInPort(match, ofPort string) bool {
	for _, field := range strings.Split(match, ",") {
		if strings.TrimSpace(field) == "in_port="+ofPort {
			return true
		}
	}
	return false
}

// portDropRules answers the live drop rules that match on OpenFlow port 7.
func portDropRules(c *partialInstallController) []zoneflows.FlowRule {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []zoneflows.FlowRule
	for _, r := range c.live {
		if r.Actions == "drop" && matchesInPort(r.Match, "7") {
			out = append(out, r)
		}
	}
	return out
}

func (c *partialInstallController) SetPortVLAN(_ context.Context, portName string, vlan int64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.vlanCalls++
	if c.failVLANAt != 0 && c.vlanCalls == c.failVLANAt {
		return errors.New("ovsdb unavailable")
	}
	if c.failVLANFrom != 0 && c.vlanCalls >= c.failVLANFrom {
		return errors.New("ovsdb unavailable")
	}
	c.vlans[portName] = vlan
	delete(c.trunks, portName)
	return nil
}

func newPartialInstallZFM(t *testing.T) (*partialInstallController, *ZoneFlowManager) {
	t.Helper()
	return newPartialInstallZFMWith(t, ZoneFlowManagerConfig{})
}

// newPartialInstallZFMWith builds the manager over a partial-install
// controller; cfg supplies the optional fields (Matrix, Zones).
func newPartialInstallZFMWith(t *testing.T, cfg ZoneFlowManagerConfig) (*partialInstallController, *ZoneFlowManager) {
	t.Helper()
	ctrl := &partialInstallController{
		ofPortController: &ofPortController{ofPorts: map[string]int32{"tap0": 7}},
		vlans:            map[string]int64{},
		trunks:           map[string]trunkState{},
	}
	cfg.BridgeName = "br0"
	cfg.FlowController = ctrl
	cfg.PortController = ctrl
	cfg.Plan = testPlan(t)
	m, err := NewZoneFlowManager(cfg)
	require.NoError(t, err)
	return ctrl, m
}

func TestZoneFlowManager_ApplyZoneFlows_InstallFailureRestoresPort(t *testing.T) {
	ctx := context.Background()
	ctrl, m := newPartialInstallZFM(t)
	require.NoError(t, m.ApplyZoneFlows(ctx, "tap0", zone.ZoneQuarantine))
	prevVLAN := ctrl.vlans["tap0"]
	prevLive := append([]zoneflows.FlowRule(nil), ctrl.live...)

	ctrl.failInstalls = 1
	err := m.ApplyZoneFlows(ctx, "tap0", zone.ZoneProvisioning)
	require.Error(t, err)

	require.Equal(t, prevVLAN, ctrl.vlans["tap0"], "the port is back on its previous VLAN")
	require.NotNil(t, ctrl.partial)
	// The rollback reinstalls the previous zone's rules, which may share a
	// rule with the failed batch: every live rule is a previous-zone rule.
	for _, r := range ctrl.live {
		require.Contains(t, prevLive, r, "a flow of the failed batch is still installed")
	}
	got, err := m.GetPortZone("tap0")
	require.NoError(t, err)
	require.Equal(t, zone.ZoneQuarantine, got)
	gotVLAN, err := m.GetPortVLAN("tap0")
	require.NoError(t, err)
	require.Equal(t, prevVLAN, int64(gotVLAN))
}

func TestZoneFlowManager_ApplyZoneFlows_RestoreFailureIsUnknownState(t *testing.T) {
	ctx := context.Background()
	ctrl, m := newPartialInstallZFM(t)
	require.NoError(t, m.ApplyZoneFlows(ctx, "tap0", zone.ZoneProvisioning))

	ctrl.failInstalls = 1
	ctrl.failVLANAt = 3 // 1: first apply, 2: the move, 3: the restore
	err := m.ApplyZoneFlows(ctx, "tap0", zone.ZoneControlPlane)
	require.ErrorIs(t, err, ErrPortStateUnknown)
	for _, r := range ctrl.live {
		require.NotEqual(t, *ctrl.partial, r, "a flow of the failed batch is still installed")
	}
	got, err := m.GetPortZone("tap0")
	require.NoError(t, err)
	require.Equal(t, zone.ZoneQuarantine, got, "the manager records the most restrictive zone")
}

// TestZoneFlowManager_ApplyZoneFlows_RollbackReinstallsPreviousZone pins
// #1896 Codex P1: the move deletes the port's rules before it installs the
// new template, so when that install fails part-way the rollback must
// reinstall the previous zone's rules; a quarantined port must not be left
// on its restricted VLAN with no drop rules.
func TestZoneFlowManager_ApplyZoneFlows_RollbackReinstallsPreviousZone(t *testing.T) {
	for _, prev := range []zone.Zone{zone.ZoneQuarantine, zone.ZoneProvisioning} {
		t.Run(string(prev), func(t *testing.T) {
			ctx := context.Background()
			ctrl, m := newPartialInstallZFM(t)
			require.NoError(t, m.ApplyZoneFlows(ctx, "tap0", prev))
			before := portDropRules(ctrl)
			require.NotEmpty(t, before, "the %s zone installs drop rules for the port", prev)

			ctrl.failInstalls = 1
			err := m.ApplyZoneFlows(ctx, "tap0", zone.ZoneControlPlane)
			require.ErrorIs(t, err, ErrFlowInstallFailed)
			require.NotErrorIs(t, err, ErrPortStateUnknown)

			after := portDropRules(ctrl)
			for _, r := range before {
				require.Contains(t, after, r, "the previous zone's drop rule is reinstalled")
			}
			got, err := m.GetPortZone("tap0")
			require.NoError(t, err)
			require.Equal(t, prev, got)
		})
	}
}

// TestZoneFlowManager_ApplyZoneFlows_FailedRestoreBlocksPort: when the
// previous zone's rules cannot be reinstalled either, the port is blocked by
// a drop-all that outranks every other rule, and the error is returned.
func TestZoneFlowManager_ApplyZoneFlows_FailedRestoreBlocksPort(t *testing.T) {
	ctx := context.Background()
	ctrl, m := newPartialInstallZFM(t)
	require.NoError(t, m.ApplyZoneFlows(ctx, "tap0", zone.ZoneQuarantine))

	ctrl.failInstalls = 2 // the new template, then the restore of the old one
	err := m.ApplyZoneFlows(ctx, "tap0", zone.ZoneControlPlane)
	require.ErrorIs(t, err, ErrFlowInstallFailed)
	require.ErrorIs(t, err, ErrPortStateUnknown)

	var block *zoneflows.FlowRule
	maxOther := 0
	for _, r := range portDropRules(ctrl) {
		if r.Match == "in_port=7" {
			r := r
			block = &r
		}
	}
	require.NotNil(t, block, "a drop-all for the port is installed")
	ctrl.mu.Lock()
	for _, r := range ctrl.live {
		if r != *block && r.Priority > maxOther {
			maxOther = r.Priority
		}
	}
	ctrl.mu.Unlock()
	require.Greater(t, block.Priority, maxOther, "the drop-all outranks every other rule")
	require.Equal(t, 0, block.Table)

	got, err := m.GetPortZone("tap0")
	require.NoError(t, err)
	require.Equal(t, zone.ZoneQuarantine, got)
}

// portRules answers every live rule that matches on OpenFlow port 7.
func portRules(c *partialInstallController) []zoneflows.FlowRule {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []zoneflows.FlowRule
	for _, r := range c.live {
		if matchesInPort(r.Match, "7") {
			out = append(out, r)
		}
	}
	return out
}

// TestZoneFlowManager_ReturnCTZoneReachesTemplatesAndMatrix covers the
// manager's one conntrack zone (Codex P1, #2541): ZoneFlowManagerConfig's
// ReturnCTZone reaches the default generator set's template return path and
// both matrix compilations (per-port and whole-bridge), so no conntrack
// action falls back to the datapath's zone 0.
func TestZoneFlowManager_ReturnCTZoneReachesTemplatesAndMatrix(t *testing.T) {
	zones := zone.Defaults()
	for i := range zones {
		if zones[i].Name == zone.ZoneHypervisor {
			zones[i].AllowTo = append(zones[i].AllowTo,
				zone.ZonePath{Zone: zone.ZoneStorage, Services: []string{"dns"}})
		}
	}
	const ctZone = 7
	ctrl, m := newPartialInstallZFMWith(t, ZoneFlowManagerConfig{
		Matrix:       zone.CompileMatrix(zones),
		Zones:        zones,
		ReturnCTZone: ctZone,
	})
	ctx := context.Background()
	require.NoError(t, m.ApplyZoneFlows(ctx, "tap0", zone.ZoneProvisioning))
	templateGates := 0
	for _, r := range portRules(ctrl) {
		if strings.HasPrefix(r.Actions, "ct(") {
			require.Contains(t, r.Actions, "zone=7", "template conntrack action outside the zone: %+v", r)
			templateGates++
		}
	}
	require.Positive(t, templateGates, "the provisioning template has no conntrack return path")

	require.NoError(t, m.ApplyZoneFlows(ctx, "tap0", zone.ZoneHypervisor))
	matrixGates := 0
	for _, r := range portRules(ctrl) {
		if strings.Contains(r.Actions, "ct(") {
			require.Contains(t, r.Actions, "zone=7", "matrix conntrack action outside the zone: %+v", r)
			matrixGates++
		}
	}
	require.Positive(t, matrixGates, "the per-port matrix tracks no service-scoped pair")

	bridgeGates := 0
	for _, r := range m.compileMatrixFlows() {
		if strings.Contains(r.Actions, "ct(") {
			require.Contains(t, r.Actions, "zone=7", "bridge matrix conntrack action outside the zone: %+v", r)
			bridgeGates++
		}
	}
	require.Positive(t, bridgeGates, "the bridge matrix tracks no service-scoped pair")
}

// TestZoneFlowManager_TemplateServersReachMatrix: a provisioning DNS server
// in the hypervisor zone, which the default matrix denies toward
// provisioning, gets reply tracking from that zone in both matrix
// compilations, keyed on the server's address (#2541, Codex P1 round 11).
func TestZoneFlowManager_TemplateServersReachMatrix(t *testing.T) {
	zones := zone.Defaults()
	_, m := newPartialInstallZFMWith(t, ZoneFlowManagerConfig{
		Matrix:       zone.CompileMatrix(zones),
		Zones:        zones,
		ReturnCTZone: 7,
	})
	hv, ok := sdn.NetworkSummaries(m.plan)[zone.ZoneHypervisor]
	require.True(t, ok, "the plan has no hypervisor network")
	server := net.IP(netip.MustParsePrefix(hv.Subnet).Addr().Next().Next().AsSlice())
	src := "nw_src=" + server.String()

	count := func(rules []zoneflows.FlowRule) int {
		n := 0
		for _, r := range rules {
			if strings.Contains(r.Match, src) {
				require.Contains(t, r.Match, "ct_state=", "untracked rule keyed on the server: %+v", r)
				n++
			}
		}
		return n
	}
	require.Zero(t, count(m.compileMatrixFlows()), "no server configured yet")

	m.AllowProvisioningServers(nil, []net.IP{server})
	require.Positive(t, count(m.compileMatrixFlows()), "the bridge matrix tracks no reply of the provisioning DNS server")
	require.Positive(t, count(m.compilePortMatrixFlows("tap0", zone.ZoneHypervisor)), "the per-port matrix tracks no reply of the provisioning DNS server")
}

// TestZoneFlowManager_ApplyZoneFlows_VLANFailureRestoresRules: the move
// deletes the port's rules, then SetPortVLAN fails. The previous zone's
// rules come back, or, when OVSDB stays down, the port is blocked; it is
// never left with no rules (fail closed, #1896 Codex).
func TestZoneFlowManager_ApplyZoneFlows_VLANFailureRestoresRules(t *testing.T) {
	t.Run("restore", func(t *testing.T) {
		ctx := context.Background()
		ctrl, m := newPartialInstallZFM(t)
		require.NoError(t, m.ApplyZoneFlows(ctx, "tap0", zone.ZoneProvisioning))
		before := portDropRules(ctrl)
		require.NotEmpty(t, before)

		// A move into a production zone is restored; a failed quarantine
		// move blocks instead (TestQuarantineMoveFailure_KeepsPortBlocked).
		ctrl.failVLANAt = ctrl.vlanCalls + 1
		err := m.ApplyZoneFlows(ctx, "tap0", zone.ZoneControlPlane)
		require.Error(t, err)
		require.NotErrorIs(t, err, ErrPortStateUnknown)

		after := portDropRules(ctrl)
		for _, r := range before {
			require.Contains(t, after, r, "the previous zone's drop rule is reinstalled")
		}
		got, err := m.GetPortZone("tap0")
		require.NoError(t, err)
		require.Equal(t, zone.ZoneProvisioning, got)
	})
	t.Run("block", func(t *testing.T) {
		ctx := context.Background()
		ctrl, m := newPartialInstallZFM(t)
		require.NoError(t, m.ApplyZoneFlows(ctx, "tap0", zone.ZoneProvisioning))

		// A production target rolls back; the rollback's VLAN restore
		// fails too, so the port is blocked with its state unknown.
		ctrl.failVLANFrom = ctrl.vlanCalls + 1
		err := m.ApplyZoneFlows(ctx, "tap0", zone.ZoneControlPlane)
		require.ErrorIs(t, err, ErrPortStateUnknown)

		var blocked bool
		for _, r := range portDropRules(ctrl) {
			if r.Match == "in_port=7" {
				blocked = true
			}
		}
		require.True(t, blocked, "a drop-all for the port is installed")
	})
}

// TestZoneFlowManager_ApplyZoneFlows_MatrixFailureFailsAndRollsBack: the
// inter-zone matrix is part of enforcement. A failed matrix batch fails
// the apply and the port returns to its previous zone (#1896 Codex).
// TestZoneFlowManager_ApplyZoneFlows_PortDownWhileRulesReplaced: a zone or
// class move deletes the port's rules only while the port is admin-down, so
// it never forwards with no enforcement rules; the port comes up after the
// new rules are installed and stays down when the move ends in a block
// (#1694 Codex P1).
func TestZoneFlowManager_ApplyZoneFlows_PortDownWhileRulesReplaced(t *testing.T) {
	t.Run("zone move", func(t *testing.T) {
		ctx := context.Background()
		ctrl, m := newPartialInstallZFM(t)
		require.NoError(t, m.ApplyZoneFlows(ctx, "tap0", zone.ZoneQuarantine))
		require.NoError(t, m.ApplyZoneFlows(ctx, "tap0", zone.ZoneControlPlane))
		require.Zero(t, ctrl.deletesWhileUp, "rules are deleted only while the port is down")
		require.False(t, ctrl.down["tap0"], "the port is up after a successful move")
	})
	t.Run("class move", func(t *testing.T) {
		ctx := context.Background()
		ctrl, m := newPartialInstallZFM(t)
		require.NoError(t, m.ApplyPortClassFlows(ctx, "tap0", zone.PortClassHypervisor))
		require.Zero(t, ctrl.deletesWhileUp, "rules are deleted only while the port is down")
		require.False(t, ctrl.down["tap0"], "the port is up after a successful class change")
	})
	t.Run("failed rollback blocks", func(t *testing.T) {
		ctx := context.Background()
		ctrl, m := newPartialInstallZFM(t)
		require.NoError(t, m.ApplyZoneFlows(ctx, "tap0", zone.ZoneProvisioning))
		// A production target rolls back; the rollback's VLAN restore
		// fails too, so the port is blocked with its state unknown.
		ctrl.failVLANFrom = ctrl.vlanCalls + 1
		err := m.ApplyZoneFlows(ctx, "tap0", zone.ZoneControlPlane)
		require.ErrorIs(t, err, ErrPortStateUnknown)
		require.Zero(t, ctrl.deletesWhileUp, "rules are deleted only while the port is down")
		require.True(t, ctrl.down["tap0"], "a blocked port stays down")
	})
}

func TestZoneFlowManager_ApplyZoneFlows_MatrixFailureFailsAndRollsBack(t *testing.T) {
	ctx := context.Background()
	defaults := zone.Defaults()
	ctrl, m := newPartialInstallZFMWith(t, ZoneFlowManagerConfig{
		Matrix: zone.CompileMatrix(defaults),
		Zones:  defaults,
	})
	require.NoError(t, m.ApplyZoneFlows(ctx, "tap0", zone.ZoneQuarantine))
	before := portRules(ctrl)
	require.NotEmpty(t, before)
	prevVLAN, err := m.GetPortVLAN("tap0")
	require.NoError(t, err)

	ctrl.passInstalls = 1 // the new template
	ctrl.failInstalls = 1 // the matrix batch
	err = m.ApplyZoneFlows(ctx, "tap0", zone.ZoneControlPlane)
	require.ErrorIs(t, err, ErrFlowInstallFailed)
	require.NotErrorIs(t, err, ErrPortStateUnknown)

	after := portRules(ctrl)
	for _, r := range before {
		require.Contains(t, after, r, "the previous zone's rule is reinstalled")
	}
	for _, r := range after {
		require.Contains(t, before, r, "no rule of the failed move stays on the port")
	}
	got, err := m.GetPortZone("tap0")
	require.NoError(t, err)
	require.Equal(t, zone.ZoneQuarantine, got)
	require.Equal(t, int64(prevVLAN), ctrl.vlans["tap0"])
}

// TestZoneFlowManager_RollbackPreservesTrunkPlacement: a failed move
// restores the port class, allowed VLANs, native VLAN and rules the port
// had, whether it was a trunk or an access port (#1896 Codex).
func TestZoneFlowManager_RollbackPreservesTrunkPlacement(t *testing.T) {
	t.Run("zone move from a trunk", func(t *testing.T) {
		ctx := context.Background()
		ctrl, m := newPartialInstallZFM(t)
		require.NoError(t, m.ApplyPortClassFlows(ctx, "tap0", zone.PortClassHypervisor))
		trunk, ok := ctrl.trunks["tap0"]
		require.True(t, ok)
		before := portRules(ctrl)
		require.NotEmpty(t, before)

		ctrl.failInstalls = 1
		err := m.ApplyZoneFlows(ctx, "tap0", zone.ZoneControlPlane)
		require.ErrorIs(t, err, ErrFlowInstallFailed)
		require.NotErrorIs(t, err, ErrPortStateUnknown)

		require.Equal(t, trunk, ctrl.trunks["tap0"], "the trunk VLANs and native VLAN are restored")
		after := portRules(ctrl)
		for _, r := range before {
			require.Contains(t, after, r, "the trunk's rule is reinstalled")
		}
		c, err := m.GetPortClass("tap0")
		require.NoError(t, err)
		require.Equal(t, zone.PortClassHypervisor, c)
	})
	t.Run("class move from an access port", func(t *testing.T) {
		ctx := context.Background()
		ctrl, m := newPartialInstallZFM(t)
		require.NoError(t, m.ApplyZoneFlows(ctx, "tap0", zone.ZoneQuarantine))
		prevVLAN, err := m.GetPortVLAN("tap0")
		require.NoError(t, err)
		before := portRules(ctrl)
		require.NotEmpty(t, before)

		ctrl.failInstalls = 1
		err = m.ApplyPortClassFlows(ctx, "tap0", zone.PortClassHypervisor)
		require.ErrorIs(t, err, ErrFlowInstallFailed)
		require.NotErrorIs(t, err, ErrPortStateUnknown)

		_, trunked := ctrl.trunks["tap0"]
		require.False(t, trunked, "the port is an access port again")
		require.Equal(t, int64(prevVLAN), ctrl.vlans["tap0"])
		after := portRules(ctrl)
		for _, r := range before {
			require.Contains(t, after, r, "the access zone's rule is reinstalled")
		}
		got, err := m.GetPortZone("tap0")
		require.NoError(t, err)
		require.Equal(t, zone.ZoneQuarantine, got)
		_, err = m.GetPortClass("tap0")
		require.Error(t, err)
	})
}

// snapshotCalls answers the recorded calls and the live rules.
func snapshotCalls(c *partialInstallController) ([]string, []zoneflows.FlowRule) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.calls...), append([]zoneflows.FlowRule(nil), c.live...)
}

func lastIndex(calls []string, call string) int {
	for i := len(calls) - 1; i >= 0; i-- {
		if calls[i] == call {
			return i
		}
	}
	return -1
}

// TestApplyZoneFlows_HoldDropBeforeDelete checks a port whose rules are
// replaced is held by a barrier-confirmed top-priority OpenFlow drop, not
// only admin-down (admin_state does not stop forwarding): the hold is
// installed before the per-port delete, that delete keeps it, and it goes
// only after the new rules are installed (#1694 Codex r3 P1).
func TestApplyZoneFlows_HoldDropBeforeDelete(t *testing.T) {
	check := func(t *testing.T, calls []string, live []zoneflows.FlowRule) {
		t.Helper()
		hold := slices.Index(calls, "hold:in_port=7")
		require.GreaterOrEqual(t, hold, 0, "the port is held by an OpenFlow drop: %v", calls)
		require.NotContains(t, calls, "delete-port", "the per-port delete keeps the hold: %v", calls)
		del := slices.Index(calls, "delete-port-keep-hold")
		require.Greater(t, del, hold, "the hold is installed before the port's rules are deleted: %v", calls)
		lastInstall := lastIndex(calls, "install")
		require.Greater(t, lastInstall, del, "the new rules are installed after the delete: %v", calls)
		up := lastIndex(calls, "state:"+string(ovs.PortStateUp))
		require.Greater(t, up, lastInstall, "the port comes up only after the new rules are installed: %v", calls)
		release := slices.Index(calls, "release-hold")
		require.Greater(t, release, up, "the hold goes only after the port is up: %v", calls)
		for _, r := range live {
			require.False(t, isPortHold(r, "7"), "the hold is removed after the move")
		}
	}
	t.Run("zone move", func(t *testing.T) {
		ctx := context.Background()
		ctrl, m := newPartialInstallZFM(t)
		require.NoError(t, m.ApplyZoneFlows(ctx, "tap0", zone.ZoneQuarantine))
		ctrl.mu.Lock()
		ctrl.calls = nil
		ctrl.mu.Unlock()
		require.NoError(t, m.ApplyZoneFlows(ctx, "tap0", zone.ZoneControlPlane))
		calls, live := snapshotCalls(ctrl)
		check(t, calls, live)
	})
	t.Run("class move", func(t *testing.T) {
		ctx := context.Background()
		ctrl, m := newPartialInstallZFM(t)
		require.NoError(t, m.ApplyPortClassFlows(ctx, "tap0", zone.PortClassHypervisor))
		calls, live := snapshotCalls(ctrl)
		check(t, calls, live)
	})
}

// TestApplyZoneFlows_PortUpFailureKeepsHold: a failed SetPortState(Up) after
// the new rules are installed keeps the OpenFlow hold drop, so the port never
// forwards in a zone the caller records as failed (Codex P1, fail closed).
func TestApplyZoneFlows_PortUpFailureKeepsHold(t *testing.T) {
	check := func(t *testing.T, err error, ctrl *partialInstallController) {
		t.Helper()
		require.Error(t, err)
		calls, live := snapshotCalls(ctrl)
		require.Contains(t, calls, "state:"+string(ovs.PortStateUp), "the port-up attempt was made: %v", calls)
		require.NotContains(t, calls, "release-hold", "a failed port-up keeps the hold: %v", calls)
		held := 0
		for _, r := range live {
			if isPortHold(r, "7") {
				held++
			}
		}
		require.Equal(t, 1, held, "the port hold drop stays installed")
	}
	t.Run("zone move", func(t *testing.T) {
		ctx := context.Background()
		ctrl, m := newPartialInstallZFM(t)
		require.NoError(t, m.ApplyZoneFlows(ctx, "tap0", zone.ZoneQuarantine))
		ctrl.mu.Lock()
		ctrl.calls = nil
		ctrl.failStateUp = true
		ctrl.mu.Unlock()
		err := m.ApplyZoneFlows(ctx, "tap0", zone.ZoneControlPlane)
		check(t, err, ctrl)
	})
	t.Run("class move", func(t *testing.T) {
		ctx := context.Background()
		ctrl, m := newPartialInstallZFM(t)
		ctrl.mu.Lock()
		ctrl.failStateUp = true
		ctrl.mu.Unlock()
		err := m.ApplyPortClassFlows(ctx, "tap0", zone.PortClassHypervisor)
		check(t, err, ctrl)
	})
}

// TestRollbackFailure_KeepsHoldDrop checks a move whose install and rollback
// both fail leaves the port dropping in OpenFlow: the hold is never removed.
func TestRollbackFailure_KeepsHoldDrop(t *testing.T) {
	ctx := context.Background()
	ctrl, m := newPartialInstallZFM(t)
	require.NoError(t, m.ApplyZoneFlows(ctx, "tap0", zone.ZoneQuarantine))
	ctrl.mu.Lock()
	ctrl.calls = nil
	ctrl.failInstalls = 2 // the new template, then the restore of the old one
	ctrl.mu.Unlock()

	err := m.ApplyZoneFlows(ctx, "tap0", zone.ZoneControlPlane)
	require.ErrorIs(t, err, ErrPortStateUnknown)

	calls, live := snapshotCalls(ctrl)
	require.Contains(t, calls, "hold:in_port=7", "the port is held by an OpenFlow drop")
	require.NotContains(t, calls, "release-hold", "a failed rollback keeps the hold")
	require.NotContains(t, calls, "delete-port", "a failed rollback keeps the hold")
	dropping := false
	for _, r := range live {
		if r.Table == 0 && r.Priority == portBlockPriority && r.Match == "in_port=7" && r.Actions == "drop" {
			dropping = true
		}
	}
	require.True(t, dropping, "a top-priority drop for the port stays installed")
	require.True(t, ctrl.down["tap0"], "a blocked port stays down")
}

// TestApplyZoneFlows_PortDownFailureKeepsExistingDrop checks a retried move
// whose SetPortState(Down) fails keeps a block or hold drop that was already
// installed for the port: the hold replaces the block in OpenFlow, so lifting
// it would let a blocked port forward (#2541 Codex P1). A port that was not
// dropping gets its hold lifted as before.
func TestApplyZoneFlows_PortDownFailureKeepsExistingDrop(t *testing.T) {
	dropping := func(live []zoneflows.FlowRule) bool {
		for _, r := range live {
			if r.Table == 0 && r.Priority == portBlockPriority && r.Match == "in_port=7" && r.Actions == "drop" {
				return true
			}
		}
		return false
	}
	retry := func(t *testing.T, ctrl *partialInstallController, m *ZoneFlowManager) error {
		t.Helper()
		ctrl.mu.Lock()
		ctrl.calls = nil
		ctrl.failStateUp = false
		ctrl.failStateDown = true
		ctrl.mu.Unlock()
		return m.ApplyZoneFlows(context.Background(), "tap0", zone.ZoneControlPlane)
	}
	t.Run("after failed rollback", func(t *testing.T) {
		ctx := context.Background()
		ctrl, m := newPartialInstallZFM(t)
		require.NoError(t, m.ApplyZoneFlows(ctx, "tap0", zone.ZoneQuarantine))
		ctrl.mu.Lock()
		ctrl.failInstalls = 2 // the new template, then the restore of the old one
		ctrl.mu.Unlock()
		require.ErrorIs(t, m.ApplyZoneFlows(ctx, "tap0", zone.ZoneControlPlane), ErrPortStateUnknown)

		require.Error(t, retry(t, ctrl, m))
		calls, live := snapshotCalls(ctrl)
		require.NotContains(t, calls, "release-hold", "a blocked port keeps its drop: %v", calls)
		require.True(t, dropping(live), "the blocked port's in_port drop stays installed")
	})
	t.Run("after failed release", func(t *testing.T) {
		ctx := context.Background()
		ctrl, m := newPartialInstallZFM(t)
		require.NoError(t, m.ApplyZoneFlows(ctx, "tap0", zone.ZoneQuarantine))
		ctrl.mu.Lock()
		ctrl.failStateUp = true
		ctrl.mu.Unlock()
		require.Error(t, m.ApplyZoneFlows(ctx, "tap0", zone.ZoneControlPlane))

		require.Error(t, retry(t, ctrl, m))
		calls, live := snapshotCalls(ctrl)
		require.NotContains(t, calls, "release-hold", "a held port keeps its drop: %v", calls)
		require.True(t, dropping(live), "the held port's in_port drop stays installed")
	})
	t.Run("clean port", func(t *testing.T) {
		ctx := context.Background()
		ctrl, m := newPartialInstallZFM(t)
		require.NoError(t, m.ApplyZoneFlows(ctx, "tap0", zone.ZoneQuarantine))

		require.Error(t, retry(t, ctrl, m))
		calls, live := snapshotCalls(ctrl)
		require.Contains(t, calls, "release-hold", "a clean port gets its hold lifted: %v", calls)
		require.False(t, dropping(live), "a clean port keeps forwarding on its current rules")
	})
}

// TestApplyZoneFlows_QuarantinePortDownFailureKeepsHold checks an admitted
// production port moved to quarantine (failed attestation) whose
// SetPortState(Down) fails keeps its hold drop: lifting it would leave the
// device its production access (docs/SPEC.md: quarantine, remediate or
// disconnect; #2541 Codex P1).
func TestApplyZoneFlows_QuarantinePortDownFailureKeepsHold(t *testing.T) {
	ctx := context.Background()
	ctrl, m := newPartialInstallZFM(t)
	require.NoError(t, m.ApplyZoneFlows(ctx, "tap0", zone.ZoneControlPlane))
	ctrl.mu.Lock()
	ctrl.calls = nil
	ctrl.failStateDown = true
	ctrl.mu.Unlock()

	err := m.ApplyZoneFlows(ctx, "tap0", zone.ZoneQuarantine)
	require.ErrorIs(t, err, ErrPortStateUnknown)

	calls, live := snapshotCalls(ctrl)
	require.Contains(t, calls, "hold:in_port=7", "the port is held by an OpenFlow drop: %v", calls)
	require.NotContains(t, calls, "release-hold", "a failed quarantine move keeps the hold: %v", calls)
	held := 0
	for _, r := range live {
		if isPortHold(r, "7") {
			held++
		}
	}
	require.Equal(t, 1, held, "the port's top-priority drop stays installed")

	// A retry that still cannot set the port down keeps the drop too.
	ctrl.mu.Lock()
	ctrl.calls = nil
	ctrl.mu.Unlock()
	require.Error(t, m.ApplyZoneFlows(ctx, "tap0", zone.ZoneQuarantine))
	calls, _ = snapshotCalls(ctrl)
	require.NotContains(t, calls, "release-hold", "the retry keeps the hold: %v", calls)
}
