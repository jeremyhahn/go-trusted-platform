package policy

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy/zoneflows"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
)

// A failed VLAN write on a port that already enforces a zone takes the port
// down (it neither sends nor receives), leaves only the top-priority drop of
// what it sends, and forgets the zone; the next complete policy brings the
// port back up without the drop.
func TestApplyZoneFlows_VLANWriteFailureOnEnforcedPortFailsClosed(t *testing.T) {
	ctrl := newZoneTestController()
	m := newZFMWithMatrix(t, ctrl)
	ctx := context.Background()
	require.NoError(t, m.ApplyZoneFlows(ctx, "eth0", zone.ZoneProvisioning))

	ctrl.setVLANErr = &MessageError{Msg: "ovsdb refused the tag"}
	err := m.ApplyZoneFlows(ctx, "eth0", zone.ZoneQuarantine)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "set port VLAN")

	assertPortDown(t, ctrl, 0)
	assertPortBlockedOnly(t, ctrl)
	_, zerr := m.GetPortZone("eth0")
	assert.Error(t, zerr, "the failed port reports no zone")

	// Recovery: a complete policy lifts the block.
	ctrl.setVLANErr = nil
	require.NoError(t, m.ApplyZoneFlows(ctx, "eth0", zone.ZoneQuarantine))
	ctrl.mu.Lock()
	last := ctrl.portStates[len(ctrl.portStates)-1]
	ctrl.mu.Unlock()
	assert.Equal(t, ovs.PortStateUp, last, "the complete policy brings the port up")
	flows, lerr := ctrl.ListFlows("br0")
	require.NoError(t, lerr)
	drop := fmt.Sprintf("p=%d in_port=%s -> drop", failClosedBlockPriority, testOFPort)
	assert.NotContains(t, flows, drop, "the fail-closed drop is gone with the complete policy")
}

// A failed deletion of the old zone's rules never reaches the VLAN write:
// the port is taken down and blocked at top priority above whatever old
// rules survived, and its zone is forgotten.
func TestApplyZoneFlows_DeleteFailureOnEnforcedPortFailsClosed(t *testing.T) {
	ctrl := newZoneTestController()
	m := newZFMWithMatrix(t, ctrl)
	ctx := context.Background()
	require.NoError(t, m.ApplyZoneFlows(ctx, "eth0", zone.ZoneProvisioning))
	vlanWrites := len(ctrl.vlanCalls)

	ctrl.deleteErr = &MessageError{Msg: "switch refused the delete"}
	err := m.ApplyZoneFlows(ctx, "eth0", zone.ZoneQuarantine)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "delete port flows")

	assert.Len(t, ctrl.vlanCalls, vlanWrites, "the VLAN is not changed under stale rules")
	assertPortDown(t, ctrl, 0)
	flows, lerr := ctrl.ListFlows("br0")
	require.NoError(t, lerr)
	drop := fmt.Sprintf("p=%d in_port=%s -> drop", failClosedBlockPriority, testOFPort)
	assert.Contains(t, flows, drop, "the port is blocked above the rules that survived")
	_, zerr := m.GetPortZone("eth0")
	assert.Error(t, zerr)
}

// bridgePortsClient is an OVS client whose ports live on named bridges.
type bridgePortsClient struct {
	portUpdateRecorder
	bridges map[string][]string
	ofports map[string]int32
}

func (c *bridgePortsClient) ListPorts(_ context.Context, bridge string) ([]*ovs.Port, error) {
	var out []*ovs.Port
	for _, name := range c.bridges[bridge] {
		out = append(out, &ovs.Port{Name: name})
	}
	return out, nil
}

func (c *bridgePortsClient) GetOFPort(_ context.Context, name string) (int32, error) {
	return c.ofports[name], nil
}

// A port of another bridge is refused before its VLAN is written, and a
// numeric port name resolves to its own OpenFlow number, not to the number
// it spells.
func TestApplyZoneFlows_PortResolvedOnItsOwnBridge(t *testing.T) {
	client := &bridgePortsClient{
		bridges: map[string][]string{"br-prov": {"tap-client"}, "br0": {"5"}},
		ofports: map[string]int32{"tap-client": 3, "5": 9},
	}
	c := &OVSFlowController{client: client}
	m, err := NewZoneFlowManager(ZoneFlowManagerConfig{
		BridgeName:     "br0",
		FlowController: c,
		PortController: c,
		Plan:           testPlan(t),
	})
	require.NoError(t, err)

	err = m.ApplyZoneFlows(context.Background(), "tap-client", zone.ZoneQuarantine)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not on bridge br0")
	assert.Empty(t, client.updates, "the other bridge's port keeps its VLAN")

	port, err := m.flowPort(context.Background(), "5")
	require.NoError(t, err)
	assert.Equal(t, "9", port, "a numeric name is resolved, not taken as its number")
}

// Every rule a zone change installs on an access port (the complete
// template, the matrix rules and the fail-closed drop) is accepted by the
// native OpenFlow encoder: registration requires the quarantine rules, so
// one the encoder refuses would fail every registration.
func TestApplyZoneFlows_GeneratedRulesEncodeNatively(t *testing.T) {
	m := newZFMWithMatrix(t, newZoneTestController())
	zones := []zone.Zone{
		zone.ZoneQuarantine, zone.ZoneProvisioning, zone.ZoneControlPlane,
		zone.ZoneManagement, zone.ZoneStorage, zone.ZoneBackup,
	}
	for _, z := range zones {
		vlan, err := m.resolveVLAN(z)
		require.NoError(t, err, z)
		rules := m.generators.Generate(testOFPort, z, zoneflows.Untagged(vlan))
		require.NotEmpty(t, rules, z)
		rules = append(rules, m.compileMatrixFlows()...)
		rules = append(rules, m.compilePortMatrixFlows(testOFPort, z)...)
		rules = append(rules, zoneflows.FlowRule{Priority: failClosedBlockPriority, Match: "in_port=" + testOFPort, Actions: "drop"})
		for _, r := range rules {
			fm := &ovs.FlowMod{Table: r.Table, Priority: r.Priority, Match: r.Match, Actions: r.Actions, Cookie: r.Cookie}
			assert.NoError(t, ovs.ValidateFlowMod(fm), "%s: p=%d %s -> %s cookie=%q", z, r.Priority, r.Match, r.Actions, r.Cookie)
		}
	}
}
