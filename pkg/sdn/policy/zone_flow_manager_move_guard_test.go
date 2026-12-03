package policy

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy/zoneflows"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
)

// moveGuardController records the order of the delete, install and guard
// removal calls a zone move makes.
type moveGuardController struct {
	*ofPortController
	ops []string
}

func (c *moveGuardController) DeleteFlowsByPort(bridge, portID string) error {
	c.ops = append(c.ops, "delete-port:"+portID)
	return c.ofPortController.DeleteFlowsByPort(bridge, portID)
}

func (c *moveGuardController) InstallFlows(bridge string, rules []zoneflows.FlowRule) error {
	for _, r := range rules {
		if r.Cookie == ZoneMoveCookie {
			c.ops = append(c.ops, "guard:"+r.Match+":"+r.Actions)
			continue
		}
	}
	if len(rules) > 0 && rules[0].Cookie != ZoneMoveCookie {
		c.ops = append(c.ops, "install")
	}
	return c.ofPortController.InstallFlows(bridge, rules)
}

func (c *moveGuardController) DeleteFlow(_ string, match string) error {
	c.ops = append(c.ops, "delete:"+match)
	return nil
}

// TestApplyZoneFlows_HoldsDropDuringMove proves a zone move holds a
// high-priority drop-all with its own cookie on the port from the delete of
// its old rules until the new rules are installed, and then removes only
// that drop (#2590 Codex item 2).
func TestApplyZoneFlows_HoldsDropDuringMove(t *testing.T) {
	ctrl := &moveGuardController{ofPortController: &ofPortController{ofPorts: map[string]int32{"tap0": 7}}}
	m, err := NewZoneFlowManager(ZoneFlowManagerConfig{
		BridgeName:     "br0",
		FlowController: ctrl,
		PortController: ctrl,
		Plan:           testPlan(t),
	})
	require.NoError(t, err)

	require.NoError(t, m.ApplyZoneFlows(context.Background(), "tap0", zone.ZoneQuarantine))

	require.GreaterOrEqual(t, len(ctrl.ops), 4)
	assert.Equal(t, "delete-port:7", ctrl.ops[0])
	assert.Equal(t, "guard:in_port=7:drop", ctrl.ops[1], "the guard goes in right after the delete")
	assert.Contains(t, ctrl.ops[2:len(ctrl.ops)-1], "install")
	assert.Equal(t, "delete:table=0,cookie="+ZoneMoveCookie+",in_port=7", ctrl.ops[len(ctrl.ops)-1],
		"the guard is removed, by its cookie, after the new rules")

	guard := zoneMoveGuardRule("7")
	assert.Greater(t, guard.Priority, 60000)
	assert.Less(t, guard.Priority, portBlockPriority)
}
