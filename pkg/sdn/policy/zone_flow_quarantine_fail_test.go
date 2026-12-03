package policy

import (
	"context"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy/zoneflows"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
	"github.com/stretchr/testify/require"
)

// TestQuarantineMoveFailure_KeepsPortBlocked pins #2541 Codex P1: a failed
// move into the quarantine zone never restores the device's earlier
// production placement or rules. The port keeps its hold (admin-down), gets
// the top-priority block drop, and is recorded as quarantined, whether the
// template, the matrix or the VLAN update failed, from a trunk or an access
// port.
func TestQuarantineMoveFailure_KeepsPortBlocked(t *testing.T) {
	defaults := zone.Defaults()
	cases := []struct {
		name  string
		trunk bool
		fail  func(c *partialInstallController)
	}{
		{"trunk, template fails", true, func(c *partialInstallController) { c.failInstalls = 1 }},
		{"trunk, matrix fails", true, func(c *partialInstallController) { c.passInstalls = 1; c.failInstalls = 1 }},
		{"trunk, VLAN update fails", true, func(c *partialInstallController) { c.failVLANAt = c.vlanCalls + 1 }},
		{"access, template fails", false, func(c *partialInstallController) { c.failInstalls = 1 }},
		{"access, VLAN update fails", false, func(c *partialInstallController) { c.failVLANAt = c.vlanCalls + 1 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			ctrl, m := newPartialInstallZFMWith(t, ZoneFlowManagerConfig{
				Matrix: zone.CompileMatrix(defaults),
				Zones:  defaults,
			})
			if tc.trunk {
				require.NoError(t, m.ApplyPortClassFlows(ctx, "tap0", zone.PortClassHypervisor))
			} else {
				require.NoError(t, m.ApplyZoneFlows(ctx, "tap0", zone.ZoneControlPlane))
			}
			production := portRules(ctrl)
			require.NotEmpty(t, production)
			trunkBefore, wasTrunk := ctrl.trunks["tap0"]

			ctrl.mu.Lock()
			ctrl.calls = nil
			tc.fail(ctrl)
			ctrl.mu.Unlock()
			err := m.ApplyZoneFlows(ctx, "tap0", zone.ZoneQuarantine)
			require.Error(t, err)

			calls, live := snapshotCalls(ctrl)
			require.NotContains(t, calls, "release-hold", "a failed quarantine move keeps the hold: %v", calls)
			require.NotContains(t, calls, "state:"+string(ovs.PortStateUp), "the port is never brought up: %v", calls)
			require.True(t, ctrl.down["tap0"], "the port stays admin-down")
			blocked := false
			for _, r := range live {
				if r.Table == 0 && r.Priority == portBlockPriority && r.Match == "in_port=7" && r.Actions == "drop" {
					blocked = true
				}
			}
			require.True(t, blocked, "a top-priority drop for the port is installed")
			for _, r := range production {
				if r.Actions == "drop" {
					continue
				}
				require.NotContains(t, live, r, "a production rule of the port is restored")
			}
			if wasTrunk {
				if now, ok := ctrl.trunks["tap0"]; ok {
					require.NotEqual(t, trunkBefore, now, "the production trunk is restored")
				}
			}
			got, err := m.GetPortZone("tap0")
			require.NoError(t, err)
			require.Equal(t, zone.ZoneQuarantine, got)
			_, err = m.GetPortClass("tap0")
			require.Error(t, err, "the port no longer records its production class")
		})
	}
}

// TestQuarantineMoveFailure_OwnerQuarantineZone: the zone carrying the
// quarantine lifecycle role is the one a failed move never rolls back from.
func TestQuarantineMoveFailure_OwnerQuarantineZone(t *testing.T) {
	m := &ZoneFlowManager{zones: zone.Defaults()}
	require.True(t, m.isQuarantineZone(zone.ZoneQuarantine))
	require.False(t, m.isQuarantineZone(zone.ZoneControlPlane))
	require.True(t, (&ZoneFlowManager{}).isQuarantineZone(zone.ZoneQuarantine),
		"with no zone config the built-in quarantine zone is used")
}

// encoderController records the engine's single-flow installs and per-port
// deletes and refuses any match the OpenFlow encoder cannot encode, as the
// real OVS flow client does for a non-numeric in_port.
type encoderController struct {
	*partialInstallController
	engineMatches []string
	engineDeletes []string
}

func (c *encoderController) InstallFlow(_ string, priority int, match, actions string) error {
	if _, err := ovs.CanonicalMatch(match); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.engineMatches = append(c.engineMatches, match)
	c.install([]zoneflows.FlowRule{{Priority: priority, Match: match, Actions: actions}})
	return nil
}

func (c *encoderController) DeleteFlowsByPort(bridge, ofPort string) error {
	if _, err := ovs.CanonicalMatch("in_port=" + ofPort); err != nil {
		return err
	}
	c.mu.Lock()
	c.engineDeletes = append(c.engineDeletes, ofPort)
	c.mu.Unlock()
	return c.partialInstallController.DeleteFlowsByPort(bridge, ofPort)
}

func newEncoderEngine(t *testing.T) (*encoderController, *Engine) {
	t.Helper()
	inner, _ := newPartialInstallZFM(t)
	ctrl := &encoderController{partialInstallController: inner}
	zfm, err := NewZoneFlowManager(ZoneFlowManagerConfig{
		BridgeName:     "br0",
		FlowController: ctrl,
		PortController: ctrl,
		Plan:           testPlan(t),
	})
	require.NoError(t, err)
	e, err := NewEngine(Config{
		BridgeName:      "br0",
		FlowController:  ctrl,
		PortController:  ctrl,
		ZoneFlowManager: zfm,
	})
	require.NoError(t, err)
	require.NoError(t, e.ApplyPolicy("tap0", &PortPolicy{TenantID: "t1", Zone: zone.ZoneControlPlane}))
	return ctrl, e
}

// TestEngine_AdmittedNamedPort_BlocksAndRevokes pins #2541 Codex P1: a port
// admitted by its interface name (tap0) through the ZoneFlowManager is
// blocked, expired, revoked and removed by its OpenFlow number, so each
// drop and delete passes the real OpenFlow encoder.
func TestEngine_AdmittedNamedPort_BlocksAndRevokes(t *testing.T) {
	checkMatches := func(t *testing.T, ctrl *encoderController) {
		t.Helper()
		require.NotEmpty(t, ctrl.engineMatches)
		for _, match := range ctrl.engineMatches {
			require.True(t, matchesInPort(match, "7"), "engine rule %q matches OpenFlow port 7", match)
		}
	}
	t.Run("block", func(t *testing.T) {
		ctrl, e := newEncoderEngine(t)
		require.NoError(t, e.BlockPort("tap0"))
		checkMatches(t, ctrl)
		require.True(t, ctrl.down["tap0"], "the blocked port is admin-down by name")
	})
	t.Run("certificate expired", func(t *testing.T) {
		ctrl, e := newEncoderEngine(t)
		require.NoError(t, e.OnCertificateExpired("tap0"))
		require.Contains(t, ctrl.engineDeletes, "7")
		checkMatches(t, ctrl)
	})
	t.Run("certificate revoked", func(t *testing.T) {
		ctrl, e := newEncoderEngine(t)
		require.NoError(t, e.OnCertificateRevoked("tap0"))
		require.Contains(t, ctrl.engineDeletes, "7")
		checkMatches(t, ctrl)
	})
	t.Run("remove policy", func(t *testing.T) {
		ctrl, e := newEncoderEngine(t)
		require.NoError(t, e.RemovePolicy("tap0"))
		require.NotEmpty(t, ctrl.engineDeletes)
		for _, p := range ctrl.engineDeletes {
			require.Equal(t, "7", p, "every per-port delete names the OpenFlow port")
		}
	})
	t.Run("port gone", func(t *testing.T) {
		ctrl, e := newEncoderEngine(t)
		delete(ctrl.ofPorts, "tap0")
		require.ErrorIs(t, e.BlockPort("tap0"), ErrFlowInstallFailed)
		require.True(t, ctrl.down["tap0"], "a port whose drop cannot be matched is still taken down")
	})
}
