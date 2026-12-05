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

package daemon

import (
	"context"
	"fmt"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func newPolicyFlowsService(t *testing.T) (*SDNService, *ConfigurableMockOVSClient) {
	t.Helper()
	mockClient := NewConfigurableMockOVSClient()
	svc := newTestSDNService(mockClient)
	svc.bridges["br0"] = &bridgeResource{id: "uuid-br0", name: "br0"}
	return svc, mockClient
}

// A policy whose name equals another policy's ID never shadows it: Get and
// Delete resolve the exact ID first, so deleting "alpha" removes the policy
// with that ID and leaves the one named "alpha" with its rules.
func TestSDNService_PolicyIDWinsOverNameCollision(t *testing.T) {
	for i := 0; i < 50; i++ { // map iteration order is random
		svc, _ := newPolicyFlowsService(t)
		betaRules := []*platformv1.PolicyRule{{RuleId: "keep-me", Priority: 7}}
		svc.policies = map[string]*policyResource{
			"alpha": {id: "alpha", name: "first", policyType: "acl"},
			"beta":  {id: "beta", name: "alpha", policyType: "acl", rules: betaRules},
		}

		got, err := svc.GetPolicy(context.Background(), &platformv1.GetPolicyRequest{PolicyId: "alpha"})
		require.NoError(t, err)
		require.Equal(t, "alpha", got.GetPolicy().GetId())

		_, err = svc.DeletePolicy(context.Background(), &platformv1.DeletePolicyRequest{PolicyId: "alpha"})
		require.NoError(t, err)
		require.NotContains(t, svc.policies, "alpha")
		require.Contains(t, svc.policies, "beta")
		require.Equal(t, betaRules, svc.policies["beta"].rules)

		// With the ID gone, the name resolves to the remaining policy.
		got, err = svc.GetPolicy(context.Background(), &platformv1.GetPolicyRequest{PolicyId: "alpha"})
		require.NoError(t, err)
		require.Equal(t, "beta", got.GetPolicy().GetId())
	}
}

func applyACLPolicy(t *testing.T, svc *SDNService) string {
	t.Helper()
	resp, err := svc.ApplyPolicy(context.Background(), &platformv1.ApplyPolicyRequest{Config: &platformv1.PolicyConfig{
		Name:     "web",
		Type:     platformv1.PolicyType_POLICY_TYPE_ACL,
		Priority: 100,
		Rules: []*platformv1.PolicyRule{
			{RuleId: "r1", Priority: 100, Action: platformv1.PolicyRuleAction_POLICY_RULE_ACTION_ALLOW},
			{RuleId: "r2", Priority: 90, Action: platformv1.PolicyRuleAction_POLICY_RULE_ACTION_DENY},
		},
		Targets: []*platformv1.PolicyTarget{{Type: platformv1.PolicyTargetType_POLICY_TARGET_TYPE_BRIDGE, Id: "br0"}},
	}})
	require.NoError(t, err)
	return resp.GetPolicy().GetId()
}

// A flush would remove an ACTIVE policy's flows and leave it unenforced
// (#1955): FlushFlows refuses a bridge that carries policy flows, like
// DeleteFlow refuses a policy-owned cookie, until DeletePolicy withdraws it.
// After a daemon restart s.policies is empty while OVS keeps the policy's
// flows: FlushFlows reads the bridge's installed flows and refuses while any
// carries the policy cookie namespace (Codex round 1 on #2553).
func TestSDNService_FlushFlows_FlushesNonPolicyFlows(t *testing.T) {
	svc, m := newPolicyFlowsService(t)
	m.OnListFlows(func(ctx context.Context, bridgeName string) ([]*ovs.Flow, error) {
		return []*ovs.Flow{
			{Cookie: "0x0", Table: 0, Priority: 0},
			{Cookie: "0x1234", Table: 1, Priority: 10},
		}, nil
	})

	resp, err := svc.FlushFlows(context.Background(), &platformv1.FlushFlowsRequest{BridgeId: "br0"})
	require.NoError(t, err)
	assert.Equal(t, uint32(2), resp.GetDeletedCount())
	assert.Equal(t, 1, m.GetCallCount("DeleteAllFlows"), "the flush is unconditional (docs/sdn/engineering.md)")
}

// TestFlushFlows_RefusesLivePolicyCookieAfterRestart covers F3: after a
// daemon restart s.policies is empty, so the guard must read the live flow
// cookies, not only the in-memory policy map.
func TestFlushFlows_RefusesLivePolicyCookieAfterRestart(t *testing.T) {
	t.Run("live policy cookie refuses", func(t *testing.T) {
		svc, m := newPolicyFlowsService(t)
		m.OnListFlows(func(ctx context.Context, bridgeName string) ([]*ovs.Flow, error) {
			return []*ovs.Flow{
				{Cookie: "0x0", Table: 0, Priority: 0},
				{Cookie: fmt.Sprintf("0x%x", policyFlowCookie("p1", 0)), Table: 0, Priority: 100},
			}, nil
		})

		_, err := svc.FlushFlows(context.Background(), &platformv1.FlushFlowsRequest{BridgeId: "br0"})
		require.Error(t, err)
		assert.Equal(t, codes.FailedPrecondition, status.Code(err))
		assert.Contains(t, err.Error(), "br0")
		assert.Zero(t, m.GetCallCount("DeleteAllFlows"))
	})

	t.Run("non-policy cookie still flushes", func(t *testing.T) {
		svc, m := newPolicyFlowsService(t)
		m.OnListFlows(func(ctx context.Context, bridgeName string) ([]*ovs.Flow, error) {
			return []*ovs.Flow{
				{Cookie: fmt.Sprintf("0x%x", uint64(0x1234)<<48|0x77), Table: 0, Priority: 100},
			}, nil
		})

		resp, err := svc.FlushFlows(context.Background(), &platformv1.FlushFlowsRequest{BridgeId: "br0"})
		require.NoError(t, err)
		assert.Equal(t, uint32(1), resp.GetDeletedCount())
		assert.Equal(t, 1, m.GetCallCount("DeleteAllFlows"))
	})
}

// A flush deletes only the flows it observed, by exact cookie: a gateway
// flow installed between the list and the delete survives (no wildcard).
// A bridge shared with gatewayd carries its pipeline, firewall and NAT flows
// under the 0xF1BE owner prefix; gatewayd does not reinstall flows a flush
// removes, so FlushFlows refuses the bridge (Codex round 5 on #2553).
// The SDN policy engine installs port admission and zone matrix rules with
// cookie zero on its bridge: a flush there would remove them while the
// engine keeps its port state, so FlushFlows refuses that bridge. Another
// bridge with the same flows is flushed.
func TestSDNServiceUnit_FlushFlowsRejectsTable(t *testing.T) {
	svc, m := newPolicyFlowsService(t)
	_, err := svc.FlushFlows(context.Background(), &platformv1.FlushFlowsRequest{BridgeId: "br0", Table: platformv1.FlowTable_FLOW_TABLE_1})
	require.Error(t, err)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.Zero(t, m.GetCallCount("ListFlows"))
	assert.Zero(t, m.GetCallCount("DeleteAllFlows"))

	resp, err := svc.FlushFlows(context.Background(), &platformv1.FlushFlowsRequest{BridgeId: "br0", Table: platformv1.FlowTable_FLOW_TABLE_UNSPECIFIED})
	require.NoError(t, err)
	assert.True(t, resp.GetStatus().GetSuccess())
	assert.Equal(t, 1, m.GetCallCount("DeleteAllFlows"))
}

// FlushFlows refuses a bridge that carries an ACTIVE policy's flows until
// DeletePolicy withdraws it (#1955).
func TestSDNService_FlushFlows_RefusesPolicyOwnedBridge(t *testing.T) {
	m := NewConfigurableMockOVSClient()
	fs := newFakeSwitch(m)
	m.OnAddFlow(func(ctx context.Context, bridgeName string, flow *ovs.FlowMod) error {
		fs.add(t, bridgeName, flow)
		return nil
	})
	m.OnDeleteAllFlows(func(ctx context.Context, bridgeName string) error {
		fs.mu.Lock()
		defer fs.mu.Unlock()
		fs.rules = make(map[string]uint64)
		return nil
	})
	svc := newDeleteCleanupSDNService(t, m)
	ctx := context.Background()
	const id = "a"
	_, err := svc.ApplyPolicy(ctx, &platformv1.ApplyPolicyRequest{PolicyId: id, Config: vlanPolicyConfig("pa", 10)})
	require.NoError(t, err)
	installed := len(fs.snapshot())
	require.NotZero(t, installed)

	_, err = svc.FlushFlows(ctx, &platformv1.FlushFlowsRequest{BridgeId: "br0"})
	require.Error(t, err)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.Contains(t, err.Error(), "DeletePolicy")
	assert.Zero(t, m.GetCallCount("DeleteAllFlows"))
	assert.Len(t, fs.snapshot(), installed, "the policy's flows must stay installed")

	got, err := svc.GetPolicy(ctx, &platformv1.GetPolicyRequest{PolicyId: id})
	require.NoError(t, err)
	assert.Equal(t, platformv1.PolicyStatus_POLICY_STATUS_ACTIVE, got.GetPolicy().GetStatus())

	_, err = svc.DeletePolicy(ctx, &platformv1.DeletePolicyRequest{PolicyId: id})
	require.NoError(t, err)
	resp, err := svc.FlushFlows(ctx, &platformv1.FlushFlowsRequest{BridgeId: "br0"})
	require.NoError(t, err)
	assert.True(t, resp.GetStatus().GetSuccess())
	assert.Equal(t, 1, m.GetCallCount("DeleteAllFlows"))
}

func TestSDNServiceUnit_ListPoliciesTypeFilterAcceptsEnumName(t *testing.T) {
	svc, _ := newPolicyFlowsService(t)
	id := applyACLPolicy(t, svc)
	for _, typ := range []string{"POLICY_TYPE_ACL", "acl"} {
		list, err := svc.ListPolicies(context.Background(), &platformv1.ListPoliciesRequest{Type: typ})
		require.NoError(t, err)
		require.Len(t, list.GetPolicies(), 1, typ)
		assert.Equal(t, id, list.GetPolicies()[0].GetId())
	}
	list, err := svc.ListPolicies(context.Background(), &platformv1.ListPoliciesRequest{Type: "POLICY_TYPE_QOS"})
	require.NoError(t, err)
	assert.Empty(t, list.GetPolicies())
}
