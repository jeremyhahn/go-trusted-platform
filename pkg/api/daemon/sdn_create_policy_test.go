//go:build iam && codec_msgpack && codec_cbor && codec_json

package daemon

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// createPolicyConfig is an enabled one-rule policy on br0 matching sourceIP.
func createPolicyConfig(name, sourceIP string) *platformv1.PolicyConfig {
	return &platformv1.PolicyConfig{
		Name:     name,
		Priority: 100,
		Enabled:  true,
		Rules: []*platformv1.PolicyRule{
			{
				RuleId: "r1", Priority: 100, Action: platformv1.PolicyRuleAction_POLICY_RULE_ACTION_ALLOW,
				Match: &platformv1.PolicyRuleMatch{SourceIp: sourceIP},
			},
		},
		Targets: []*platformv1.PolicyTarget{
			{Type: platformv1.PolicyTargetType_POLICY_TARGET_TYPE_BRIDGE, Id: "br0"},
		},
	}
}

func newCreatePolicyService(t *testing.T) (*SDNService, *MockOVSClientInterface) {
	t.Helper()
	mockOVS := NewMockOVSClientInterface()
	mockOVS.AddBridgeToMock("br0", &ovs.Bridge{UUID: "uuid-br0", Name: "br0"})
	return newTestSDNServiceWithMock(t, mockOVS), mockOVS
}

func flowSummary(t *testing.T, client *MockOVSClientInterface, bridge string) []string {
	t.Helper()
	flows, err := client.ListFlows(context.Background(), bridge)
	require.NoError(t, err)
	out := make([]string, 0, len(flows))
	for _, fl := range flows {
		out = append(out, fmt.Sprintf("%v|%d|%s|%s", fl.Cookie, fl.Priority, fl.Match, fl.Actions))
	}
	return out
}

func TestSDNService_CreatePolicy_CreatesNewPolicy(t *testing.T) {
	svc, _ := newCreatePolicyService(t)
	ctx := context.Background()

	resp, err := svc.CreatePolicy(ctx, &platformv1.CreatePolicyRequest{
		PolicyId: "p1",
		Config:   createPolicyConfig("web", "192.0.2.10"),
	})
	require.NoError(t, err)
	assert.True(t, resp.GetStatus().GetSuccess())
	assert.Equal(t, "policy created successfully", resp.GetStatus().GetMessage())
	assert.Equal(t, "p1", resp.GetPolicy().GetId())

	got, err := svc.GetPolicy(ctx, &platformv1.GetPolicyRequest{PolicyId: "p1"})
	require.NoError(t, err)
	assert.Equal(t, "web", got.GetPolicy().GetConfig().GetName())
}

func TestSDNService_CreatePolicy_ExistingIDIsRefusedUnchanged(t *testing.T) {
	svc, mockOVS := newCreatePolicyService(t)
	ctx := context.Background()

	_, err := svc.CreatePolicy(ctx, &platformv1.CreatePolicyRequest{
		PolicyId: "p1",
		Config:   createPolicyConfig("web", "192.0.2.10"),
	})
	require.NoError(t, err)
	before := flowSummary(t, mockOVS, "br0")
	require.NotEmpty(t, before)

	_, err = svc.CreatePolicy(ctx, &platformv1.CreatePolicyRequest{
		PolicyId: "p1",
		Config:   createPolicyConfig("db", "192.0.2.20"),
	})
	assert.Equal(t, codes.AlreadyExists, status.Code(err))

	got, err := svc.GetPolicy(ctx, &platformv1.GetPolicyRequest{PolicyId: "p1"})
	require.NoError(t, err)
	assert.Equal(t, "web", got.GetPolicy().GetConfig().GetName())
	assert.Equal(t, "192.0.2.10", got.GetPolicy().GetConfig().GetRules()[0].GetMatch().GetSourceIp())
	assert.Equal(t, before, flowSummary(t, mockOVS, "br0"))
}

func TestSDNService_CreatePolicy_ConcurrentCreatesGiveOneSuccess(t *testing.T) {
	svc, _ := newCreatePolicyService(t)
	ctx := context.Background()

	const n = 8
	errs := make([]error, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			_, errs[i] = svc.CreatePolicy(ctx, &platformv1.CreatePolicyRequest{
				PolicyId: "p2",
				Config:   createPolicyConfig(fmt.Sprintf("web-%d", i), fmt.Sprintf("192.0.2.%d", 10+i)),
			})
		}(i)
	}
	close(start)
	wg.Wait()

	successes, conflicts := 0, 0
	for _, err := range errs {
		switch status.Code(err) {
		case codes.OK:
			successes++
		case codes.AlreadyExists:
			conflicts++
		default:
			t.Errorf("unexpected error: %v", err)
		}
	}
	assert.Equal(t, 1, successes)
	assert.Equal(t, n-1, conflicts)
}

func TestSDNService_ApplyPolicy_StillReplacesExisting(t *testing.T) {
	svc, _ := newCreatePolicyService(t)
	ctx := context.Background()

	_, err := svc.CreatePolicy(ctx, &platformv1.CreatePolicyRequest{
		PolicyId: "p3",
		Config:   createPolicyConfig("web", "192.0.2.10"),
	})
	require.NoError(t, err)

	resp, err := svc.ApplyPolicy(ctx, &platformv1.ApplyPolicyRequest{
		PolicyId: "p3",
		Config:   createPolicyConfig("db", "192.0.2.20"),
	})
	require.NoError(t, err)
	assert.Equal(t, "p3", resp.GetPolicy().GetId())

	got, err := svc.GetPolicy(ctx, &platformv1.GetPolicyRequest{PolicyId: "p3"})
	require.NoError(t, err)
	assert.Equal(t, "db", got.GetPolicy().GetConfig().GetName())
}
