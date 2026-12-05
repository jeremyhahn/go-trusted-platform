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
	"log/slog"
	"testing"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/auth"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// recordingPolicyClient records the TestPolicy request it is given and
// answers with one result; every other PolicyClient method is unset.
type recordingPolicyClient struct {
	sdkiam.PolicyClient
	got    *sdkiam.TestPolicyRequest
	result sdkiam.TestCaseResult
	// noResult answers with an empty Results slice.
	noResult bool
}

func (c *recordingPolicyClient) Test(_ context.Context, _ string, req *sdkiam.TestPolicyRequest) (*sdkiam.TestPolicyResponse, error) {
	c.got = req
	if c.noResult {
		return &sdkiam.TestPolicyResponse{}, nil
	}
	return &sdkiam.TestPolicyResponse{Results: []sdkiam.TestCaseResult{c.result}}, nil
}

// policyOnlyIAMClient serves Policy() only.
type policyOnlyIAMClient struct {
	quicbaassdk.IAMClient
	policy *recordingPolicyClient
}

func (c policyOnlyIAMClient) Policy() sdkiam.PolicyClient { return c.policy }

// TestIAMGRPCTestPolicyPolicyName: the IAM service runs test cases against
// one named policy, so the gRPC TestPolicy requires policy_name and forwards
// it; allowed is the case's actual effect, not whether it met an expectation.
func TestIAMGRPCTestPolicyPolicyName(t *testing.T) {
	ctx := context.WithValue(context.Background(), ContextKeyIdentity, &auth.Identity{TenantID: "acme"})
	base := func() *platformv1.TestIAMPolicyRequest {
		return &platformv1.TestIAMPolicyRequest{
			TenantId: "acme", SubjectId: "alice", Action: "read", Resource: "doc/1", PolicyName: "readers",
		}
	}

	t.Run("missing policy_name is InvalidArgument", func(t *testing.T) {
		policy := &recordingPolicyClient{}
		svc := NewIAMGRPCService(slog.Default(), policyOnlyIAMClient{policy: policy}, nil)
		req := base()
		req.PolicyName = ""
		resp, err := svc.TestPolicy(ctx, req)
		assert.Equal(t, codes.InvalidArgument, status.Code(err))
		assert.ErrorContains(t, err, "policy_name")
		assert.Nil(t, resp)
		assert.Nil(t, policy.got, "no test may run without a policy name")
	})

	t.Run("policy_name is forwarded and the actual effect decides", func(t *testing.T) {
		policy := &recordingPolicyClient{result: sdkiam.TestCaseResult{
			Passed: true, ActualResult: sdkiam.EffectDeny, MatchedRule: "deny-all",
		}}
		svc := NewIAMGRPCService(slog.Default(), policyOnlyIAMClient{policy: policy}, nil)
		resp, err := svc.TestPolicy(ctx, base())
		require.NoError(t, err)
		require.NotNil(t, policy.got)
		assert.Equal(t, "readers", policy.got.PolicyName)
		assert.False(t, resp.GetAllowed(), "a passing deny case is denied")
		assert.Equal(t, "deny-all", resp.GetMatchedRule())
	})
}

// TestIAMGRPCTestPolicyNoDecision: a test answers with a decision for the
// submitted case or fails; no result, a case error or an unrecognised effect
// is an error, never a "denied" (the REST adapter's testPolicyResponseFromSDK
// checks).
func TestIAMGRPCTestPolicyNoDecision(t *testing.T) {
	ctx := context.WithValue(context.Background(), ContextKeyIdentity, &auth.Identity{TenantID: "acme"})
	req := &platformv1.TestIAMPolicyRequest{
		TenantId: "acme", SubjectId: "alice", Action: "read", Resource: "doc/1", PolicyName: "readers",
	}
	cases := map[string]*recordingPolicyClient{
		"empty results":  {noResult: true},
		"case error":     {result: sdkiam.TestCaseResult{Error: "rule compile failed", ActualResult: sdkiam.EffectDeny}},
		"unknown effect": {result: sdkiam.TestCaseResult{ActualResult: sdkiam.Effect(7)}},
	}
	for name, policy := range cases {
		t.Run(name, func(t *testing.T) {
			svc := NewIAMGRPCService(slog.Default(), policyOnlyIAMClient{policy: policy}, nil)
			resp, err := svc.TestPolicy(ctx, req)
			require.Error(t, err)
			assert.Nil(t, resp)
			var noDecision ErrIAMPolicyTestNoDecision
			assert.ErrorAs(t, err, &noDecision)
			assert.Equal(t, codes.Internal, status.Code(err))
		})
	}

	t.Run("allow is allowed", func(t *testing.T) {
		policy := &recordingPolicyClient{result: sdkiam.TestCaseResult{ActualResult: sdkiam.EffectAllow, MatchedRule: "r"}}
		svc := NewIAMGRPCService(slog.Default(), policyOnlyIAMClient{policy: policy}, nil)
		resp, err := svc.TestPolicy(ctx, req)
		require.NoError(t, err)
		assert.True(t, resp.GetAllowed())
	})
}
