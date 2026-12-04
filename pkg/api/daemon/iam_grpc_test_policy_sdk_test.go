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

//go:build iam && codec_msgpack

package daemon

import (
	"log/slog"
	"testing"

	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestIAMGRPCTestPolicySDK: the Go SDK's policy test (the path platformctl
// iam policy test takes) reaches the daemon's gRPC TestPolicy over TLS with
// the policy name, and gets the case's decision back, not InvalidArgument.
func TestIAMGRPCTestPolicySDK(t *testing.T) {
	policy := &recordingPolicyClient{result: sdkiam.TestCaseResult{
		ActualResult: sdkiam.EffectAllow, MatchedRule: "allow-read", EvaluationTimeNs: 1200,
	}}
	client := iamOperatorGRPCClient(t, NewIAMGRPCService(slog.Default(), policyOnlyIAMClient{policy: policy}, nil))

	result, err := client.TestPolicyDomain(operatorContext(), "acme", "readers", "alice",
		[]string{"reader"}, nil, "read", "doc/1", map[string]string{"ip": "198.51.100.1"})
	require.NoError(t, err)
	assert.True(t, result.Allowed)
	assert.Equal(t, "allow-read", result.MatchedRule)
	require.NotNil(t, policy.got)
	assert.Equal(t, "readers", policy.got.PolicyName)
	require.Len(t, policy.got.TestCases, 1)
	assert.Equal(t, "alice", policy.got.TestCases[0].Subject.ID)

	t.Run("no decision is an error", func(t *testing.T) {
		empty := &recordingPolicyClient{noResult: true}
		c := iamOperatorGRPCClient(t, NewIAMGRPCService(slog.Default(), policyOnlyIAMClient{policy: empty}, nil))
		result, err := c.TestPolicyDomain(operatorContext(), "acme", "readers", "alice",
			nil, nil, "read", "doc/1", nil)
		require.Error(t, err)
		assert.Nil(t, result)
	})
}
