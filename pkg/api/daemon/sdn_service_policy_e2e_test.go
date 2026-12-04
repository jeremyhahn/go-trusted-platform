package daemon

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// The Web Console E2E specs apply a disabled ACL policy with no targets and
// no rules under a caller-chosen ID, then delete it (#2043). The call must
// answer, not drop the connection.
func TestSDNServiceUnit_ApplyPolicyDisabledNoTargets(t *testing.T) {
	svc, _ := newPolicyFlowsService(t)
	req := &platformv1.ApplyPolicyRequest{
		PolicyId: "e2e-policy",
		Config: &platformv1.PolicyConfig{
			Name:     "e2e-policy",
			Type:     platformv1.PolicyType_POLICY_TYPE_ACL,
			Priority: 100,
			Enabled:  false,
		},
	}
	resp, err := svc.ApplyPolicy(context.Background(), req)
	require.NoError(t, err)
	require.Equal(t, "e2e-policy", resp.GetPolicy().GetId())

	// A reapply of the same ID takes the prior-record path.
	_, err = svc.ApplyPolicy(context.Background(), req)
	require.NoError(t, err)

	_, err = svc.DeletePolicy(context.Background(), &platformv1.DeletePolicyRequest{PolicyId: "e2e-policy"})
	require.NoError(t, err)
}
