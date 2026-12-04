package daemon

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// DeletePolicyByID removes only the policy with exactly that ID: a policy
// whose name equals a missing ID is never deleted in its place.
func TestSDNService_DeletePolicyByID_ExactIDOnly(t *testing.T) {
	svc := newTestSDNService(NewConfigurableMockOVSClient())
	svc.policies["p-1"] = &policyResource{id: "p-1", name: "web"}
	svc.policies["p-2"] = &policyResource{id: "p-2", name: "p-9"}

	_, err := svc.DeletePolicyByID(context.Background(), "p-9")
	assert.Equal(t, codes.NotFound, status.Code(err))
	assert.Contains(t, svc.policies, "p-2", "the policy named p-9 stays")

	_, err = svc.DeletePolicyByID(context.Background(), "web")
	assert.Equal(t, codes.NotFound, status.Code(err), "a name is not an ID")

	_, err = svc.DeletePolicyByID(context.Background(), "p-1")
	require.NoError(t, err)
	assert.NotContains(t, svc.policies, "p-1")
	assert.Contains(t, svc.policies, "p-2")

	_, err = svc.DeletePolicyByID(context.Background(), "")
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
}
