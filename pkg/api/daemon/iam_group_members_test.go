package daemon

import (
	"context"
	"log/slog"
	"testing"

	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	restiam "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/iam"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// failingMembersIAM is memIAM whose group member listing fails, as a
// backend that times out or does not serve IAM.Group/ListMembers.
type failingMembersIAM struct {
	*memIAM
	err error
}

func (f failingMembersIAM) Group() sdkiam.GroupClient {
	return failingMembersGroups{memGroups: memGroups{m: f.memIAM}, err: f.err}
}

type failingMembersGroups struct {
	memGroups
	err error
}

func (g failingMembersGroups) ListMembers(context.Context, string, string) (*sdkiam.ListMembersResponse, error) {
	return nil, g.err
}

// TestIAMGRPCService_GetGroup_MembersUnavailable: a failed member lookup is
// never answered as a group with no members. gRPC GetGroup keeps the group
// and carries the same reason REST answers in members_unavailable.
func TestIAMGRPCService_GetGroup_MembersUnavailable(t *testing.T) {
	ctx := operatorContext()
	cases := map[string]error{
		"timeout":       status.Error(codes.DeadlineExceeded, "member lookup timed out"),
		"unimplemented": status.Error(codes.Unimplemented, "IAM.Group/ListMembers is not served"),
	}
	for name, membersErr := range cases {
		t.Run(name, func(t *testing.T) {
			mem := newMemIAM()
			_, err := mem.Group().Create(ctx, "acme", &sdkiam.CreateGroupRequest{ID: "ops", Name: "Ops"})
			require.NoError(t, err)
			svc := NewIAMGRPCService(slog.Default(), failingMembersIAM{memIAM: mem, err: membersErr}, nil)

			resp, err := svc.GetGroup(ctx, &platformv1.GetIAMGroupRequest{TenantId: "acme", GroupId: "ops"})
			require.NoError(t, err)
			assert.Equal(t, "ops", resp.GetGroup().GetId())
			assert.Empty(t, resp.GetGroup().GetMembers())

			_, wantReason := restiam.GroupMemberIDs(ctx, func(context.Context, string, string) (*sdkiam.ListMembersResponse, error) {
				return nil, membersErr
			}, "acme", "ops")
			require.NotEmpty(t, wantReason)
			assert.Equal(t, wantReason, resp.GetGroup().GetMembersUnavailable())
		})
	}
}

// TestIAMGRPCService_GetGroup_MembersListed: a listed group answers its
// members and no members_unavailable reason.
func TestIAMGRPCService_GetGroup_MembersListed(t *testing.T) {
	ctx := operatorContext()
	mem := newMemIAM()
	_, err := mem.Group().Create(ctx, "acme", &sdkiam.CreateGroupRequest{ID: "ops", Name: "Ops"})
	require.NoError(t, err)
	_, err = mem.User().Create(ctx, "acme", &sdkiam.CreateUserRequest{Username: "alice", Email: "alice@acme.test", Groups: []string{"ops"}})
	require.NoError(t, err)
	svc := NewIAMGRPCService(slog.Default(), mem, nil)

	resp, err := svc.GetGroup(ctx, &platformv1.GetIAMGroupRequest{TenantId: "acme", GroupId: "ops"})
	require.NoError(t, err)
	assert.Equal(t, []string{"alice@acme.test"}, resp.GetGroup().GetMembers())
	assert.Empty(t, resp.GetGroup().GetMembersUnavailable())
}
