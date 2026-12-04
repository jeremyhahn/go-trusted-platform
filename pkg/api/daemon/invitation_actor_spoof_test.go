package daemon

import (
	"context"
	"testing"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	grpcapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/grpc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// verifiedUserContext is a gRPC caller bound to tenant whose verified
// token subject is subject (a numeric IAM user id or a login email).
func verifiedUserContext(tenantID, subject string) context.Context {
	return grpcapi.ContextWithAuthorizedContext(context.Background(), &platformtoken.AuthorizedContext{
		TenantID: tenantID,
		Subject:  subject,
	})
}

func TestInvitationGRPC_CreateRefusesSpoofedInviter(t *testing.T) {
	fake := &fakeInvitationServicer{createResult: newTestInvitation()}
	svc := NewInvitationGRPCService(logging.DefaultLogger(), fake)

	resp, err := svc.CreateInvitation(verifiedUserContext("tenant-1", "7"), &platformv1.CreateInvitationRequest{
		TenantId: "tenant-1", Email: "user@example.test", Role: "member", InvitedById: 99,
	})
	require.Equal(t, codes.PermissionDenied, status.Code(err), "err %v", err)
	require.Nil(t, resp)
	require.Equal(t, 0, fake.calls().createCalls)
}

func TestInvitationGRPC_CreateRecordsVerifiedInviter(t *testing.T) {
	for name, requested := range map[string]uint64{"omitted": 0, "matching": 7} {
		t.Run(name, func(t *testing.T) {
			fake := &fakeInvitationServicer{createResult: newTestInvitation()}
			svc := NewInvitationGRPCService(logging.DefaultLogger(), fake)

			_, err := svc.CreateInvitation(verifiedUserContext("tenant-1", "7"), &platformv1.CreateInvitationRequest{
				TenantId: "tenant-1", Email: "user@example.test", Role: "member", InvitedById: requested,
			})
			require.NoError(t, err)
			calls := fake.calls()
			require.Equal(t, 1, calls.createCalls)
			assert.Equal(t, uint64(7), calls.createReq.InvitedByID)
		})
	}
}

func TestInvitationGRPC_RevokeRefusesSpoofedRevoker(t *testing.T) {
	fake := &fakeInvitationServicer{getByIDResult: newTestInvitation()}
	svc := NewInvitationGRPCService(logging.DefaultLogger(), fake)

	resp, err := svc.RevokeInvitation(verifiedUserContext("tenant-1", "7"),
		&platformv1.RevokeInvitationRequest{InvitationId: 42, RevokerId: 99})
	require.Equal(t, codes.PermissionDenied, status.Code(err), "err %v", err)
	require.Nil(t, resp)
	require.Equal(t, 0, fake.calls().revokeCalls)
}

func TestInvitationGRPC_RevokeRecordsVerifiedRevoker(t *testing.T) {
	for name, requested := range map[string]uint64{"omitted": 0, "matching": 7} {
		t.Run(name, func(t *testing.T) {
			fake := &fakeInvitationServicer{getByIDResult: newTestInvitation()}
			svc := NewInvitationGRPCService(logging.DefaultLogger(), fake)

			_, err := svc.RevokeInvitation(verifiedUserContext("tenant-1", "7"),
				&platformv1.RevokeInvitationRequest{InvitationId: 42, RevokerId: requested})
			require.NoError(t, err)
			calls := fake.calls()
			require.Equal(t, 1, calls.revokeCalls)
			assert.Equal(t, uint64(7), calls.revokeRevoker)
		})
	}
}

// A login-email subject (a REST session, a certificate) resolves through
// the IAM resolver: the IAM-only admin is the revoker, a spoofed id is not.
func TestInvitationGRPC_RevokeResolvesEmailCallerThroughIAM(t *testing.T) {
	resolver := &fakeInviterResolver{users: map[string]*entities.User{
		"admin@example.test": {ID: 7, Email: "admin@example.test"},
	}}
	ctx := verifiedUserContext("tenant-1", "admin@example.test")

	fake := &fakeInvitationServicer{getByIDResult: newTestInvitation()}
	svc := NewInvitationGRPCService(logging.DefaultLogger(), fake)
	svc.SetInviterResolver(resolver)
	_, err := svc.RevokeInvitation(ctx, &platformv1.RevokeInvitationRequest{InvitationId: 42, RevokerId: 7})
	require.NoError(t, err)
	assert.Equal(t, uint64(7), fake.calls().revokeRevoker)

	_, err = svc.RevokeInvitation(ctx, &platformv1.RevokeInvitationRequest{InvitationId: 42, RevokerId: 99})
	require.Equal(t, codes.PermissionDenied, status.Code(err), "err %v", err)
	require.Equal(t, 1, fake.calls().revokeCalls)
}

// A bound caller with no resolvable user id may not name an actor either.
func TestInvitationGRPC_UnresolvedBoundCallerCannotNameActor(t *testing.T) {
	fake := &fakeInvitationServicer{getByIDResult: newTestInvitation(), createResult: newTestInvitation()}
	svc := NewInvitationGRPCService(logging.DefaultLogger(), fake)
	ctx := tokenCallerContext("tenant-1")

	_, err := svc.CreateInvitation(ctx, &platformv1.CreateInvitationRequest{
		TenantId: "tenant-1", Email: "user@example.test", Role: "member", InvitedById: 99,
	})
	require.Error(t, err)
	_, err = svc.RevokeInvitation(ctx, &platformv1.RevokeInvitationRequest{InvitationId: 42, RevokerId: 99})
	require.Error(t, err)
	calls := fake.calls()
	require.Equal(t, 0, calls.createCalls)
	require.Equal(t, 0, calls.revokeCalls)
}

// The Unix-socket operator has no IAM user and may still name the actor.
func TestInvitationGRPC_OperatorNamesActor(t *testing.T) {
	fake := &fakeInvitationServicer{getByIDResult: newTestInvitation()}
	svc := NewInvitationGRPCService(logging.DefaultLogger(), fake)

	_, err := svc.RevokeInvitation(operatorContext(), &platformv1.RevokeInvitationRequest{InvitationId: 42, RevokerId: 99})
	require.NoError(t, err)
	assert.Equal(t, uint64(99), fake.calls().revokeRevoker)
}
