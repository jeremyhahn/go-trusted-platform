package daemon

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	grpcapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/grpc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
	webiam "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware/iam"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// verifiedUserContext is a gRPC caller bound to tenant whose verified
// token subject is the numeric IAM user id subject.
func verifiedUserContext(tenantID, subject string) context.Context {
	return grpcapi.ContextWithAuthorizedContext(context.Background(), &platformtoken.AuthorizedContext{
		TenantID: tenantID,
		Subject:  subject,
	})
}

// withUserSession puts a verified IAM session for the numeric user id and
// tenant on the request, as the REST session middleware does.
func withUserSession(r *http.Request, userID, tenantID string) *http.Request {
	session := webiam.NewIAMSession(&iamsdk.User{
		ID:       userID,
		Email:    "admin@example.test",
		TenantID: tenantID,
	})
	return r.WithContext(webiam.SetSessionInContext(r.Context(), session))
}

func TestInvitationGRPC_CreateRefusesSpoofedInviter(t *testing.T) {
	fake := &fakeInvitationServicer{createResult: newTestInvitation()}
	svc := NewInvitationGRPCService(logging.DefaultLogger(), fake)
	ctx := verifiedUserContext("tenant-1", "7")

	resp, err := svc.CreateInvitation(ctx, &platformv1.CreateInvitationRequest{
		TenantId:    "tenant-1",
		Email:       "user@example.test",
		Role:        "member",
		InvitedById: 99,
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
			ctx := verifiedUserContext("tenant-1", "7")

			_, err := svc.CreateInvitation(ctx, &platformv1.CreateInvitationRequest{
				TenantId:    "tenant-1",
				Email:       "user@example.test",
				Role:        "member",
				InvitedById: requested,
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
	ctx := verifiedUserContext("tenant-1", "7")

	resp, err := svc.RevokeInvitation(ctx, &platformv1.RevokeInvitationRequest{InvitationId: 42, RevokerId: 99})
	require.Equal(t, codes.PermissionDenied, status.Code(err), "err %v", err)
	require.Nil(t, resp)
	require.Equal(t, 0, fake.calls().revokeCalls)
}

func TestInvitationGRPC_RevokeRecordsVerifiedRevoker(t *testing.T) {
	for name, requested := range map[string]uint64{"omitted": 0, "matching": 7} {
		t.Run(name, func(t *testing.T) {
			fake := &fakeInvitationServicer{getByIDResult: newTestInvitation()}
			svc := NewInvitationGRPCService(logging.DefaultLogger(), fake)
			ctx := verifiedUserContext("tenant-1", "7")

			_, err := svc.RevokeInvitation(ctx, &platformv1.RevokeInvitationRequest{InvitationId: 42, RevokerId: requested})
			require.NoError(t, err)
			calls := fake.calls()
			require.Equal(t, 1, calls.revokeCalls)
			assert.Equal(t, uint64(7), calls.revokeRevoker)
		})
	}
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

func TestInvitationREST_CreateRefusesSpoofedInviter(t *testing.T) {
	root, fake, _ := newInvitationRESTHarness(nil)
	body := `{"email":"user@example.test","role":"member","invited_by_id":99}`
	req := withUserSession(httptest.NewRequest(http.MethodPost, "/api/v1/invitations", strings.NewReader(body)), "7", "tenant-1")
	rec := httptest.NewRecorder()
	root.ServeHTTP(rec, req)

	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	require.Equal(t, 0, fake.calls().createCalls)
}

// An email-subject session resolves to its stored user id in the real
// gRPC service; a body inviter naming anyone else is refused there.
func TestInvitationREST_CreateEmailSessionRefusesSpoofedInviter(t *testing.T) {
	root, fake, _ := newInvitationRESTHarness(map[string]*entities.User{
		restInviterEmail: {ID: 7, Email: restInviterEmail},
	})
	body := `{"email":"user@example.test","role":"member","invited_by_id":99}`
	req := withEmailSession(httptest.NewRequest(http.MethodPost, "/api/v1/invitations", strings.NewReader(body)))
	rec := httptest.NewRecorder()
	root.ServeHTTP(rec, req)

	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	require.Equal(t, 0, fake.calls().createCalls)
}

func TestInvitationREST_CreateRecordsSessionInviter(t *testing.T) {
	root, fake, _ := newInvitationRESTHarness(nil)
	body := `{"email":"user@example.test","role":"member","invited_by_id":7}`
	req := withUserSession(httptest.NewRequest(http.MethodPost, "/api/v1/invitations", strings.NewReader(body)), "7", "tenant-1")
	rec := httptest.NewRecorder()
	root.ServeHTTP(rec, req)

	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	calls := fake.calls()
	require.Equal(t, 1, calls.createCalls)
	assert.Equal(t, uint64(7), calls.createReq.InvitedByID)
}

// REST and gRPC apply one own-tenant rule to reading an invitation: a
// session or token in another tenant, the system tenant included, is
// refused on both (authorizeIAMTenant has no system-tenant exception).
func TestInvitationOwnTenantParity_OtherTenantRefusedOnBoth(t *testing.T) {
	for _, caller := range []string{"system", "tenant-b"} {
		t.Run(caller, func(t *testing.T) {
			root, _, _ := newInvitationRESTHarness(nil)
			req := withUserSession(httptest.NewRequest(http.MethodGet, "/api/v1/invitations/42", nil), "7", caller)
			rec := httptest.NewRecorder()
			root.ServeHTTP(rec, req)
			require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())

			fake := &fakeInvitationServicer{getByIDResult: newTestInvitation()}
			svc := NewInvitationGRPCService(logging.DefaultLogger(), fake)
			_, err := svc.GetInvitation(verifiedUserContext(caller, "7"), &platformv1.GetInvitationRequest{InvitationId: 42})
			require.Equal(t, codes.PermissionDenied, status.Code(err), "err %v", err)
		})
	}
}
