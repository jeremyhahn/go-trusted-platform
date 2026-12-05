package daemon

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	platformservice "github.com/jeremyhahn/go-trusted-platform/pkg/platform/service"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
	webiam "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware/iam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	restinvitation "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/invitation"
)

// zeroIDRejectingServicer is the test servicer with InvitationService's own
// zero-id rules (invitation.go: "inviter ID is required" on Create,
// "revoker ID is required" on Revoke), so a REST call that reaches the
// service without a user id fails here as it does in production.
type zeroIDRejectingServicer struct {
	*fakeInvitationServicer
}

func (s zeroIDRejectingServicer) Create(ctx context.Context, req *platformservice.CreateInvitationRequest) (*entities.Invitation, error) {
	if req.InvitedByID == 0 {
		return nil, platformservice.ErrInvalidInvitation{Reason: "inviter ID is required"}
	}
	return s.fakeInvitationServicer.Create(ctx, req)
}

func (s zeroIDRejectingServicer) Revoke(ctx context.Context, id, revokerID uint64) error {
	if revokerID == 0 {
		return platformservice.ErrInvalidInvitation{Reason: "revoker ID is required"}
	}
	return s.fakeInvitationServicer.Revoke(ctx, id, revokerID)
}

const restInviterEmail = "user@example.test"

// newInvitationRESTHarness mounts the real REST invitation routes over a real
// InvitationGRPCService, wired with the IAM inviter resolver the way the
// daemon wires it.
func newInvitationRESTHarness(users map[string]*entities.User) (*mux.Router, *fakeInvitationServicer, *fakeInviterResolver) {
	logger := logging.NewLogger(slog.LevelError, io.Discard)
	fake := &fakeInvitationServicer{
		getByIDResult: newTestInvitation(),
		createResult:  newTestInvitation(),
	}
	svc := NewInvitationGRPCService(logger, zeroIDRejectingServicer{fake})
	resolver := &fakeInviterResolver{users: users}
	svc.SetInviterResolver(resolver)

	r := restinvitation.NewInvitationRouter(logger, svc, response.NewResponseWriter(logger, nil))
	root := mux.NewRouter()
	sub := root.PathPrefix("/api/v1").Subrouter()
	r.RegisterRoutes(sub)
	return root, fake, resolver
}

// withEmailSession attaches a login session whose subject is an email, as a
// passkey or password login carries it.
func withEmailSession(r *http.Request) *http.Request {
	session := webiam.NewIAMSession(&iamsdk.User{
		ID:       restInviterEmail,
		Email:    restInviterEmail,
		TenantID: newTestInvitation().TenantID,
	})
	return r.WithContext(webiam.SetSessionInContext(r.Context(), session))
}

func TestInvitationREST_RevokeEmailSessionRecordsRevoker(t *testing.T) {
	root, fake, _ := newInvitationRESTHarness(map[string]*entities.User{
		restInviterEmail: {ID: 7, Email: restInviterEmail},
	})
	req := withEmailSession(httptest.NewRequest(http.MethodPost, "/api/v1/invitations/42/revoke", strings.NewReader(`{}`)))
	rec := httptest.NewRecorder()
	root.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	calls := fake.calls()
	assert.Equal(t, 1, calls.revokeCalls)
	assert.Equal(t, uint64(42), calls.revokeID)
	assert.Equal(t, uint64(7), calls.revokeRevoker)
}

func TestInvitationREST_CreateEmailSessionRecordsInviter(t *testing.T) {
	root, fake, _ := newInvitationRESTHarness(map[string]*entities.User{
		restInviterEmail: {ID: 7, Email: restInviterEmail},
	})
	body := `{"email":"user@example.test","role":"member"}`
	req := withEmailSession(httptest.NewRequest(http.MethodPost, "/api/v1/invitations", strings.NewReader(body)))
	rec := httptest.NewRecorder()
	root.ServeHTTP(rec, req)

	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	calls := fake.calls()
	require.Equal(t, 1, calls.createCalls)
	require.NotNil(t, calls.createReq)
	assert.Equal(t, uint64(7), calls.createReq.InvitedByID)
}

func TestInvitationREST_RevokeUnknownEmailIsRefused(t *testing.T) {
	root, fake, _ := newInvitationRESTHarness(map[string]*entities.User{})
	req := withEmailSession(httptest.NewRequest(http.MethodPost, "/api/v1/invitations/42/revoke", strings.NewReader(`{}`)))
	rec := httptest.NewRecorder()
	root.ServeHTTP(rec, req)

	assert.GreaterOrEqual(t, rec.Code, 400, rec.Body.String())
	assert.Less(t, rec.Code, 500, rec.Body.String())
	assert.Equal(t, 0, fake.calls().revokeCalls, "Revoke must not be called without a resolved revoker")
}
