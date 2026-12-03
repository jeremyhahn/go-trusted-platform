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

package invitation

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// emailUsers resolves one email in one tenant to a user id; any other
// lookup is not found, or err when set.
type emailUsers struct {
	tenant, email, id string
	err               error
	calls             int
}

func (u *emailUsers) GetUserByEmail(_ context.Context, tenantID, email string) (*iamsdk.User, error) {
	u.calls++
	if u.err != nil {
		return nil, u.err
	}
	if tenantID == u.tenant && email == u.email {
		return &iamsdk.User{ID: u.id, TenantID: tenantID, Email: email}, nil
	}
	return nil, sdkerrors.NewNotFound("iam.GetUserByEmail", email)
}

func serveWithUsers(srv platformv1.InvitationServiceServer, users UserResolver, r *http.Request) *httptest.ResponseRecorder {
	logger := logging.NewLogger(slog.LevelError, io.Discard)
	router := NewInvitationRouter(logger, srv, response.NewResponseWriter(logger, nil)).WithUserResolver(users)
	root := mux.NewRouter()
	sub := root.PathPrefix("/api/v1").Subrouter()
	router.RegisterInviteeRoutes(sub)
	router.RegisterRoutes(sub)
	rec := httptest.NewRecorder()
	root.ServeHTTP(rec, r)
	return rec
}

// A real session keeps the login name or email as the subject. The revoke
// resolves it to the stored user id instead of refusing the admin.
func TestRevokeInvitation_EmailSessionResolvesToTheStoredUserID(t *testing.T) {
	srv := &tenantBInvitationServer{}
	users := &emailUsers{tenant: "tenant-b", email: "admin@example.test", id: "77"}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/invitations/42/revoke", strings.NewReader(`{"revoker_id": 99}`))
	rec := serveWithUsers(srv, users, withSession(req, "tenant-b", "admin@example.test"))

	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.True(t, srv.revoked)
	got, ok := srv.last.(*platformv1.RevokeInvitationRequest)
	require.True(t, ok)
	assert.Equal(t, uint64(77), got.GetRevokerId(), "the revoker is the resolved session user, not the body")
}

// An email no user holds still revokes nothing.
func TestRevokeInvitation_UnknownEmailSessionIsRefused(t *testing.T) {
	srv := &tenantBInvitationServer{}
	users := &emailUsers{tenant: "tenant-b", email: "someone@example.test", id: "77"}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/invitations/42/revoke", strings.NewReader(`{}`))
	rec := serveWithUsers(srv, users, withSession(req, "tenant-b", "admin@example.test"))

	assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.False(t, srv.revoked)
}

// A lookup failure is a server error, not an unknown user.
func TestRevokeInvitation_UserLookupFailureIsNotForbidden(t *testing.T) {
	srv := &tenantBInvitationServer{}
	users := &emailUsers{err: errors.New("iam unavailable")}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/invitations/42/revoke", strings.NewReader(`{}`))
	rec := serveWithUsers(srv, users, withSession(req, "tenant-b", "admin@example.test"))

	assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	assert.False(t, srv.revoked)
}

// A decimal subject is already the id and is not looked up.
func TestRevokeInvitation_DecimalSessionIsNotLookedUp(t *testing.T) {
	srv := &tenantBInvitationServer{}
	users := &emailUsers{}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/invitations/42/revoke", strings.NewReader(`{}`))
	rec := serveWithUsers(srv, users, withSession(req, "tenant-b", "42"))

	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Zero(t, users.calls)
	got := srv.last.(*platformv1.RevokeInvitationRequest)
	assert.Equal(t, uint64(42), got.GetRevokerId())
}
