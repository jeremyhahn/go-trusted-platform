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
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	iammw "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware/iam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	invitationrest "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/invitation"
)

// revokeOverREST serves POST /api/v1/invitations/42/revoke with body through
// the REST invitation router into the production InvitationGRPCService, as
// the browser and the JS SDK reach it, with a session of tenant-1 user 7.
func revokeOverREST(t *testing.T, fake *fakeInvitationServicer, body string) *httptest.ResponseRecorder {
	t.Helper()
	logger := logging.NewLogger(slog.LevelError, io.Discard)
	router := invitationrest.NewInvitationRouter(logger, NewInvitationGRPCService(logger, fake), response.NewResponseWriter(logger, nil))
	root := mux.NewRouter()
	router.RegisterRoutes(root.PathPrefix("/api/v1").Subrouter())

	req := httptest.NewRequest(http.MethodPost, "/api/v1/invitations/42/revoke", strings.NewReader(body))
	session := iammw.NewIAMSession(&iamsdk.User{ID: "7", TenantID: "tenant-1", Email: "admin@example.test"})
	req = req.WithContext(iammw.SetSessionInContext(req.Context(), session))
	rec := httptest.NewRecorder()
	root.ServeHTTP(rec, req)
	return rec
}

// TestRESTRevokeInvitation_RevokerIsTheSessionUser: the JS SDK revokes with
// an empty body, and the service refuses a zero revoker, so the REST
// handler fills revoker_id from the verified session's user before the
// production gRPC service passes it to InvitationServicer.Revoke.
func TestRESTRevokeInvitation_RevokerIsTheSessionUser(t *testing.T) {
	for name, body := range map[string]string{
		"empty body (the JS SDK)": `{}`,
		"forged revoker_id":       `{"revoker_id": 99}`,
	} {
		t.Run(name, func(t *testing.T) {
			fake := &fakeInvitationServicer{getByIDResult: newTestInvitation()}
			rec := revokeOverREST(t, fake, body)
			if rec.Code != http.StatusOK {
				t.Fatalf("revoke status = %d, body %s; want 200", rec.Code, rec.Body.String())
			}
			calls := fake.calls()
			if calls.revokeCalls != 1 {
				t.Fatalf("revokeCalls = %d, want 1", calls.revokeCalls)
			}
			if calls.revokeID != 42 || calls.revokeRevoker != 7 {
				t.Fatalf("Revoke(id %d, revoker %d), want (42, 7): the session user revokes", calls.revokeID, calls.revokeRevoker)
			}
		})
	}
}
