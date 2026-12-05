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
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"

	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
)

// bmcRESTGuard is the daemon REST listener's guard for the BMC route table.
// It checks each route's bmc:* scope with the listener's ScopeGuard and then
// applies the system-tenant rule to a bearer-token caller: BMC profiles are
// system resources, resolved by ID alone, so a token of any other tenant may
// not reach them, whatever scope it holds (docs/SPEC.md tenant isolation;
// the web console mounts the same table behind its system-tenant guard). A
// caller authenticated by a verified operator client certificate keeps the
// grant the peer authenticator gives it. A nil ScopeGuard refuses every
// route.
type bmcRESTGuard struct {
	guard          *restapi.ScopeGuard
	systemTenantID string
}

// Require serves next only to a caller holding scope and, for a bearer
// caller, belonging to the system tenant; the tenant is checked before the
// handler loads any profile.
func (g bmcRESTGuard) Require(scope string, next http.HandlerFunc) http.HandlerFunc {
	return g.guard.RequireCaller(scope, func(w http.ResponseWriter, r *http.Request, caller *platformtoken.AuthorizedContext) {
		bearer := strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ")
		// A bearer token is held to the system tenant always; a verified
		// client certificate (a caller grant with no bearer) is held to it
		// when a system tenant is configured, as on gRPC, QUIC and MCP.
		if bearer || (caller != nil && g.systemTenantID != "") {
			tenantID := ""
			if caller != nil {
				tenantID = caller.TenantID
			}
			if err := systemCallerDecision(g.systemTenantID, tenantID, r.Method+" "+r.URL.Path); err != nil {
				writeBMCRESTForbidden(w, restapi.ErrRouteForbidden{Scope: scope, Reason: err.Error()})
				return
			}
		}
		next(w, r)
	})
}

// writeBMCRESTForbidden answers 403 with the standard REST error envelope.
func writeBMCRESTForbidden(w http.ResponseWriter, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(w).Encode(restapi.ErrorResponse{
		Error:     err.Error(),
		Code:      http.StatusForbidden,
		Timestamp: time.Now().UTC(),
	})
}
