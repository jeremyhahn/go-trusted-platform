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

package bmc

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"

	bmcpkg "github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
)

func toggleRouter(t *testing.T, svc *mockBMCService, rw *mockResponseWriter, guard RouteGuard) *mux.Router {
	t.Helper()
	h, err := NewHandler(HandlerParams{Logger: newTestLogger(), BMCService: svc, ResponseWriter: rw})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	r := mux.NewRouter()
	RegisterRoutes(r.PathPrefix("/api/v1").Subrouter(), h, guard)
	return r
}

// TestToggleRoutes_NonNumericSlotIs400: a malformed slot reaches the toggle
// handler through RegisterRoutes, behind the bmc:admin guard, and is
// answered 400 without a service call, not 404 from the router.
func TestToggleRoutes_NonNumericSlotIs400(t *testing.T) {
	for _, action := range []string{"enable", "disable"} {
		for _, slot := range []string{"abc", "-1", "1x"} {
			t.Run(action+"/"+slot, func(t *testing.T) {
				calls := 0
				svc := &mockBMCService{setUserEnabledFn: func(context.Context, uint64, uint8, bool) error {
					calls++
					return nil
				}}
				rw := &mockResponseWriter{}
				guard := &recordingGuard{}
				rec := httptest.NewRecorder()
				toggleRouter(t, svc, rw, guard).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/bmc/42/users/"+slot+"/"+action, nil))
				if rw.lastStatus != http.StatusBadRequest {
					t.Fatalf("status = %d (recorder %d), want 400", rw.lastStatus, rec.Code)
				}
				if calls != 0 {
					t.Fatalf("service called %d times, want 0", calls)
				}
				if len(guard.scopes) != 1 || guard.scopes[0] != ScopeAdmin {
					t.Fatalf("guard scopes = %v, want [%s]", guard.scopes, ScopeAdmin)
				}
			})
		}
	}
}

// TestToggleRoutes_PendingIs504: a Redfish toggle still running as a task
// when the request ends is reported as a timeout (outcome unknown), as gRPC
// reports DeadlineExceeded, not as a 500.
func TestToggleRoutes_PendingIs504(t *testing.T) {
	svc := &mockBMCService{setUserEnabledFn: func(context.Context, uint64, uint8, bool) error {
		return bmcpkg.ErrRedfishPending{Method: "PATCH", Path: "/redfish/v1/AccountService/Accounts/3", TaskMonitor: "/redfish/v1/TaskService/Tasks/1"}
	}}
	rw := &mockResponseWriter{}
	rec := httptest.NewRecorder()
	toggleRouter(t, svc, rw, &recordingGuard{}).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/bmc/42/users/3/disable", nil))
	if rw.lastStatus != http.StatusGatewayTimeout {
		t.Fatalf("status = %d, want 504", rw.lastStatus)
	}
}
