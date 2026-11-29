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

package rest

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// tenantAuthorizer admits its tokens with every scope, each bound to its
// own tenant.
type tenantAuthorizer struct {
	tenants map[string]string
}

func (a *tenantAuthorizer) AuthorizeToken(_ context.Context, token, _, _, _, _ string) (*platformtoken.AuthorizedContext, error) {
	tenant, ok := a.tenants[token]
	if !ok {
		return nil, errors.New("token invalid")
	}
	return &platformtoken.AuthorizedContext{Subject: token, Scopes: []string{"*:*"}, TenantID: tenant}, nil
}

// tenantVPNServer records the tenant each list call asked for.
type tenantVPNServer struct {
	platformv1.UnimplementedVPNServiceServer
	asked []string
}

func (s *tenantVPNServer) ListPeers(_ context.Context, req *platformv1.ListVPNPeersRequest) (*platformv1.ListVPNPeersResponse, error) {
	s.asked = append(s.asked, req.GetTenantId())
	return &platformv1.ListVPNPeersResponse{}, nil
}

func (s *tenantVPNServer) ListPosturePolicies(_ context.Context, req *platformv1.ListVPNPosturePoliciesRequest) (*platformv1.ListVPNPosturePoliciesResponse, error) {
	s.asked = append(s.asked, req.GetTenantId())
	return &platformv1.ListVPNPosturePoliciesResponse{}, nil
}

func TestVPNHandlers_ListWithoutTenantListsTheCallersOwnTenant(t *testing.T) {
	const (
		tenantToken = "tenant-t-token"
		emptyToken  = "no-tenant-token"
	)
	guard := NewScopeGuard(&tenantAuthorizer{tenants: map[string]string{tenantToken: "tenant-t", emptyToken: ""}}, nil, nil)

	cases := []struct {
		name       string
		token      string
		query      string
		wantStatus int
		wantTenant []string
	}{
		{name: "no tenant_id lists the caller's tenant", token: tenantToken, wantStatus: http.StatusOK, wantTenant: []string{"tenant-t"}},
		{name: "empty tenant_id lists the caller's tenant", token: tenantToken, query: "?tenant_id=", wantStatus: http.StatusOK, wantTenant: []string{"tenant-t"}},
		{name: "explicit tenant_id is passed unchanged", token: tenantToken, query: "?tenant_id=tenant-other", wantStatus: http.StatusOK, wantTenant: []string{"tenant-other"}},
		{name: "caller bound to no tenant sends empty", token: emptyToken, wantStatus: http.StatusOK, wantTenant: []string{""}},
		{name: "no caller is refused", wantStatus: http.StatusUnauthorized},
	}
	for _, path := range []string{vpnBasePath + "/peers", vpnBasePath + "/posture-policies"} {
		for _, tc := range cases {
			t.Run(path+"/"+tc.name, func(t *testing.T) {
				server := &tenantVPNServer{}
				router := mux.NewRouter()
				NewVPNHandlers(server, guard, nil).RegisterRoutes(router)
				req := httptest.NewRequest(http.MethodGet, path+tc.query, nil)
				if tc.token != "" {
					req.Header.Set("Authorization", "Bearer "+tc.token)
				}
				recorder := httptest.NewRecorder()
				router.ServeHTTP(recorder, req)
				if recorder.Code != tc.wantStatus {
					t.Fatalf("status = %d, want %d (body %s)", recorder.Code, tc.wantStatus, recorder.Body.String())
				}
				if len(server.asked) != len(tc.wantTenant) {
					t.Fatalf("service asked for tenants %q, want %q", server.asked, tc.wantTenant)
				}
				for i := range tc.wantTenant {
					if server.asked[i] != tc.wantTenant[i] {
						t.Fatalf("service asked for tenant %q, want %q", server.asked[i], tc.wantTenant[i])
					}
				}
			})
		}
	}
}
