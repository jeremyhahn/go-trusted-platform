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

//go:build opa

package daemon

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"

	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// vpnRESTTenantTokens admits two bearer tokens, both holding every scope: an
// acme-bound caller and a caller bound to no tenant.
type vpnRESTTenantTokens struct{}

func (vpnRESTTenantTokens) AuthorizeToken(_ context.Context, token, _, _, _, _ string) (*platformtoken.AuthorizedContext, error) {
	switch token {
	case "acme-token":
		return &platformtoken.AuthorizedContext{Subject: "op", TenantID: "acme", Scopes: []string{"*:*"}}, nil
	case "no-tenant-token":
		return &platformtoken.AuthorizedContext{Subject: "op-no-tenant", TenantID: "", Scopes: []string{"*:*"}}, nil
	default:
		return nil, errors.New("unknown token")
	}
}

// serveVPNREST sends one request with the given bearer token; an empty token
// sends no Authorization header.
func serveVPNREST(router http.Handler, token, method, target string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, req)
	return recorder
}

// A tenant-bound REST caller is held to its own tenant on the daemon VPN
// routes, as it is on gRPC, QUIC and MCP, against the real VPNGRPCService
// (#2411): the two list routes with no (or an empty) tenant_id list exactly
// the caller's own tenant; naming another tenant is refused; revoke peer and
// get/delete posture policy with no tenant_id are refused and change nothing;
// a caller bound to no tenant cannot list by omitting tenant_id; a request
// with no caller is unauthorized.
func TestVPNREST_ListDefaultsToCallerTenantItemRoutesNeedTenant(t *testing.T) {
	ctx := context.Background()
	server, _ := newVPNTestServer(t)
	for _, peer := range []*platformv1.VPNPeer{
		{TenantId: "acme", DeviceId: "laptop-1"},
		{TenantId: "globex", DeviceId: "phone-1"},
	} {
		_, err := server.EnrolPeer(ctx, &platformv1.EnrolVPNPeerRequest{Peer: peer})
		require.NoError(t, err)
	}
	for _, policy := range []*platformv1.VPNPosturePolicy{
		{TenantId: "acme", Name: "acme-corp", Module: vpnTestPolicy},
		{TenantId: "globex", Name: "globex-corp", Module: vpnTestPolicy},
	} {
		_, err := server.SetPosturePolicy(ctx, &platformv1.SetVPNPosturePolicyRequest{Policy: policy})
		require.NoError(t, err)
	}

	guard := restapi.NewScopeGuard(vpnRESTTenantTokens{}, nil, nil)
	router := mux.NewRouter()
	restapi.NewVPNHandlers(server, guard, nil).RegisterRoutes(router)
	decode := protojson.UnmarshalOptions{DiscardUnknown: true}

	for _, target := range []string{"/api/v1/vpn/peers", "/api/v1/vpn/peers?tenant_id="} {
		own := serveVPNREST(router, "acme-token", http.MethodGet, target)
		require.Equal(t, http.StatusOK, own.Code, "%s: %s", target, own.Body.String())
		listed := &platformv1.ListVPNPeersResponse{}
		require.NoError(t, decode.Unmarshal(own.Body.Bytes(), listed))
		require.Len(t, listed.GetPeers(), 1, target)
		assert.Equal(t, "acme", listed.GetPeers()[0].GetTenantId(), target)
		assert.Equal(t, "laptop-1", listed.GetPeers()[0].GetDeviceId(), target)
	}

	ownPolicies := serveVPNREST(router, "acme-token", http.MethodGet, "/api/v1/vpn/posture-policies")
	require.Equal(t, http.StatusOK, ownPolicies.Code, ownPolicies.Body.String())
	policies := &platformv1.ListVPNPosturePoliciesResponse{}
	require.NoError(t, decode.Unmarshal(ownPolicies.Body.Bytes(), policies))
	require.Len(t, policies.GetPolicies(), 1)
	assert.Equal(t, "acme", policies.GetPolicies()[0].GetTenantId())
	assert.Equal(t, "acme-corp", policies.GetPolicies()[0].GetName())

	assert.Equal(t, http.StatusForbidden, serveVPNREST(router, "acme-token", http.MethodGet, "/api/v1/vpn/peers?tenant_id=globex").Code,
		"an acme caller cannot list globex peers")
	assert.Equal(t, http.StatusForbidden, serveVPNREST(router, "acme-token", http.MethodGet, "/api/v1/vpn/posture-policies?tenant_id=globex").Code,
		"an acme caller cannot list globex posture policies")

	assert.Equal(t, http.StatusForbidden, serveVPNREST(router, "acme-token", http.MethodDelete, "/api/v1/vpn/peers/laptop-1").Code,
		"revoke with no tenant_id is refused")
	assert.Equal(t, http.StatusForbidden, serveVPNREST(router, "acme-token", http.MethodGet, "/api/v1/vpn/posture-policies/acme-corp").Code,
		"get posture policy with no tenant_id is refused")
	assert.Equal(t, http.StatusForbidden, serveVPNREST(router, "acme-token", http.MethodDelete, "/api/v1/vpn/posture-policies/acme-corp").Code,
		"delete posture policy with no tenant_id is refused")
	acmePeers, err := server.ListPeers(ctx, &platformv1.ListVPNPeersRequest{TenantId: "acme"})
	require.NoError(t, err)
	assert.Len(t, acmePeers.GetPeers(), 1, "the acme peer is still enrolled")
	acmePolicies, err := server.ListPosturePolicies(ctx, &platformv1.ListVPNPosturePoliciesRequest{TenantId: "acme"})
	require.NoError(t, err)
	assert.Len(t, acmePolicies.GetPolicies(), 1, "the acme posture policy still exists")

	assert.Equal(t, http.StatusForbidden, serveVPNREST(router, "acme-token", http.MethodDelete, "/api/v1/vpn/peers/phone-1?tenant_id=globex").Code,
		"an acme caller cannot revoke a globex peer")
	globex, err := server.ListPeers(ctx, &platformv1.ListVPNPeersRequest{TenantId: "globex"})
	require.NoError(t, err)
	assert.Len(t, globex.GetPeers(), 1, "the globex peer is still enrolled")

	assert.Equal(t, http.StatusForbidden, serveVPNREST(router, "no-tenant-token", http.MethodGet, "/api/v1/vpn/peers").Code,
		"a caller bound to no tenant cannot list peers by omitting tenant_id")
	assert.Equal(t, http.StatusForbidden, serveVPNREST(router, "no-tenant-token", http.MethodGet, "/api/v1/vpn/posture-policies").Code,
		"a caller bound to no tenant cannot list posture policies by omitting tenant_id")

	assert.Equal(t, http.StatusUnauthorized, serveVPNREST(router, "", http.MethodGet, "/api/v1/vpn/peers").Code,
		"a request with no caller is unauthorized")
}
