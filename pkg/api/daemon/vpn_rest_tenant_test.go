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

// vpnRESTTenantTokens admits one bearer token: an acme-bound caller that
// holds every scope.
type vpnRESTTenantTokens struct{}

func (vpnRESTTenantTokens) AuthorizeToken(_ context.Context, token, _, _, _, _ string) (*platformtoken.AuthorizedContext, error) {
	if token != "acme-token" {
		return nil, errors.New("unknown token")
	}
	return &platformtoken.AuthorizedContext{Subject: "op", TenantID: "acme", Scopes: []string{"*:*"}}, nil
}

func serveVPNREST(router http.Handler, method, target string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	req.Header.Set("Authorization", "Bearer acme-token")
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, req)
	return recorder
}

// A tenant-bound REST caller is held to its own tenant on the daemon VPN
// routes, as it is on gRPC, QUIC and MCP: it cannot list every tenant by
// omitting tenant_id, nor name another tenant (#2411).
func TestVPNREST_TenantCallerIsHeldToItsTenant(t *testing.T) {
	server, _ := newVPNTestServer(t)
	for _, peer := range []*platformv1.VPNPeer{
		{TenantId: "acme", DeviceId: "laptop-1"},
		{TenantId: "globex", DeviceId: "phone-1"},
	} {
		_, err := server.EnrolPeer(context.Background(), &platformv1.EnrolVPNPeerRequest{Peer: peer})
		require.NoError(t, err)
	}

	guard := restapi.NewScopeGuard(vpnRESTTenantTokens{}, nil, nil)
	router := mux.NewRouter()
	restapi.NewVPNHandlers(server, guard, nil).RegisterRoutes(router)

	assert.Equal(t, http.StatusForbidden, serveVPNREST(router, http.MethodGet, "/api/v1/vpn/peers").Code,
		"an acme caller cannot list every tenant by omitting tenant_id")
	assert.Equal(t, http.StatusForbidden, serveVPNREST(router, http.MethodGet, "/api/v1/vpn/peers?tenant_id=globex").Code,
		"an acme caller cannot list globex peers")

	own := serveVPNREST(router, http.MethodGet, "/api/v1/vpn/peers?tenant_id=acme")
	require.Equal(t, http.StatusOK, own.Code, own.Body.String())
	listed := &platformv1.ListVPNPeersResponse{}
	require.NoError(t, protojson.UnmarshalOptions{DiscardUnknown: true}.Unmarshal(own.Body.Bytes(), listed))
	require.Len(t, listed.GetPeers(), 1)
	assert.Equal(t, "acme", listed.GetPeers()[0].GetTenantId())

	assert.Equal(t, http.StatusForbidden, serveVPNREST(router, http.MethodGet, "/api/v1/vpn/posture-policies?tenant_id=globex").Code)
	assert.Equal(t, http.StatusForbidden, serveVPNREST(router, http.MethodGet, "/api/v1/vpn/posture-policies").Code)

	assert.Equal(t, http.StatusForbidden, serveVPNREST(router, http.MethodDelete, "/api/v1/vpn/peers/phone-1?tenant_id=globex").Code,
		"an acme caller cannot revoke a globex peer")
	globex, err := server.ListPeers(context.Background(), &platformv1.ListVPNPeersRequest{TenantId: "globex"})
	require.NoError(t, err)
	assert.Len(t, globex.GetPeers(), 1, "the globex peer is still enrolled")
}
