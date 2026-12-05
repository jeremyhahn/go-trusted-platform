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

package v1

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// gatewayLBProbes are the ten gateway load balancer, NAT64 and perf routes
// (#2052). Each changes or reads one shared gateway, so each is admin and
// system-tenant only.
var gatewayLBProbes = []struct{ name, method, path string }{
	{"add vip", http.MethodPost, "/api/v1/sdn/gateway/lb/vips"},
	{"list vips", http.MethodGet, "/api/v1/sdn/gateway/lb/vips"},
	{"get vip", http.MethodGet, "/api/v1/sdn/gateway/lb/vips/tcp/192.0.2.10/443"},
	{"remove vip", http.MethodDelete, "/api/v1/sdn/gateway/lb/vips/tcp/192.0.2.10/443"},
	{"set vip backends", http.MethodPut, "/api/v1/sdn/gateway/lb/vips/tcp/192.0.2.10/443/backends"},
	{"lb status", http.MethodGet, "/api/v1/sdn/gateway/lb/status"},
	{"nat64 status", http.MethodGet, "/api/v1/sdn/gateway/nat64/status"},
	{"perf flows", http.MethodPost, "/api/v1/sdn/gateway/perf/flows"},
	{"perf datapath", http.MethodGet, "/api/v1/sdn/gateway/perf/datapath"},
	{"perf conntrack", http.MethodGet, "/api/v1/sdn/gateway/perf/conntrack"},
}

func TestGatewayLBRoutes_AreRegistered(t *testing.T) {
	router := newGatedTestRouter(t, &testHandlerRegistry{
		tokenHandler:   &anonymousAuth{},
		gatewayService: &platformv1.UnimplementedGatewayServiceServer{},
	})
	registered := map[string]bool{}
	for _, route := range testutil.WalkRoutes(t, router) {
		registered[route] = true
	}
	for _, want := range []string{
		"POST /api/v1/sdn/gateway/lb/vips",
		"GET /api/v1/sdn/gateway/lb/vips",
		"GET /api/v1/sdn/gateway/lb/vips/{protocol}/{address}/{port}",
		"DELETE /api/v1/sdn/gateway/lb/vips/{protocol}/{address}/{port}",
		"PUT /api/v1/sdn/gateway/lb/vips/{protocol}/{address}/{port}/backends",
		"GET /api/v1/sdn/gateway/lb/status",
		"GET /api/v1/sdn/gateway/nat64/status",
		"POST /api/v1/sdn/gateway/perf/flows",
		"GET /api/v1/sdn/gateway/perf/datapath",
		"GET /api/v1/sdn/gateway/perf/conntrack",
	} {
		require.True(t, registered[want], "%s did not register", want)
	}
}

func TestGatewayLBRoutes_RejectAnonymousCallers(t *testing.T) {
	router := newGatedTestRouter(t, &testHandlerRegistry{
		tokenHandler:   &anonymousAuth{},
		gatewayService: &platformv1.UnimplementedGatewayServiceServer{},
	})
	for _, tc := range gatewayLBProbes {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, http.StatusUnauthorized, probe(router, tc.method, tc.path))
		})
	}
}

func TestGatewayLBRoutes_RejectCallersWithoutTheAdminRole(t *testing.T) {
	router := newGatedTestRouter(t, &testHandlerRegistry{
		tokenHandler:   &sessionAuth{roles: []string{"user"}, tenantID: "system"},
		tenantID:       "system",
		gatewayService: &platformv1.UnimplementedGatewayServiceServer{},
	})
	for _, tc := range gatewayLBProbes {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, http.StatusForbidden, probe(router, tc.method, tc.path))
		})
	}
}

func TestGatewayLBRoutes_RejectAnAdminOfAnotherTenant(t *testing.T) {
	router := newGatedTestRouter(t, &testHandlerRegistry{
		tokenHandler:   &sessionAuth{roles: []string{common.ROLE_ADMIN}, tenantID: "tenant-a"},
		tenantID:       "system",
		gatewayService: &platformv1.UnimplementedGatewayServiceServer{},
	})
	for _, tc := range gatewayLBProbes {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, http.StatusForbidden, probe(router, tc.method, tc.path),
				"an admin of tenant-a reached the shared gateway")
		})
	}
}

func TestGatewayLBRoutes_AdmitTheSystemTenantAdmin(t *testing.T) {
	router := newGatedTestRouter(t, &testHandlerRegistry{
		tokenHandler:   &sessionAuth{roles: []string{common.ROLE_ADMIN}, tenantID: "system"},
		tenantID:       "system",
		gatewayService: &platformv1.UnimplementedGatewayServiceServer{},
	})
	for _, tc := range gatewayLBProbes {
		t.Run(tc.name, func(t *testing.T) {
			code := probe(router, tc.method, tc.path)
			assert.NotEqual(t, http.StatusUnauthorized, code)
			assert.NotEqual(t, http.StatusForbidden, code)
		})
	}
}
