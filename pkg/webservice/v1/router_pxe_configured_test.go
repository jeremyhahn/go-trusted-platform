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
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/jwt"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// fakePXEServer stands in for the daemon's PXEGRPCService, which this
// package cannot import. Its Configured method reports whether the node
// has a PXE backend; without one every RPC answers Unavailable, as the
// daemon's requireService does.
type fakePXEServer struct {
	platformv1.UnimplementedPXEServiceServer
	configured bool
}

func (f *fakePXEServer) Configured() bool { return f.configured }

func (f *fakePXEServer) ListDevices(context.Context, *platformv1.ListPXEDevicesRequest) (*platformv1.ListPXEDevicesResponse, error) {
	if !f.configured {
		return nil, status.Error(codes.Unavailable, "PXE service is not configured on this node")
	}
	return &platformv1.ListPXEDevicesResponse{}, nil
}

// fakePXERegistry satisfies RestHandlerRegistry for the PXE accessors only;
// the embedded nil interface panics on any other accessor.
type fakePXERegistry struct {
	RestHandlerRegistry
	server platformv1.PXEServiceServer
	writer response.HttpWriter
}

func (f *fakePXERegistry) ResponseWriter() response.HttpWriter { return f.writer }

func (f *fakePXERegistry) PXEServiceServer() platformv1.PXEServiceServer { return f.server }

func (f *fakePXERegistry) PXEWebhookEnabled() bool { return false }

func (f *fakePXERegistry) JSONWebTokenHandler() jwt.TokenHandler {
	return &sessionAuth{roles: []string{common.ROLE_ADMIN}, tenantID: "system"}
}

func (f *fakePXERegistry) PlatformTokenMiddleware() middleware.AuthMiddleware { return nil }

func newPXETestRouter(t *testing.T, server platformv1.PXEServiceServer) *mux.Router {
	t.Helper()
	logger := testLogger()
	writer := response.NewResponseWriter(logger, nil)
	root := mux.NewRouter()
	api := root.PathPrefix("/api/v1").Subrouter()
	v1Router := &Router{
		logger:              logger,
		responseWriter:      writer,
		router:              api,
		restHandlerRegistry: &fakePXERegistry{server: server, writer: writer},
		serviceRegistry:     NewServiceRegistry(logger, writer),
	}
	v1Router.pxeRoutes()
	registerCapabilitiesEndpoint(api, v1Router.serviceRegistry, nil, writer, nil, nil)
	return root
}

// pxeOps are the operator routes the Web Console's PXE page gates on.
var pxeOps = []string{
	"GET /api/v1/pxe/status",
	"GET /api/v1/pxe/devices",
	"GET /api/v1/pxe/devices/{id}",
	"POST /api/v1/pxe/start",
	"POST /api/v1/pxe/stop",
	"POST /api/v1/pxe/devices/{id}/authorize",
	"PUT /api/v1/pxe/devices/{id}/state",
}

// A daemon without a PXE backend still builds the PXE gRPC service, which
// answers every RPC 503 SERVICE_NOT_CONFIGURED. Its ops must be listed
// disabled with the not-configured reason, so the console shows the
// not-configured page instead of reading the routes and getting 503.
func TestPXERoutes_NoBackendListedNotConfigured(t *testing.T) {
	root := newPXETestRouter(t, &fakePXEServer{configured: false})

	caps := getCapabilities(t, root)
	for _, op := range pxeOps {
		c, ok := caps[op]
		require.Truef(t, ok, "%s is not listed", op)
		require.Falsef(t, c.Enabled, "%s is listed enabled without a PXE backend", op)
		require.Equalf(t, CapabilityReasonNotConfigured+"pxe", c.Reason, "%s reason", op)
		require.Equalf(t, "pxe", c.Service, "%s service", op)
	}
	c, ok := caps["pxe"]
	require.True(t, ok, "the pxe service is not listed")
	require.Equal(t, CapabilityKindService, c.Kind)
	require.False(t, c.Enabled, "the pxe service is listed enabled")

	rec := httptest.NewRecorder()
	root.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/pxe/devices", nil))
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, "GET /api/v1/pxe/devices")
}

func TestPXERoutes_BackendListsOpsEnabled(t *testing.T) {
	root := newPXETestRouter(t, &fakePXEServer{configured: true})

	caps := getCapabilities(t, root)
	for _, op := range pxeOps {
		c, ok := caps[op]
		require.Truef(t, ok, "%s is not listed", op)
		require.Truef(t, c.Enabled, "%s is listed disabled: %q", op, c.Reason)
	}
	c, ok := caps["pxe"]
	require.True(t, ok, "the pxe service is not listed")
	require.True(t, c.Enabled, "the pxe service is listed disabled: %q", c.Reason)
}
