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

//go:build codec_msgpack

package daemon

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
	computepxe "github.com/jeremyhahn/go-trusted-platform/pkg/compute/pxe"
	"github.com/jeremyhahn/go-trusted-platform/pkg/ipxe"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/netplan"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil"
	iammw "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware/iam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	pxerest "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/pxe"
	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	sdkrest "github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/rest"
)

// scopedPlatformToken is the platform-token validator for a caller holding
// scopes: whatever token it presents resolves to them.
type scopedPlatformToken struct {
	scopes []string
}

func (v scopedPlatformToken) Validate(context.Context, string, string, string, string) (*platformtoken.AuthorizedContext, error) {
	return &platformtoken.AuthorizedContext{Subject: "pxe-operator", Scopes: v.scopes}, nil
}

// connectPXEREST serves the PXE webservice as the daemon mounts it — the
// operator routes behind the platform-token middleware and the scope each
// RPC takes on gRPC, the enabled install webhook beside them — over TLS, and
// returns an SDK REST connection to it for a caller holding scopes (#975).
func connectPXEREST(t *testing.T, server platformv1.PXEServiceServer, scopes ...string) grpc.ClientConnInterface {
	t.Helper()
	url, bundle := servePXEREST(t, server, scopes...)
	adapter, err := sdkrest.Connect(context.Background(), platform.NewOptions(
		platform.WithRESTAddr(url),
		platform.WithTLSConfig(bundle.ClientTLSConfig()),
		platform.WithBearerToken("operator-token"),
	))
	return connection(t, adapter, err)
}

// servePXEREST serves the PXE webservice as connectPXEREST describes, over
// mutual TLS, and returns its URL and the TLS bundle a client presents.
func servePXEREST(t *testing.T, server platformv1.PXEServiceServer, scopes ...string) (string, *testutil.TestTLSBundle) {
	t.Helper()
	logger := logging.DefaultLogger()
	writer := response.NewResponseWriter(logger, nil)
	tokens, err := iammw.NewPlatformTokenMiddleware(logger, writer, scopedPlatformToken{scopes: scopes},
		iammw.PlatformTokenConfig{AllowBearer: true})
	require.NoError(t, err)

	pxe := pxerest.NewPXERouter(logger, server, writer, true)
	pxe.SetScopeAuthorizer(tokens)
	operator := mux.NewRouter()
	pxe.RegisterRoutes(operator.PathPrefix("/api/v1").Subrouter())
	machine := mux.NewRouter()
	pxe.RegisterMachineFacingRoutes(machine.PathPrefix("/api/v1").Subrouter())

	routes := http.NewServeMux()
	routes.HandleFunc("GET /health/live", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	routes.Handle("POST /api/v1/pxe/webhook/complete", machine)
	routes.Handle("/", tokens.Handler(operator))

	bundle := testutil.GenerateTestTLSBundle(t)
	srv := httptest.NewUnstartedServer(routes)
	srv.TLS = bundle.ServerTLSConfig()
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL, bundle
}

// TestSDKREST_PXEMethods drives every PXEService RPC through the SDK's REST
// transport and requires the reply and the call the service received to be
// the ones gRPC gives (#975).
func TestSDKREST_PXEMethods(t *testing.T) {
	testSDKPXEMethods(t, "REST", connectPXEREST)
}

// TestSDKREST_PXEMethodsRefuse requires REST to refuse a caller without the
// scope before the service is reached, and to return NotFound for a device
// the service does not have, as gRPC does.
func TestSDKREST_PXEMethodsRefuse(t *testing.T) {
	testSDKPXERefusesScope(t, "REST", connectPXEREST)
	testSDKPXERefusesNotFound(t, "REST", connectPXEREST)
}

// newRESTAuthorizeService builds a real PXE service holding one device walked
// to enrolled, as the CLI's real-service tests do.
func newRESTAuthorizeService(t *testing.T) (computepxe.Service, string) {
	t.Helper()
	return newRESTPXEDevice(t,
		computepxe.StateBooting, computepxe.StateInstalling, computepxe.StateInstallComplete,
		computepxe.StateEnrolling, computepxe.StateEnrolled,
	)
}

// newRESTPXEDevice is a PXE service with one registered device walked
// through states.
func newRESTPXEDevice(t *testing.T, states ...computepxe.ProvisioningState) (computepxe.Service, string) {
	t.Helper()
	ctx := context.Background()
	plan, err := netplan.New(netplan.Environment{ID: 4}, zone.Defaults())
	require.NoError(t, err)
	cfg, err := computepxe.NewServiceConfig(plan)
	require.NoError(t, err)
	cfg.BridgeName = "br-test"
	// An unstarted iPXE server: the test drives the state table, never boots.
	// The no-op VLAN integration stands in for the zone flow manager, since
	// quarantine and authorize are refused with nothing to enforce them.
	svc := computepxe.NewService(
		computepxe.WithIPXEServer(&ipxe.Server{}),
		computepxe.WithVLANIntegration(computepxe.NewNoopVLANIntegration(plan)),
	)
	require.NoError(t, svc.Initialize(ctx, cfg))
	dev, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)
	for _, s := range states {
		if s == computepxe.StateEnrolled {
			// enrolled belongs to SetDeviceEnrolled (it records the serial).
			require.NoError(t, svc.SetDeviceEnrolled(ctx, dev.ID, "serial-1"), "to %s", s)
			continue
		}
		require.NoError(t, svc.UpdateDeviceState(ctx, dev.ID, s, string(s)), "to %s", s)
	}
	return svc, dev.ID
}

// TestSDKREST_PXEAuthorizeEnrolledDevice walks the CLI's authorize fallback
// over REST with a pxe:write-only caller: Authorize of an enrolled device is
// FailedPrecondition (as over gRPC), and UpdateState to authorizing then
// Authorize authorizes it.
func TestSDKREST_PXEAuthorizeEnrolledDevice(t *testing.T) {
	// The device's port moves for real (through the no-op VLAN integration),
	// so the target must be a zone of the environment-4 plan: control plane.
	const controlPlaneVLAN = 406
	svc, id := newRESTAuthorizeService(t)
	conn := connectPXEREST(t, NewPXEGRPCService(logging.DefaultLogger(), svc), "pxe:write")
	ctx := context.Background()

	err := conn.Invoke(ctx, platformv1.PXEService_Authorize_FullMethodName,
		&platformv1.AuthorizePXEDeviceRequest{DeviceId: id, TargetVlan: controlPlaneVLAN},
		&platformv1.AuthorizePXEDeviceResponse{})
	require.Equal(t, codes.FailedPrecondition, status.Code(err), "authorize of an enrolled device: %v", err)

	require.NoError(t, conn.Invoke(ctx, platformv1.PXEService_UpdateState_FullMethodName,
		&platformv1.UpdatePXEStateRequest{
			DeviceId: id,
			State:    platformv1.ProvisioningState_PROVISIONING_STATE_AUTHORIZING,
			Reason:   "authorize",
		},
		&platformv1.UpdatePXEStateResponse{}))

	resp := &platformv1.AuthorizePXEDeviceResponse{}
	require.NoError(t, conn.Invoke(ctx, platformv1.PXEService_Authorize_FullMethodName,
		&platformv1.AuthorizePXEDeviceRequest{DeviceId: id, TargetVlan: controlPlaneVLAN}, resp))
	require.Equal(t, platformv1.ProvisioningState_PROVISIONING_STATE_AUTHORIZED, resp.GetDevice().GetState())
	require.Equal(t, uint32(controlPlaneVLAN), resp.GetDevice().GetTargetVlan())
}

// TestSDKREST_PXEAuthorizeNotEnrolledDevice: over REST, a device that has
// not enrolled refuses both Authorize and the UpdateState to authorizing the
// CLI falls back to with FailedPrecondition, as over gRPC (docs/SPEC.md
// transport parity), and keeps its state.
func TestSDKREST_PXEAuthorizeNotEnrolledDevice(t *testing.T) {
	svc, id := newRESTPXEDevice(t, computepxe.StateBooting)
	conn := connectPXEREST(t, NewPXEGRPCService(logging.DefaultLogger(), svc), "pxe:write")
	ctx := context.Background()

	err := conn.Invoke(ctx, platformv1.PXEService_Authorize_FullMethodName,
		&platformv1.AuthorizePXEDeviceRequest{DeviceId: id, TargetVlan: 20},
		&platformv1.AuthorizePXEDeviceResponse{})
	require.Equal(t, codes.FailedPrecondition, status.Code(err), "authorize of a booting device: %v", err)

	err = conn.Invoke(ctx, platformv1.PXEService_UpdateState_FullMethodName,
		&platformv1.UpdatePXEStateRequest{
			DeviceId: id,
			State:    platformv1.ProvisioningState_PROVISIONING_STATE_AUTHORIZING,
			Reason:   "authorize",
		},
		&platformv1.UpdatePXEStateResponse{})
	require.Equal(t, codes.FailedPrecondition, status.Code(err), "booting to authorizing: %v", err)

	dev, err := svc.GetDevice(ctx, id)
	require.NoError(t, err)
	require.Equal(t, computepxe.StateBooting, dev.State)
}

// TestSDKREST_PXERegisterConflictKeepsItsReason drives the real service
// through the daemon's REST route and the SDK: only a duplicate MAC is
// AlreadyExists (an idempotent retry); a port held by another device and a
// service that cannot enforce the quarantine publish no device and are
// FailedPrecondition, as over gRPC.
func TestSDKREST_PXERegisterConflictKeepsItsReason(t *testing.T) {
	ctx := context.Background()
	svc, _ := newRESTPXEDevice(t) // 00:11:22:33:44:55 on port-1
	conn := connectPXEREST(t, NewPXEGRPCService(logging.DefaultLogger(), svc), "pxe:write")

	err := conn.Invoke(ctx, platformv1.PXEService_RegisterDevice_FullMethodName,
		&platformv1.RegisterPXEDeviceRequest{MacAddress: "00:11:22:33:44:55", PortId: "port-1"},
		&platformv1.RegisterPXEDeviceResponse{})
	require.Equal(t, codes.AlreadyExists, status.Code(err), "same MAC again: %v", err)

	err = conn.Invoke(ctx, platformv1.PXEService_RegisterDevice_FullMethodName,
		&platformv1.RegisterPXEDeviceRequest{MacAddress: "00:11:22:33:44:66", PortId: "port-1"},
		&platformv1.RegisterPXEDeviceResponse{})
	require.Equal(t, codes.FailedPrecondition, status.Code(err), "new MAC on a held port: %v", err)
	_, lookupErr := svc.GetDeviceByMAC(ctx, "00:11:22:33:44:66")
	require.Error(t, lookupErr, "a refused registration publishes no device")

	// No VLAN integration: the registration is refused unenforced.
	plan, err := netplan.New(netplan.Environment{ID: 4}, zone.Defaults())
	require.NoError(t, err)
	cfg, err := computepxe.NewServiceConfig(plan)
	require.NoError(t, err)
	cfg.BridgeName = "br-test"
	bare := computepxe.NewService(computepxe.WithIPXEServer(&ipxe.Server{}))
	require.NoError(t, bare.Initialize(ctx, cfg))
	bareConn := connectPXEREST(t, NewPXEGRPCService(logging.DefaultLogger(), bare), "pxe:write")
	err = bareConn.Invoke(ctx, platformv1.PXEService_RegisterDevice_FullMethodName,
		&platformv1.RegisterPXEDeviceRequest{MacAddress: "00:11:22:33:44:77", PortId: "port-2"},
		&platformv1.RegisterPXEDeviceResponse{})
	require.Equal(t, codes.FailedPrecondition, status.Code(err), "no enforcement: %v", err)
	_, lookupErr = bare.GetDeviceByMAC(ctx, "00:11:22:33:44:77")
	require.Error(t, lookupErr, "an unenforced registration publishes no device")
}

// TestGatewayRegister_HeldPortIsAConflictNotNotFound drives the gateway's
// registration route over the real service: the same MAC again is answered
// with its device ID, while a new MAC on a port another device holds is a
// 409 naming the port, not a 404 from the duplicate-MAC lookup.
func TestGatewayRegister_HeldPortIsAConflictNotNotFound(t *testing.T) {
	svc, id := newRESTPXEDevice(t) // 00:11:22:33:44:55 on port-1
	logger := logging.DefaultLogger()
	router := pxerest.NewPXERouter(logger, NewPXEGRPCService(logger, svc), response.NewResponseWriter(logger, nil), false)
	root := mux.NewRouter()
	router.RegisterGatewayRoutes(root.PathPrefix("/api/v1").Subrouter())
	register := func(mac string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/provisioning/devices/"+mac+"/register",
			strings.NewReader(`{"port_id":"port-1"}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		root.ServeHTTP(rec, req)
		return rec
	}

	same := register("00:11:22:33:44:55")
	require.Equal(t, http.StatusOK, same.Code, same.Body.String())
	require.Contains(t, same.Body.String(), id)

	other := register("00:11:22:33:44:66")
	require.Equal(t, http.StatusConflict, other.Code, other.Body.String())
	require.Contains(t, other.Body.String(), "port-1")
}
