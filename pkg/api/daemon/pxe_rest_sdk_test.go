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
