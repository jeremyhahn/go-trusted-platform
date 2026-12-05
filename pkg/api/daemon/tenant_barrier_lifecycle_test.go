package daemon

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// lifecycleQRDBTenants is a QRDB tenant client fake that keeps one barrier
// per tenant the way go-qrdb does: Initialize leaves it unsealed, Unseal
// needs the init passphrase, Seal closes it. Only the methods the
// per-tenant barrier client calls are implemented.
type lifecycleQRDBTenants struct {
	quicbaassdk.QRDBTenantClient

	mu          *sync.Mutex
	initialized map[string]bool
	sealed      map[string]bool
	passphrase  map[string][]byte
	closed      *int
}

func (f *lifecycleQRDBTenants) GetTenant(_ context.Context, tenantID string) (*quicbaassdk.QRDBGetTenantResponse, error) {
	return &quicbaassdk.QRDBGetTenantResponse{Tenant: quicbaassdk.QRDBTenantInfo{ID: tenantID, IsolationType: "barrier"}}, nil
}

func (f *lifecycleQRDBTenants) TenantBarrierInit(_ context.Context, req *quicbaassdk.QRDBTenantBarrierInitRequest) (*quicbaassdk.QRDBTenantBarrierInitResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(req.Passphrase) == 0 {
		return nil, errors.New("qrdb: tenant barrier passphrase is empty")
	}
	f.initialized[req.TenantID] = true
	f.sealed[req.TenantID] = false
	f.passphrase[req.TenantID] = append([]byte(nil), req.Passphrase...)
	return &quicbaassdk.QRDBTenantBarrierInitResponse{TenantID: req.TenantID, Strategy: "passphrase"}, nil
}

func (f *lifecycleQRDBTenants) TenantBarrierUnseal(_ context.Context, req *quicbaassdk.QRDBTenantBarrierUnsealRequest) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.initialized[req.TenantID] || !bytes.Equal(req.Key, f.passphrase[req.TenantID]) {
		return errors.New("qrdb: tenant barrier unseal: key does not open the barrier")
	}
	f.sealed[req.TenantID] = false
	return nil
}

func (f *lifecycleQRDBTenants) TenantBarrierSeal(_ context.Context, req *quicbaassdk.QRDBTenantBarrierSealRequest) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sealed[req.TenantID] = true
	return nil
}

func (f *lifecycleQRDBTenants) TenantBarrierStatus(_ context.Context, req *quicbaassdk.QRDBTenantBarrierStatusRequest) (*quicbaassdk.QRDBTenantBarrierStatusResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	init := f.initialized[req.TenantID]
	return &quicbaassdk.QRDBTenantBarrierStatusResponse{
		TenantID:    req.TenantID,
		Initialized: init,
		Sealed:      !init || f.sealed[req.TenantID],
		Strategy:    "passphrase",
	}, nil
}

func (f *lifecycleQRDBTenants) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	*f.closed++
	return nil
}

// TestTenantBarrierLifecycleThroughGRPCServer covers F14: the successful
// barrier lifecycle (init, seal, unseal, status) driven through the
// platform's tenant gRPC server, over a real tenant.Manager whose barrier
// client is the production per-tenant client (NewPerTenantBarrierClient)
// on a fake QRDB tenant client. A wrong unseal key is refused and the
// barrier stays sealed.
func TestTenantBarrierLifecycleThroughGRPCServer(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	var mu sync.Mutex
	closed := 0
	shared := struct {
		initialized, sealed map[string]bool
		passphrase          map[string][]byte
	}{map[string]bool{}, map[string]bool{}, map[string][]byte{}}
	factoryCalls := 0
	factory := func() (quicbaassdk.QRDBTenantClient, error) {
		mu.Lock()
		factoryCalls++
		mu.Unlock()
		return &lifecycleQRDBTenants{
			mu:          &mu,
			initialized: shared.initialized,
			sealed:      shared.sealed,
			passphrase:  shared.passphrase,
			closed:      &closed,
		}, nil
	}
	require.NoError(t, tenant.ProbeTenantClientFactory(factory))

	cfg := tenant.DefaultConfig()
	cfg.EnableDEKIsolation = false
	manager, err := tenant.NewManager(&tenant.ManagerConfig{
		IAMTenantClient:     newMockIAMClientForServer(),
		IAMRoleClient:       newMockIAMClientForServer(),
		TenantBarrierClient: tenant.NewPerTenantBarrierClient(factory),
		Config:              cfg,
		Logger:              quiet,
	})
	require.NoError(t, err)
	require.True(t, manager.BarrierConfigured())

	server := NewTenantGRPCServer(WithTenantLogger(quiet))
	server.SetManager(manager)
	require.True(t, server.BarrierConfigured())

	sys, err := server.CreateTenant(operatorContext(), &platformv1.CreateTenantRequest{Name: "lifecycle-system"})
	require.NoError(t, err)
	server.SetSystemTenant(sys.GetTenant().GetId())
	created, err := server.CreateTenant(operatorContext(), &platformv1.CreateTenantRequest{Name: "lifecycle-tenant"})
	require.NoError(t, err)
	id := created.GetTenant().GetId()
	ctx := tokenCallerContext(id)

	barrierStatus := func(stage string) *platformv1.TenantBarrierStatus {
		t.Helper()
		resp, err := server.GetTenantBarrierStatus(ctx, &platformv1.GetTenantBarrierStatusRequest{TenantId: id})
		require.NoError(t, err, "status %s", stage)
		st := resp.GetBarrierStatus()
		require.Equal(t, id, st.GetTenantId(), "status %s", stage)
		return st
	}

	st := barrierStatus("after create")
	require.False(t, st.GetInitialized(), "a new tenant's barrier is uninitialized")

	initResp, err := server.InitTenantBarrier(ctx, &platformv1.InitTenantBarrierRequest{TenantId: id, Passphrase: "operator-pass"})
	require.NoError(t, err)
	require.True(t, initResp.GetStatus().GetSuccess())
	st = barrierStatus("after init")
	require.True(t, st.GetInitialized())
	require.False(t, st.GetSealed(), "init leaves the barrier unsealed")

	sealResp, err := server.SealTenantBarrier(ctx, &platformv1.SealTenantBarrierRequest{TenantId: id})
	require.NoError(t, err)
	require.True(t, sealResp.GetStatus().GetSuccess())
	st = barrierStatus("after seal")
	require.True(t, st.GetSealed())

	_, err = server.UnsealTenantBarrier(ctx, &platformv1.UnsealTenantBarrierRequest{TenantId: id, Key: []byte("wrong-pass")})
	require.Error(t, err, "a wrong key is refused")
	require.NotEqual(t, codes.OK, status.Code(err))
	require.True(t, barrierStatus("after a wrong-key unseal").GetSealed())

	unsealResp, err := server.UnsealTenantBarrier(ctx, &platformv1.UnsealTenantBarrierRequest{TenantId: id, Key: []byte("operator-pass")})
	require.NoError(t, err)
	require.True(t, unsealResp.GetStatus().GetSuccess())
	st = barrierStatus("after unseal")
	require.True(t, st.GetInitialized())
	require.False(t, st.GetSealed())

	mu.Lock()
	calls := factoryCalls
	mu.Unlock()
	// One probe client plus one client bound to the tenant, reused for
	// every call after the first.
	require.Equal(t, 2, calls, "the tenant's barrier client is resolved once and reused")

	_, err = server.DeleteTenant(ctx, &platformv1.DeleteTenantRequest{TenantId: id})
	require.NoError(t, err)
	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, 2, closed, "the probe client and the deleted tenant's client are closed")
}
