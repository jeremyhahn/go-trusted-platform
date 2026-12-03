// Copyright (c) 2025 Jeremy Hahn
// SPDX-License-Identifier: AGPL-3.0-only

package tenant

import (
	"bytes"
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"sync"
	"testing"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// fakeQRDBTenants is a QRDB tenant client that implements only the four
// per-tenant barrier verbs the manager uses. Every other method of the
// embedded interface panics (nil embedded value), so a call the adapter
// should not make fails the test loudly. It also answers GetTenant with each
// tenant's isolation type (barrier unless set otherwise).
type fakeQRDBTenants struct {
	quicbaassdk.QRDBTenantClient

	mu          sync.Mutex
	inits       []*quicbaassdk.QRDBTenantBarrierInitRequest
	unseals     []*quicbaassdk.QRDBTenantBarrierUnsealRequest
	seals       []string
	statuses    []string
	sealed      map[string]bool
	initialized map[string]bool
	passphrase  map[string][]byte
	initErr     error

	// prefix tenants answer "prefix" from GetTenant; untyped tenants answer
	// an empty isolation type; every other tenant answers "barrier".
	prefix  map[string]bool
	untyped map[string]bool
	getErr  error
	gets    []string
}

func newFakeQRDBTenants() *fakeQRDBTenants {
	return &fakeQRDBTenants{
		sealed:      map[string]bool{},
		initialized: map[string]bool{},
		passphrase:  map[string][]byte{},
		prefix:      map[string]bool{},
		untyped:     map[string]bool{},
	}
}

func (f *fakeQRDBTenants) TenantBarrierInit(ctx context.Context, req *quicbaassdk.QRDBTenantBarrierInitRequest) (*quicbaassdk.QRDBTenantBarrierInitResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.inits = append(f.inits, req)
	// Mirrors go-qrdb v0.19.0-alpha: an init with no passphrase is refused
	// with ErrEmptyPassphrase.
	if len(req.Passphrase) == 0 {
		return nil, errors.New("qrdb: tenant barrier passphrase is empty")
	}
	if f.initErr != nil {
		return nil, f.initErr
	}
	// Mirrors go-qrdb: Initialize leaves the new barrier unsealed.
	f.initialized[req.TenantID] = true
	f.sealed[req.TenantID] = false
	f.passphrase[req.TenantID] = append([]byte(nil), req.Passphrase...)
	return &quicbaassdk.QRDBTenantBarrierInitResponse{}, nil
}

func (f *fakeQRDBTenants) TenantBarrierUnseal(ctx context.Context, req *quicbaassdk.QRDBTenantBarrierUnsealRequest) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.unseals = append(f.unseals, req)
	// Mirrors go-qrdb v0.19.0-alpha: an unseal of a tenant that was never
	// initialized, or with a key that is not the init passphrase, is refused
	// with a BarrierError (op unseal) and the tenant stays sealed.
	if !f.initialized[req.TenantID] || !bytes.Equal(req.Key, f.passphrase[req.TenantID]) {
		return errors.New("qrdb: tenant barrier unseal: key does not open the barrier")
	}
	f.sealed[req.TenantID] = false
	return nil
}

func (f *fakeQRDBTenants) TenantBarrierSeal(ctx context.Context, req *quicbaassdk.QRDBTenantBarrierSealRequest) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seals = append(f.seals, req.TenantID)
	f.sealed[req.TenantID] = true
	return nil
}

func (f *fakeQRDBTenants) TenantBarrierStatus(ctx context.Context, req *quicbaassdk.QRDBTenantBarrierStatusRequest) (*quicbaassdk.QRDBTenantBarrierStatusResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.statuses = append(f.statuses, req.TenantID)
	return &quicbaassdk.QRDBTenantBarrierStatusResponse{
		TenantID:       req.TenantID,
		Sealed:         f.sealed[req.TenantID],
		Initialized:    f.initialized[req.TenantID],
		Strategy:       "software",
		HardwareBacked: true,
	}, nil
}

func (f *fakeQRDBTenants) GetTenant(ctx context.Context, tenantID string) (*quicbaassdk.QRDBGetTenantResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gets = append(f.gets, tenantID)
	if f.getErr != nil {
		return nil, f.getErr
	}
	info := quicbaassdk.QRDBTenantInfo{ID: tenantID}
	switch {
	case f.untyped[tenantID]:
	case f.prefix[tenantID]:
		info.IsolationType = "prefix"
	default:
		info.IsolationType = "barrier"
	}
	return &quicbaassdk.QRDBGetTenantResponse{Tenant: info}, nil
}

func TestNewTenantBarrierClient_NilIsNil(t *testing.T) {
	bc := newSDKTenantBarrierClient(nil)
	if bc != nil {
		t.Fatalf("newSDKTenantBarrierClient(nil) = %#v, want a nil interface", bc)
	}

	m, err := NewManager(&ManagerConfig{
		IAMTenantClient:     newMockIAMClient(),
		IAMRoleClient:       newMockIAMClient(),
		TenantBarrierClient: bc,
		Config:              func() *Config { c := DefaultConfig(); c.EnableDEKIsolation = false; return c }(),
		Logger:              newTestLogger(),
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if m.BarrierConfigured() {
		t.Fatal("BarrierConfigured() = true with a nil SDK client, want false")
	}
}

// The only exported constructor of a barrier backend is the per-tenant one:
// an exported constructor of the unbound SDK adapter would let a caller
// route every tenant through a single client.
func TestBarrierClient_OnlyPerTenantConstructorExported(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "barrier_client.go", nil, 0)
	if err != nil {
		t.Fatalf("parse barrier_client.go: %v", err)
	}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || !fn.Name.IsExported() || fn.Type.Results == nil {
			continue
		}
		for _, res := range fn.Type.Results.List {
			if id, ok := res.Type.(*ast.Ident); ok && id.Name == "TenantBarrierClient" &&
				fn.Name.Name != "NewPerTenantBarrierClient" {
				t.Errorf("exported %s returns an unbound TenantBarrierClient; only NewPerTenantBarrierClient may", fn.Name.Name)
			}
		}
	}
}

func TestSDKTenantBarrierClient_ForwardsEachVerb(t *testing.T) {
	fake := newFakeQRDBTenants()
	bc := newSDKTenantBarrierClient(fake)
	if bc == nil {
		t.Fatal("newSDKTenantBarrierClient(fake) = nil")
	}
	ctx := context.Background()
	const id = "tenant-a"

	if err := bc.TenantBarrierInit(ctx, &quicbaassdk.QRDBTenantBarrierInitRequest{TenantID: id, Passphrase: []byte("operator-pass")}); err != nil {
		t.Fatalf("TenantBarrierInit: %v", err)
	}
	if err := bc.TenantBarrierUnseal(ctx, &quicbaassdk.QRDBTenantBarrierUnsealRequest{TenantID: id, Key: []byte("operator-pass")}); err != nil {
		t.Fatalf("TenantBarrierUnseal: %v", err)
	}
	st, err := bc.TenantBarrierStatus(ctx, &quicbaassdk.QRDBTenantBarrierStatusRequest{TenantID: id})
	if err != nil {
		t.Fatalf("TenantBarrierStatus: %v", err)
	}
	if st.Sealed || !st.Initialized || st.Strategy != "software" || !st.HardwareBacked {
		t.Fatalf("status after unseal = %+v, want unsealed, initialized, software, hardware-backed", st)
	}
	if err := bc.TenantBarrierSeal(ctx, &quicbaassdk.QRDBTenantBarrierSealRequest{TenantID: id}); err != nil {
		t.Fatalf("TenantBarrierSeal: %v", err)
	}

	if len(fake.inits) != 1 || fake.inits[0].TenantID != id || string(fake.inits[0].Passphrase) != "operator-pass" {
		t.Fatalf("inits = %+v, want one for %q with the operator passphrase", fake.inits, id)
	}
	if len(fake.unseals) != 1 || fake.unseals[0].TenantID != id || string(fake.unseals[0].Key) != "operator-pass" {
		t.Fatalf("unseals = %+v, want one for %q with the operator passphrase key", fake.unseals, id)
	}
	if len(fake.seals) != 1 || fake.seals[0] != id {
		t.Fatalf("seals = %v, want [%s]", fake.seals, id)
	}
	if len(fake.statuses) != 1 || fake.statuses[0] != id {
		t.Fatalf("statuses = %v, want [%s]", fake.statuses, id)
	}
}

// Two tenants never share a QRDB barrier client: each tenant ID resolves its
// own client from the factory, bound to that tenant (docs/SPEC.md client
// isolation), and repeated calls for one tenant reuse its bound client.
func TestPerTenantBarrierClient_TwoTenantsUseDistinctClients(t *testing.T) {
	var made []*fakeQRDBTenants
	bc := NewPerTenantBarrierClient(func() (quicbaassdk.QRDBTenantClient, error) {
		f := newFakeQRDBTenants()
		made = append(made, f)
		return f, nil
	})
	ctx := context.Background()
	for _, id := range []string{"tenant-a", "tenant-b", "tenant-a"} {
		if err := bc.TenantBarrierInit(ctx, &quicbaassdk.QRDBTenantBarrierInitRequest{TenantID: id, Passphrase: []byte("p-" + id)}); err != nil && id != "tenant-a" {
			t.Fatalf("init %s: %v", id, err)
		}
		if _, err := bc.TenantBarrierStatus(ctx, &quicbaassdk.QRDBTenantBarrierStatusRequest{TenantID: id}); err != nil {
			t.Fatalf("status %s: %v", id, err)
		}
	}
	if len(made) != 2 {
		t.Fatalf("factory made %d clients, want 2 (one per tenant)", len(made))
	}
	if made[0] == made[1] {
		t.Fatal("tenant-a and tenant-b share one client")
	}
	for i, id := range []string{"tenant-a", "tenant-b"} {
		for _, s := range made[i].statuses {
			if s != id {
				t.Fatalf("client %d (bound to %s) served tenant %s", i, id, s)
			}
		}
	}
	if len(made[0].statuses) != 2 || len(made[1].statuses) != 1 {
		t.Fatalf("statuses a=%v b=%v, want a twice and b once", made[0].statuses, made[1].statuses)
	}
}

func TestPerTenantBarrierClient_BoundClientRefusesOtherTenant(t *testing.T) {
	b := &boundTenantBarrierClient{tenantID: "tenant-a", inner: &sdkTenantBarrierClient{c: newFakeQRDBTenants()}}
	ctx := context.Background()
	if err := b.TenantBarrierSeal(ctx, &quicbaassdk.QRDBTenantBarrierSealRequest{TenantID: "tenant-b"}); !errors.Is(err, ErrBarrierTenantMismatch) {
		t.Fatalf("seal for another tenant: err = %v, want ErrBarrierTenantMismatch", err)
	}
	if _, err := b.TenantIsolationType(ctx, "tenant-b"); !errors.Is(err, ErrBarrierTenantMismatch) {
		t.Fatalf("isolation for another tenant: err = %v, want ErrBarrierTenantMismatch", err)
	}
}

func TestPerTenantBarrierClient_FactoryErrorNotCached(t *testing.T) {
	calls := 0
	bc := NewPerTenantBarrierClient(func() (quicbaassdk.QRDBTenantClient, error) {
		calls++
		if calls == 1 {
			return nil, errors.New("qrdb down")
		}
		return newFakeQRDBTenants(), nil
	})
	ctx := context.Background()
	req := &quicbaassdk.QRDBTenantBarrierStatusRequest{TenantID: "tenant-a"}
	if _, err := bc.TenantBarrierStatus(ctx, req); err == nil {
		t.Fatal("status with a failing factory: want an error")
	}
	if _, err := bc.TenantBarrierStatus(ctx, req); err != nil {
		t.Fatalf("status after the factory recovers: %v", err)
	}
	if NewPerTenantBarrierClient(nil) != nil {
		t.Fatal("NewPerTenantBarrierClient(nil) != nil")
	}
	if _, err := bc.TenantBarrierStatus(ctx, &quicbaassdk.QRDBTenantBarrierStatusRequest{}); err == nil {
		t.Fatal("status without a tenant ID: want an error")
	}
}

func cachedBarrierClients(t *testing.T, bc TenantBarrierClient) int {
	t.Helper()
	p, ok := bc.(*perTenantBarrierClient)
	if !ok {
		t.Fatalf("barrier client is %T, want *perTenantBarrierClient", bc)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.clients)
}

// An ID the server does not know must not leave a cached client behind,
// whether the miss is the client's first call or a later one.
func TestPerTenantBarrierClient_UnknownTenantNotCached(t *testing.T) {
	fake := newFakeQRDBTenants()
	bc := NewPerTenantBarrierClient(func() (quicbaassdk.QRDBTenantClient, error) { return fake, nil })
	ctx := context.Background()

	fake.getErr = status.Error(codes.NotFound, "tenant not found")
	for _, id := range []string{"ghost-1", "ghost-2", "ghost-3"} {
		if _, err := bc.TenantIsolationType(ctx, id); err == nil {
			t.Fatalf("isolation of unknown %s: want an error", id)
		}
	}
	if n := cachedBarrierClients(t, bc); n != 0 {
		t.Fatalf("cached clients after unknown IDs = %d, want 0", n)
	}

	fake.getErr = nil
	if _, err := bc.TenantIsolationType(ctx, "tenant-a"); err != nil {
		t.Fatalf("isolation of tenant-a: %v", err)
	}
	if n := cachedBarrierClients(t, bc); n != 1 {
		t.Fatalf("cached clients after a known tenant = %d, want 1", n)
	}
	// A known tenant that later answers not-found (deleted elsewhere) is
	// dropped; a transient error on a cached client keeps it.
	fake.getErr = errors.New("qrdb busy")
	if _, err := bc.TenantIsolationType(ctx, "tenant-a"); err == nil {
		t.Fatal("isolation with a busy backend: want an error")
	}
	if n := cachedBarrierClients(t, bc); n != 1 {
		t.Fatalf("cached clients after a transient error = %d, want 1", n)
	}
	fake.getErr = status.Error(codes.NotFound, "tenant not found")
	if _, err := bc.TenantIsolationType(ctx, "tenant-a"); err == nil {
		t.Fatal("isolation of a removed tenant: want an error")
	}
	if n := cachedBarrierClients(t, bc); n != 0 {
		t.Fatalf("cached clients after not-found = %d, want 0", n)
	}
}

// DeleteTenant drops the barrier client bound to the deleted tenant.
func TestManager_DeleteTenantEvictsBarrierClient(t *testing.T) {
	fake := newFakeQRDBTenants()
	bc := NewPerTenantBarrierClient(func() (quicbaassdk.QRDBTenantClient, error) { return fake, nil })
	iamClient := newMockIAMClient()
	cfg := &ManagerConfig{
		IAMTenantClient:     iamClient,
		IAMRoleClient:       iamClient,
		TenantBarrierClient: bc,
		Config:              DefaultConfig(),
		Logger:              newTestLogger(),
	}
	cfg.Config.EnableDEKIsolation = false
	m, err := NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	ctx := context.Background()
	entity, err := m.CreateTenant(ctx, &CreateTenantRequest{Name: "evict-on-delete"})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	if _, err := m.TenantBarrierStatus(ctx, entity.ID); err != nil {
		t.Fatalf("TenantBarrierStatus: %v", err)
	}
	if n := cachedBarrierClients(t, bc); n != 1 {
		t.Fatalf("cached clients before delete = %d, want 1", n)
	}
	if err := m.DeleteTenant(ctx, entity.ID); err != nil {
		t.Fatalf("DeleteTenant: %v", err)
	}
	if n := cachedBarrierClients(t, bc); n != 0 {
		t.Fatalf("cached clients after delete = %d, want 0", n)
	}
}

func TestSDKTenantBarrierClient_InitErrorPropagates(t *testing.T) {
	fake := newFakeQRDBTenants()
	fake.initErr = errors.New("barrier backend down")
	bc := newSDKTenantBarrierClient(fake)

	err := bc.TenantBarrierInit(context.Background(), &quicbaassdk.QRDBTenantBarrierInitRequest{TenantID: "t", Passphrase: []byte("operator-pass")})
	if !errors.Is(err, fake.initErr) {
		t.Fatalf("TenantBarrierInit error = %v, want %v", err, fake.initErr)
	}
}

func TestManager_BarrierLifecycleThroughSDKAdapter(t *testing.T) {
	fake := newFakeQRDBTenants()
	iamClient := newMockIAMClient()
	cfg := &ManagerConfig{
		IAMTenantClient:     iamClient,
		IAMRoleClient:       iamClient,
		TenantBarrierClient: newSDKTenantBarrierClient(fake),
		Config:              DefaultConfig(),
		Logger:              newTestLogger(),
	}
	cfg.Config.EnableDEKIsolation = false
	m, err := NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if !m.BarrierConfigured() {
		t.Fatal("BarrierConfigured() = false with the SDK adapter wired")
	}

	ctx := context.Background()
	entity, err := m.CreateTenant(ctx, &CreateTenantRequest{Name: "sdk-adapter-tenant"})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	id := entity.ID

	if err := m.InitTenantBarrier(ctx, id, []byte("operator-pass")); err != nil {
		t.Fatalf("InitTenantBarrier: %v", err)
	}
	st, err := m.TenantBarrierStatus(ctx, id)
	if err != nil {
		t.Fatalf("TenantBarrierStatus after init: %v", err)
	}
	if !st.Initialized || st.Sealed {
		t.Fatalf("status after init = %+v, want initialized and unsealed", st)
	}

	if err := m.SealTenantBarrier(ctx, id); err != nil {
		t.Fatalf("SealTenantBarrier after init: %v", err)
	}
	if err := m.UnsealTenantBarrier(ctx, id, []byte("operator-pass")); err != nil {
		t.Fatalf("UnsealTenantBarrier: %v", err)
	}
	if n := len(fake.unseals); n != 1 || string(fake.unseals[0].Key) != "operator-pass" || fake.unseals[0].TenantID != id {
		t.Fatalf("unseals = %+v, want one for %q with the operator passphrase key", fake.unseals, id)
	}
	st, err = m.TenantBarrierStatus(ctx, id)
	if err != nil {
		t.Fatalf("TenantBarrierStatus after unseal: %v", err)
	}
	if st.Sealed {
		t.Fatalf("status after unseal = %+v, want unsealed", st)
	}

	if err := m.SealTenantBarrier(ctx, id); err != nil {
		t.Fatalf("SealTenantBarrier: %v", err)
	}
	st, err = m.TenantBarrierStatus(ctx, id)
	if err != nil {
		t.Fatalf("TenantBarrierStatus after seal: %v", err)
	}
	if !st.Sealed {
		t.Fatalf("status after seal = %+v, want sealed", st)
	}
	if len(fake.seals) != 2 || fake.seals[0] != id || fake.seals[1] != id {
		t.Fatalf("seals = %v, want [%s %s]", fake.seals, id, id)
	}
}

// TestSDKTenantBarrierClient_UnsealRefusesWrongKey: like go-qrdb's
// TenantBarrierUnseal, an unseal whose key is not the init passphrase is
// refused and the tenant stays sealed; the init passphrase opens it.
func TestSDKTenantBarrierClient_UnsealRefusesWrongKey(t *testing.T) {
	fake := newFakeQRDBTenants()
	bc := newSDKTenantBarrierClient(fake)
	ctx := context.Background()
	const id = "t"

	if err := bc.TenantBarrierInit(ctx, &quicbaassdk.QRDBTenantBarrierInitRequest{TenantID: id, Passphrase: []byte("operator-pass")}); err != nil {
		t.Fatalf("TenantBarrierInit: %v", err)
	}
	// Initialize leaves the barrier open; seal it so the wrong key is
	// tried against a sealed barrier.
	if err := bc.TenantBarrierSeal(ctx, &quicbaassdk.QRDBTenantBarrierSealRequest{TenantID: id}); err != nil {
		t.Fatalf("TenantBarrierSeal: %v", err)
	}
	if err := bc.TenantBarrierUnseal(ctx, &quicbaassdk.QRDBTenantBarrierUnsealRequest{TenantID: id, Key: []byte("wrong-pass")}); err == nil {
		t.Fatal("TenantBarrierUnseal with a wrong key = nil, want a refusal")
	}
	st, err := bc.TenantBarrierStatus(ctx, &quicbaassdk.QRDBTenantBarrierStatusRequest{TenantID: id})
	if err != nil {
		t.Fatalf("TenantBarrierStatus: %v", err)
	}
	if !st.Sealed || !st.Initialized {
		t.Fatalf("status after a wrong-key unseal = %+v, want sealed and initialized", st)
	}
	if err := bc.TenantBarrierUnseal(ctx, &quicbaassdk.QRDBTenantBarrierUnsealRequest{TenantID: id, Key: []byte("operator-pass")}); err != nil {
		t.Fatalf("TenantBarrierUnseal with the init passphrase: %v", err)
	}
	st, err = bc.TenantBarrierStatus(ctx, &quicbaassdk.QRDBTenantBarrierStatusRequest{TenantID: id})
	if err != nil {
		t.Fatalf("TenantBarrierStatus: %v", err)
	}
	if st.Sealed {
		t.Fatalf("status after unseal with the init passphrase = %+v, want unsealed", st)
	}
}

// TestSDKTenantBarrierClient_UnsealUninitializedRefused: a tenant whose
// barrier was never initialized cannot be unsealed.
func TestSDKTenantBarrierClient_UnsealUninitializedRefused(t *testing.T) {
	fake := newFakeQRDBTenants()
	bc := newSDKTenantBarrierClient(fake)
	if err := bc.TenantBarrierUnseal(context.Background(), &quicbaassdk.QRDBTenantBarrierUnsealRequest{TenantID: "never-init", Key: []byte("operator-pass")}); err == nil {
		t.Fatal("TenantBarrierUnseal of a never-initialized tenant = nil, want a refusal")
	}
}

// TestManager_UnsealRefusesKeyOtherThanInitPassphrase: through the manager a
// wrong unseal key is an ErrBarrierOperationFailed for "unseal", the barrier
// stays sealed, and the init passphrase unseals it.
func TestManager_UnsealRefusesKeyOtherThanInitPassphrase(t *testing.T) {
	fake := newFakeQRDBTenants()
	m := newSDKAdapterManager(t, fake)
	ctx := context.Background()
	entity, err := m.CreateTenant(ctx, &CreateTenantRequest{Name: "wrong-key-tenant"})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	id := entity.ID
	if err := m.InitTenantBarrier(ctx, id, []byte("operator-pass")); err != nil {
		t.Fatalf("InitTenantBarrier: %v", err)
	}
	// Initialize leaves the barrier open; seal it before the wrong key.
	if err := m.SealTenantBarrier(ctx, id); err != nil {
		t.Fatalf("SealTenantBarrier after init: %v", err)
	}

	err = m.UnsealTenantBarrier(ctx, id, []byte("wrong-pass"))
	var failed ErrBarrierOperationFailed
	if !errors.As(err, &failed) || failed.Operation != "unseal" {
		t.Fatalf("UnsealTenantBarrier with a wrong key: err = %v, want ErrBarrierOperationFailed for unseal", err)
	}
	st, err := m.TenantBarrierStatus(ctx, id)
	if err != nil {
		t.Fatalf("TenantBarrierStatus after a wrong-key unseal: %v", err)
	}
	if !st.Sealed {
		t.Fatalf("status after a wrong-key unseal = %+v, want sealed", st)
	}

	if err := m.UnsealTenantBarrier(ctx, id, []byte("operator-pass")); err != nil {
		t.Fatalf("UnsealTenantBarrier with the init passphrase: %v", err)
	}
	st, err = m.TenantBarrierStatus(ctx, id)
	if err != nil {
		t.Fatalf("TenantBarrierStatus after unseal: %v", err)
	}
	if st.Sealed {
		t.Fatalf("status after unseal with the init passphrase = %+v, want unsealed", st)
	}

	if err := m.SealTenantBarrier(ctx, id); err != nil {
		t.Fatalf("SealTenantBarrier: %v", err)
	}
	st, err = m.TenantBarrierStatus(ctx, id)
	if err != nil {
		t.Fatalf("TenantBarrierStatus after seal: %v", err)
	}
	if !st.Sealed {
		t.Fatalf("status after seal = %+v, want sealed", st)
	}
}

// newSDKAdapterManager builds a Manager whose barrier client is the SDK
// adapter over fake.
func newSDKAdapterManager(t *testing.T, fake *fakeQRDBTenants) *Manager {
	t.Helper()
	iamClient := newMockIAMClient()
	cfg := &ManagerConfig{
		IAMTenantClient:     iamClient,
		IAMRoleClient:       iamClient,
		TenantBarrierClient: newSDKTenantBarrierClient(fake),
		Config:              DefaultConfig(),
		Logger:              newTestLogger(),
	}
	cfg.Config.EnableDEKIsolation = false
	m, err := NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	return m
}

// TestManager_CreateTenantSendsNoBarrierInit: creation has no operator
// passphrase, so it sends no Initialize and the barrier stays uninitialized
// until the operator runs InitTenantBarrier.
func TestManager_CreateTenantSendsNoBarrierInit(t *testing.T) {
	fake := newFakeQRDBTenants()
	m := newSDKAdapterManager(t, fake)
	ctx := context.Background()
	entity, err := m.CreateTenant(ctx, &CreateTenantRequest{Name: "no-init-at-create"})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	fake.mu.Lock()
	inits := len(fake.inits)
	fake.mu.Unlock()
	if inits != 0 {
		t.Fatalf("CreateTenant sent %d barrier Initialize requests, want 0", inits)
	}
	st, err := m.TenantBarrierStatus(ctx, entity.ID)
	if err != nil {
		t.Fatalf("TenantBarrierStatus: %v", err)
	}
	if st.Initialized {
		t.Fatalf("status after create = %+v, want uninitialized", st)
	}
}

// TestManager_BarrierOpsRefusedForNonBarrierIsolation: a tenant whose data
// routes through the shared store (prefix, or no type, which the engine reads
// as prefix) refuses Initialize, Unseal and Seal, so the card can never show
// Sealed over readable data; nothing reaches the barrier backend.
func TestManager_BarrierOpsRefusedForNonBarrierIsolation(t *testing.T) {
	cases := []struct {
		name string
		set  func(f *fakeQRDBTenants, id string)
	}{
		{"prefix", func(f *fakeQRDBTenants, id string) { f.prefix[id] = true }},
		{"untyped", func(f *fakeQRDBTenants, id string) { f.untyped[id] = true }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := newFakeQRDBTenants()
			m := newSDKAdapterManager(t, fake)
			ctx := context.Background()
			entity, err := m.CreateTenant(ctx, &CreateTenantRequest{Name: "iso-" + tc.name})
			if err != nil {
				t.Fatalf("CreateTenant: %v", err)
			}
			id := entity.ID
			fake.mu.Lock()
			tc.set(fake, id)
			inits, unseals, seals := len(fake.inits), len(fake.unseals), len(fake.seals)
			fake.mu.Unlock()

			ops := []struct {
				op string
				fn func() error
			}{
				{"init", func() error { return m.InitTenantBarrier(ctx, id, []byte("operator-pass")) }},
				{"unseal", func() error { return m.UnsealTenantBarrier(ctx, id, []byte("k")) }},
				{"seal", func() error { return m.SealTenantBarrier(ctx, id) }},
			}
			for _, o := range ops {
				err := o.fn()
				var bad ErrInvalidRequest
				if !errors.As(err, &bad) || !strings.Contains(bad.Reason, "prefix isolation") {
					t.Fatalf("%s on a %s tenant: err = %v, want ErrInvalidRequest naming prefix isolation", o.op, tc.name, err)
				}
			}
			fake.mu.Lock()
			defer fake.mu.Unlock()
			if len(fake.inits) != inits || len(fake.unseals) != unseals || len(fake.seals) != seals {
				t.Fatalf("a refused barrier operation reached the backend")
			}
		})
	}
}

// TestManager_BarrierOpsFailClosedOnIsolationLookupError: when the tenant's
// isolation type cannot be read, the barrier operation is refused with the
// lookup error and nothing reaches the barrier backend.
func TestManager_BarrierOpsFailClosedOnIsolationLookupError(t *testing.T) {
	fake := newFakeQRDBTenants()
	m := newSDKAdapterManager(t, fake)
	ctx := context.Background()
	entity, err := m.CreateTenant(ctx, &CreateTenantRequest{Name: "iso-lookup-down"})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	id := entity.ID
	fake.mu.Lock()
	fake.getErr = errors.New("qrdb tenant lookup down")
	inits, seals := len(fake.inits), len(fake.seals)
	fake.mu.Unlock()

	if err := m.InitTenantBarrier(ctx, id, []byte("operator-pass")); !errors.Is(err, fake.getErr) {
		t.Fatalf("InitTenantBarrier err = %v, want the lookup error", err)
	}
	if len(fake.inits) != inits {
		t.Fatalf("init reached the backend after a failed isolation lookup")
	}
	if err := m.SealTenantBarrier(ctx, id); !errors.Is(err, fake.getErr) {
		t.Fatalf("SealTenantBarrier err = %v, want the lookup error", err)
	}
	if len(fake.seals) != seals {
		t.Fatalf("seal reached the backend after a failed isolation lookup")
	}
}
