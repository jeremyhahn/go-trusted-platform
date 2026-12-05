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
	"sync/atomic"
	"testing"
	"time"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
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
	// initResp, when set, is the init response the fake answers with.
	initResp *quicbaassdk.QRDBTenantBarrierInitResponse

	// missing tenants answer a not-found error from GetTenant.
	missing map[string]bool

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
		missing:     map[string]bool{},
	}
}

func TestSDKTenantBarrierClient_InitRefusesShareStrategyResponse(t *testing.T) {
	fake := newFakeQRDBTenants()
	fake.initResp = &quicbaassdk.QRDBTenantBarrierInitResponse{
		TenantID:    "tenant-s",
		Strategy:    "shamir",
		Threshold:   2,
		TotalShares: 3,
		ShareCount:  3,
	}
	bc := newSDKTenantBarrierClient(fake)
	err := bc.TenantBarrierInit(context.Background(), &quicbaassdk.QRDBTenantBarrierInitRequest{TenantID: "tenant-s", Passphrase: []byte("p")})
	if !errors.Is(err, ErrBarrierInitShares) {
		t.Fatalf("init with a share-strategy response: err = %v, want ErrBarrierInitShares", err)
	}
}

func TestSDKTenantBarrierClient_InitPassphraseResponseAccepted(t *testing.T) {
	fake := newFakeQRDBTenants()
	fake.initResp = &quicbaassdk.QRDBTenantBarrierInitResponse{TenantID: "tenant-p", Strategy: "passphrase"}
	bc := newSDKTenantBarrierClient(fake)
	if err := bc.TenantBarrierInit(context.Background(), &quicbaassdk.QRDBTenantBarrierInitRequest{TenantID: "tenant-p", Passphrase: []byte("p")}); err != nil {
		t.Fatalf("init with a passphrase response: %v", err)
	}
}

func TestPerTenantBarrierClient_UnknownTenantAddsNoEntry(t *testing.T) {
	bc := NewPerTenantBarrierClient(func() (quicbaassdk.QRDBTenantClient, error) {
		f := newFakeQRDBTenants()
		f.missing["ghost"] = true
		return f, nil
	})
	ctx := context.Background()
	if _, err := bc.TenantBarrierStatus(ctx, &quicbaassdk.QRDBTenantBarrierStatusRequest{TenantID: "ghost"}); err == nil {
		t.Fatal("status for an unknown tenant succeeded")
	}
	if _, err := bc.TenantIsolationType(ctx, "ghost"); err == nil {
		t.Fatal("isolation type for an unknown tenant succeeded")
	}
	p := bc.(*perTenantBarrierClient)
	p.mu.Lock()
	n := len(p.clients)
	p.mu.Unlock()
	if n != 0 {
		t.Fatalf("client cache holds %d entries after unknown-tenant calls, want 0", n)
	}
	if _, err := bc.TenantBarrierStatus(ctx, &quicbaassdk.QRDBTenantBarrierStatusRequest{TenantID: "known"}); err != nil {
		t.Fatalf("status for a known tenant: %v", err)
	}
	p.mu.Lock()
	n = len(p.clients)
	p.mu.Unlock()
	if n != 1 {
		t.Fatalf("client cache holds %d entries after a known-tenant call, want 1", n)
	}
}

// A share-strategy init is refused before any server call: the server would
// otherwise initialize the barrier and the shares would be lost.
func TestSDKTenantBarrierClient_InitShareStrategyMakesNoInitCall(t *testing.T) {
	for name, req := range map[string]*quicbaassdk.QRDBTenantBarrierInitRequest{
		"shamir strategy": {TenantID: "tenant-s", Passphrase: []byte("p"), Strategy: "shamir"},
		"share counts":    {TenantID: "tenant-s", Passphrase: []byte("p"), Threshold: 2, Shares: 3},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newFakeQRDBTenants()
			bc := newSDKTenantBarrierClient(fake)
			err := bc.TenantBarrierInit(context.Background(), req)
			if !errors.Is(err, ErrBarrierInitShares) {
				t.Fatalf("share-strategy init: err = %v, want ErrBarrierInitShares", err)
			}
			fake.mu.Lock()
			n := len(fake.inits)
			fake.mu.Unlock()
			if n != 0 {
				t.Fatalf("share-strategy init made %d init calls, want 0", n)
			}
		})
	}
}

// gatedTenantClient blocks GetTenant for one tenant until release is closed,
// and counts Close calls, so tests can hold a lookup in flight.
type gatedTenantClient struct {
	*fakeQRDBTenants
	gate    string
	entered chan<- string
	release <-chan struct{}
	closed  *atomic.Int32
}

func (g *gatedTenantClient) GetTenant(ctx context.Context, tenantID string) (*quicbaassdk.QRDBGetTenantResponse, error) {
	if tenantID == g.gate {
		g.entered <- tenantID
		<-g.release
	}
	return g.fakeQRDBTenants.GetTenant(ctx, tenantID)
}

func (g *gatedTenantClient) Close() error {
	g.closed.Add(1)
	return nil
}

// waitDone fails the test when done does not close in time: a call that is
// blocked behind another tenant's lookup never finishes.
func waitDone(t *testing.T, done <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s did not finish: blocked behind an in-flight lookup", what)
	}
}

func TestPerTenantBarrierClient_SlowLookupDoesNotBlockCachedTenant(t *testing.T) {
	entered := make(chan string, 1)
	release := make(chan struct{})
	var closed atomic.Int32
	bc := NewPerTenantBarrierClient(func() (quicbaassdk.QRDBTenantClient, error) {
		return &gatedTenantClient{fakeQRDBTenants: newFakeQRDBTenants(), gate: "slow", entered: entered, release: release, closed: &closed}, nil
	})
	ctx := context.Background()
	if _, err := bc.TenantBarrierStatus(ctx, &quicbaassdk.QRDBTenantBarrierStatusRequest{TenantID: "cached"}); err != nil {
		t.Fatalf("status for the cached tenant: %v", err)
	}
	slowDone := make(chan struct{})
	go func() {
		defer close(slowDone)
		_, _ = bc.TenantBarrierStatus(ctx, &quicbaassdk.QRDBTenantBarrierStatusRequest{TenantID: "slow"})
	}()
	<-entered
	cachedDone := make(chan struct{})
	go func() {
		defer close(cachedDone)
		_, _ = bc.TenantBarrierStatus(ctx, &quicbaassdk.QRDBTenantBarrierStatusRequest{TenantID: "cached"})
	}()
	waitDone(t, cachedDone, "cached-tenant status")
	close(release)
	waitDone(t, slowDone, "slow-tenant status")
}

// TestPerTenantBarrierClient_DiscardedClientNotClosed: a discarded factory
// client is never closed, because the SDK tenant client is the shared QRDB
// transport and closing it would cut the daemon's only QRDB connection.
func TestPerTenantBarrierClient_DiscardedClientNotClosed(t *testing.T) {
	t.Run("unknown tenant", func(t *testing.T) {
		var closed atomic.Int32
		bc := NewPerTenantBarrierClient(func() (quicbaassdk.QRDBTenantClient, error) {
			f := newFakeQRDBTenants()
			f.missing["ghost"] = true
			return &gatedTenantClient{fakeQRDBTenants: f, closed: &closed}, nil
		})
		if _, err := bc.TenantBarrierStatus(context.Background(), &quicbaassdk.QRDBTenantBarrierStatusRequest{TenantID: "ghost"}); err == nil {
			t.Fatal("status for an unknown tenant succeeded")
		}
		if n := closed.Load(); n != 0 {
			t.Fatalf("closed %d clients for an unknown tenant, want 0", n)
		}
	})
	t.Run("losing concurrent lookup", func(t *testing.T) {
		entered := make(chan string, 2)
		release := make(chan struct{})
		var closed atomic.Int32
		bc := NewPerTenantBarrierClient(func() (quicbaassdk.QRDBTenantClient, error) {
			return &gatedTenantClient{fakeQRDBTenants: newFakeQRDBTenants(), gate: "t", entered: entered, release: release, closed: &closed}, nil
		})
		ctx := context.Background()
		var wg sync.WaitGroup
		errs := make([]error, 2)
		for i := range errs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, errs[i] = bc.TenantBarrierStatus(ctx, &quicbaassdk.QRDBTenantBarrierStatusRequest{TenantID: "t"})
			}()
		}
		bothIn := make(chan struct{})
		go func() {
			<-entered
			<-entered
			close(bothIn)
		}()
		waitDone(t, bothIn, "second concurrent lookup")
		close(release)
		wg.Wait()
		for i, err := range errs {
			if err != nil {
				t.Fatalf("caller %d: %v", i, err)
			}
		}
		if n := closed.Load(); n != 0 {
			t.Fatalf("closed %d clients after two concurrent lookups, want 0", n)
		}
		p := bc.(*perTenantBarrierClient)
		p.mu.Lock()
		n := len(p.clients)
		p.mu.Unlock()
		if n != 1 {
			t.Fatalf("client cache holds %d entries, want 1", n)
		}
	})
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
	if f.initResp != nil {
		return f.initResp, nil
	}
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
	if f.missing[tenantID] {
		return nil, errors.New("qrdb: tenant not found")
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

// TestBarrierClient_NoExportedUnboundConstructor covers F9: the package
// exports no constructor that returns a TenantBarrierClient other than the
// tenant-bound NewPerTenantBarrierClient.
func TestBarrierClient_NoExportedUnboundConstructor(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "barrier_client.go", nil, 0)
	if err != nil {
		t.Fatalf("parse barrier_client.go: %v", err)
	}
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || !fn.Name.IsExported() || fn.Type.Results == nil {
			continue
		}
		for _, r := range fn.Type.Results.List {
			if id, ok := r.Type.(*ast.Ident); ok && id.Name == "TenantBarrierClient" && fn.Name.Name != "NewPerTenantBarrierClient" {
				t.Errorf("exported %s returns a TenantBarrierClient not bound to one tenant", fn.Name.Name)
			}
		}
	}
}

func TestNewSDKTenantBarrierClient_NilIsNil(t *testing.T) {
	bc := newSDKTenantBarrierClient(nil)
	if bc != nil {
		t.Fatalf("NewTenantBarrierClient(nil) = %#v, want a nil interface", bc)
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

func TestSDKTenantBarrierClient_ForwardsEachVerb(t *testing.T) {
	fake := newFakeQRDBTenants()
	bc := newSDKTenantBarrierClient(fake)
	if bc == nil {
		t.Fatal("NewTenantBarrierClient(fake) = nil")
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

// TestManager_DeleteTenantEvictsPerTenantBarrierClient: deleting a tenant
// drops the QRDB client bound to it, so the per-tenant map does not grow
// with every tenant ever deleted.
func TestManager_DeleteTenantEvictsPerTenantBarrierClient(t *testing.T) {
	bc := NewPerTenantBarrierClient(func() (quicbaassdk.QRDBTenantClient, error) {
		return newFakeQRDBTenants(), nil
	})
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
	entity, err := m.CreateTenant(ctx, &CreateTenantRequest{Name: "evict-tenant"})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	id := entity.ID
	if err := m.InitTenantBarrier(ctx, id, []byte("operator-pass")); err != nil {
		t.Fatalf("InitTenantBarrier: %v", err)
	}
	p := bc.(*perTenantBarrierClient)
	cached := func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		_, ok := p.clients[id]
		return ok
	}
	if !cached() {
		t.Fatal("no client bound to the tenant after InitTenantBarrier")
	}
	if err := m.DeleteTenant(ctx, id); err != nil {
		t.Fatalf("DeleteTenant: %v", err)
	}
	if cached() {
		t.Fatal("client bound to the deleted tenant still cached")
	}
}

// TestPerTenantBarrierClient_ForgetDoesNotCloseClient: forgetting a deleted
// tenant drops its cached client without closing it: the SDK tenant client
// is the shared QRDB transport.
func TestPerTenantBarrierClient_ForgetDoesNotCloseClient(t *testing.T) {
	var closed atomic.Int32
	bc := NewPerTenantBarrierClient(func() (quicbaassdk.QRDBTenantClient, error) {
		return &gatedTenantClient{fakeQRDBTenants: newFakeQRDBTenants(), closed: &closed}, nil
	})
	if _, err := bc.TenantBarrierStatus(context.Background(), &quicbaassdk.QRDBTenantBarrierStatusRequest{TenantID: "t"}); err != nil {
		t.Fatalf("status: %v", err)
	}
	if n := closed.Load(); n != 0 {
		t.Fatalf("cached client closed %d times before forget, want 0", n)
	}
	p := bc.(*perTenantBarrierClient)
	p.forget("t")
	if n := closed.Load(); n != 0 {
		t.Fatalf("forget closed %d clients, want 0", n)
	}
	p.mu.Lock()
	_, cached := p.clients["t"]
	p.mu.Unlock()
	if cached {
		t.Fatal("forget left the client cached")
	}
	p.forget("t")
	if n := closed.Load(); n != 0 {
		t.Fatalf("second forget closed %d clients in total, want 0", n)
	}
}

// TestProbeTenantClientFactory_UnusableFactoryRefused covers F7: the daemon
// advertises the barrier only when the factory yields a usable client.
func TestProbeTenantClientFactory_UnusableFactoryRefused(t *testing.T) {
	for name, f := range map[string]TenantClientFactory{
		"nil factory": nil,
		"factory error": func() (quicbaassdk.QRDBTenantClient, error) {
			return nil, errors.New("qrdb down")
		},
		"nil client": func() (quicbaassdk.QRDBTenantClient, error) { return nil, nil },
	} {
		if err := ProbeTenantClientFactory(f); !errors.Is(err, ErrBarrierClientUnavailable) {
			t.Errorf("%s: err = %v, want ErrBarrierClientUnavailable", name, err)
		}
	}
	var closed atomic.Int32
	err := ProbeTenantClientFactory(func() (quicbaassdk.QRDBTenantClient, error) {
		return &gatedTenantClient{fakeQRDBTenants: newFakeQRDBTenants(), closed: &closed}, nil
	})
	if err != nil {
		t.Fatalf("usable factory: %v", err)
	}
	// the SDK tenant client is the shared QRDB transport: the probe must
	// never close it.
	if closed.Load() != 0 {
		t.Fatalf("probe client closed %d times, want 0", closed.Load())
	}
}

// TestManager_DeleteTenantWhenBarrierClientUnresolvable covers F7: a
// barrier backend whose tenant client cannot be resolved does not block
// tenant deletion.
func TestManager_DeleteTenantWhenBarrierClientUnresolvable(t *testing.T) {
	bc := NewPerTenantBarrierClient(func() (quicbaassdk.QRDBTenantClient, error) {
		return nil, errors.New("qrdb unreachable")
	})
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
	entity, err := m.CreateTenant(ctx, &CreateTenantRequest{Name: "unresolvable-tenant"})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	if _, err := m.TenantBarrierStatus(ctx, entity.ID); !errors.Is(err, ErrBarrierClientUnavailable) {
		t.Fatalf("TenantBarrierStatus err = %v, want ErrBarrierClientUnavailable", err)
	}
	if err := m.DeleteTenant(ctx, entity.ID); err != nil {
		t.Fatalf("DeleteTenant: %v", err)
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
