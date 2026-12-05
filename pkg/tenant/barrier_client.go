// Copyright (c) 2025 Jeremy Hahn
// SPDX-License-Identifier: AGPL-3.0-only

package tenant

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
)

// TenantClientFactory returns a fresh QRDB tenant client. The daemon passes
// the SDK's TenantMgmtService().Tenant so every tenant gets its own client.
type TenantClientFactory func() (quicbaassdk.QRDBTenantClient, error)

// ErrBarrierTenantMismatch is returned when a tenant-bound barrier client is
// asked to act on a tenant other than the one it is bound to.
var ErrBarrierTenantMismatch = errors.New("tenant barrier client is bound to another tenant")

// ErrBarrierInitShares is returned when a tenant barrier init answers with
// a share (Shamir) strategy: this client drives passphrase barriers only and
// has no share-claim flow. A share-strategy request is refused before any
// server call; a share outcome the server reports anyway is answered with
// this error rather than dropped silently.
var ErrBarrierInitShares = errors.New("tenant barrier share strategy is not supported by this client")

// ErrBarrierClientUnavailable is returned when no QRDB tenant client can be
// resolved for a tenant (the factory failed or returned none): the barrier
// backend is unreachable, not the tenant's barrier state unknown.
var ErrBarrierClientUnavailable = errors.New("tenant barrier client unavailable")

// ProbeTenantClientFactory resolves one QRDB tenant client from factory and
// closes it, so the daemon advertises the barrier only when the factory
// yields a usable client. A nil factory, a factory error and a nil client
// all return an error wrapping ErrBarrierClientUnavailable.
func ProbeTenantClientFactory(factory TenantClientFactory) error {
	if factory == nil {
		return fmt.Errorf("%w: no factory", ErrBarrierClientUnavailable)
	}
	tc, err := factory()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrBarrierClientUnavailable, err)
	}
	if tc == nil {
		return fmt.Errorf("%w: no client", ErrBarrierClientUnavailable)
	}
	closeTenantClient(tc)
	return nil
}

// perTenantBarrierClient resolves one QRDB tenant client per tenant ID and
// binds it to that tenant, so no two tenants share a barrier client
// (docs/SPEC.md client isolation). A bound client refuses a request whose
// tenant ID is not its own.
type perTenantBarrierClient struct {
	factory TenantClientFactory
	mu      sync.Mutex
	clients map[string]*boundTenantBarrierClient
}

// NewPerTenantBarrierClient returns a TenantBarrierClient that resolves a
// distinct QRDB tenant client, bound to the target tenant, for each tenant
// ID. A nil factory returns nil (no barrier backend).
func NewPerTenantBarrierClient(factory TenantClientFactory) TenantBarrierClient {
	if factory == nil {
		return nil
	}
	return &perTenantBarrierClient{factory: factory, clients: map[string]*boundTenantBarrierClient{}}
}

// clientFor returns the client bound to tenantID, creating it on first use.
// A factory failure is not cached, so the next call retries.
func (p *perTenantBarrierClient) clientFor(ctx context.Context, tenantID string) (*boundTenantBarrierClient, error) {
	if tenantID == "" {
		return nil, ErrInvalidRequest{Reason: "tenant ID is required"}
	}
	p.mu.Lock()
	c, ok := p.clients[tenantID]
	p.mu.Unlock()
	if ok {
		return c, nil
	}
	// The factory and the GetTenant round trip run outside p.mu, so a slow
	// lookup for one tenant does not block barrier calls for any other.
	tc, err := p.factory()
	if err != nil {
		return nil, fmt.Errorf("resolve tenant barrier client for %s: %w: %w", tenantID, ErrBarrierClientUnavailable, err)
	}
	if tc == nil {
		return nil, fmt.Errorf("resolve tenant barrier client for %s: %w: no client", tenantID, ErrBarrierClientUnavailable)
	}
	// Cache a client only for a tenant the server knows, so arbitrary
	// tenant IDs cannot grow the map (it is pruned on DeleteTenant).
	resp, err := tc.GetTenant(ctx, tenantID)
	if err != nil {
		closeTenantClient(tc)
		return nil, fmt.Errorf("resolve tenant barrier client for %s: %w", tenantID, err)
	}
	if resp == nil {
		closeTenantClient(tc)
		return nil, fmt.Errorf("resolve tenant barrier client for %s: %w", tenantID, ErrNilTenantInfo)
	}
	p.mu.Lock()
	if c, ok := p.clients[tenantID]; ok {
		// Another caller cached a client first: use it, close ours.
		p.mu.Unlock()
		closeTenantClient(tc)
		return c, nil
	}
	c = &boundTenantBarrierClient{tenantID: tenantID, inner: &sdkTenantBarrierClient{c: tc}}
	p.clients[tenantID] = c
	p.mu.Unlock()
	return c, nil
}

// closeTenantClient closes a tenant client that is not cached, when it holds
// a connection (implements io.Closer).
func closeTenantClient(tc quicbaassdk.QRDBTenantClient) {
	if cl, ok := tc.(io.Closer); ok {
		_ = cl.Close()
	}
}

// forget drops the client bound to tenantID (after its tenant is deleted)
// and closes it, like the discard paths in clientFor.
func (p *perTenantBarrierClient) forget(tenantID string) {
	p.mu.Lock()
	c, ok := p.clients[tenantID]
	delete(p.clients, tenantID)
	p.mu.Unlock()
	if ok && c != nil && c.inner != nil && c.inner.c != nil {
		closeTenantClient(c.inner.c)
	}
}

func (p *perTenantBarrierClient) TenantBarrierInit(ctx context.Context, req *quicbaassdk.QRDBTenantBarrierInitRequest) error {
	if req == nil {
		return ErrInvalidRequest{Reason: "request is required"}
	}
	c, err := p.clientFor(ctx, req.TenantID)
	if err != nil {
		return err
	}
	return c.TenantBarrierInit(ctx, req)
}

func (p *perTenantBarrierClient) TenantBarrierUnseal(ctx context.Context, req *quicbaassdk.QRDBTenantBarrierUnsealRequest) error {
	if req == nil {
		return ErrInvalidRequest{Reason: "request is required"}
	}
	c, err := p.clientFor(ctx, req.TenantID)
	if err != nil {
		return err
	}
	return c.TenantBarrierUnseal(ctx, req)
}

func (p *perTenantBarrierClient) TenantBarrierSeal(ctx context.Context, req *quicbaassdk.QRDBTenantBarrierSealRequest) error {
	if req == nil {
		return ErrInvalidRequest{Reason: "request is required"}
	}
	c, err := p.clientFor(ctx, req.TenantID)
	if err != nil {
		return err
	}
	return c.TenantBarrierSeal(ctx, req)
}

func (p *perTenantBarrierClient) TenantBarrierStatus(ctx context.Context, req *quicbaassdk.QRDBTenantBarrierStatusRequest) (*quicbaassdk.QRDBTenantBarrierStatusResponse, error) {
	if req == nil {
		return nil, ErrInvalidRequest{Reason: "request is required"}
	}
	c, err := p.clientFor(ctx, req.TenantID)
	if err != nil {
		return nil, err
	}
	return c.TenantBarrierStatus(ctx, req)
}

func (p *perTenantBarrierClient) TenantIsolationType(ctx context.Context, tenantID string) (string, error) {
	c, err := p.clientFor(ctx, tenantID)
	if err != nil {
		return "", err
	}
	return c.TenantIsolationType(ctx, tenantID)
}

// boundTenantBarrierClient is a barrier client bound to one tenant.
type boundTenantBarrierClient struct {
	tenantID string
	inner    *sdkTenantBarrierClient
}

func (b *boundTenantBarrierClient) check(tenantID string) error {
	if tenantID != b.tenantID {
		return ErrBarrierTenantMismatch
	}
	return nil
}

func (b *boundTenantBarrierClient) TenantBarrierInit(ctx context.Context, req *quicbaassdk.QRDBTenantBarrierInitRequest) error {
	if err := b.check(req.TenantID); err != nil {
		return err
	}
	return b.inner.TenantBarrierInit(ctx, req)
}

func (b *boundTenantBarrierClient) TenantBarrierUnseal(ctx context.Context, req *quicbaassdk.QRDBTenantBarrierUnsealRequest) error {
	if err := b.check(req.TenantID); err != nil {
		return err
	}
	return b.inner.TenantBarrierUnseal(ctx, req)
}

func (b *boundTenantBarrierClient) TenantBarrierSeal(ctx context.Context, req *quicbaassdk.QRDBTenantBarrierSealRequest) error {
	if err := b.check(req.TenantID); err != nil {
		return err
	}
	return b.inner.TenantBarrierSeal(ctx, req)
}

func (b *boundTenantBarrierClient) TenantBarrierStatus(ctx context.Context, req *quicbaassdk.QRDBTenantBarrierStatusRequest) (*quicbaassdk.QRDBTenantBarrierStatusResponse, error) {
	if err := b.check(req.TenantID); err != nil {
		return nil, err
	}
	return b.inner.TenantBarrierStatus(ctx, req)
}

func (b *boundTenantBarrierClient) TenantIsolationType(ctx context.Context, tenantID string) (string, error) {
	if err := b.check(tenantID); err != nil {
		return "", err
	}
	return b.inner.TenantIsolationType(ctx, tenantID)
}

// sdkTenantBarrierClient adapts the quicbaas SDK's QRDB tenant client to
// the manager's TenantBarrierClient boundary. The SDK's TenantBarrierInit
// also returns an init response (Shamir shares for that strategy); the
// manager's boundary carries only the error, so the response is dropped.
//
// It also reads the tenant's isolation type from GetTenant.
type sdkTenantBarrierClient struct {
	c quicbaassdk.QRDBTenantClient
}

var _ TenantBarrierClient = (*sdkTenantBarrierClient)(nil)

// newSDKTenantBarrierClient wraps a QRDB tenant client as an unbound
// barrier client. It stays unexported: one unbound client would serve every
// tenant, so callers outside the package get only NewPerTenantBarrierClient,
// whose clients are each bound to one tenant (docs/SPEC.md client
// isolation). A nil client returns a nil interface, so
// ManagerConfig.TenantBarrierClient stays nil and BarrierConfigured
// reports false.
func newSDKTenantBarrierClient(c quicbaassdk.QRDBTenantClient) TenantBarrierClient {
	if c == nil {
		return nil
	}
	return &sdkTenantBarrierClient{c: c}
}

// TenantBarrierInit initializes the tenant's barrier through the SDK.
func (s *sdkTenantBarrierClient) TenantBarrierInit(ctx context.Context, req *quicbaassdk.QRDBTenantBarrierInitRequest) error {
	// Refuse a share strategy before the server initializes the barrier:
	// after init the shares would be lost and the barrier left unsealable.
	if req != nil && (strings.EqualFold(req.Strategy, "shamir") || req.Threshold > 0 || req.Shares > 0) {
		return fmt.Errorf("%w: requested strategy %q, %d of %d shares", ErrBarrierInitShares, req.Strategy, req.Threshold, req.Shares)
	}
	resp, err := s.c.TenantBarrierInit(ctx, req)
	if err != nil {
		return err
	}
	// Fallback: the server chose a share strategy the request did not name.
	if resp != nil && (resp.Threshold > 0 || resp.TotalShares > 0 || resp.ShareCount > 0) {
		return fmt.Errorf("%w: tenant barrier initialized with strategy %q, %d of %d shares", ErrBarrierInitShares, resp.Strategy, resp.Threshold, resp.TotalShares)
	}
	return nil
}

// TenantBarrierUnseal unseals the tenant's barrier through the SDK.
func (s *sdkTenantBarrierClient) TenantBarrierUnseal(ctx context.Context, req *quicbaassdk.QRDBTenantBarrierUnsealRequest) error {
	return s.c.TenantBarrierUnseal(ctx, req)
}

// TenantBarrierSeal seals the tenant's barrier through the SDK.
func (s *sdkTenantBarrierClient) TenantBarrierSeal(ctx context.Context, req *quicbaassdk.QRDBTenantBarrierSealRequest) error {
	return s.c.TenantBarrierSeal(ctx, req)
}

// TenantBarrierStatus reports the tenant's barrier state through the SDK.
func (s *sdkTenantBarrierClient) TenantBarrierStatus(ctx context.Context, req *quicbaassdk.QRDBTenantBarrierStatusRequest) (*quicbaassdk.QRDBTenantBarrierStatusResponse, error) {
	return s.c.TenantBarrierStatus(ctx, req)
}

// TenantIsolationType answers the tenant's engine isolation type from the QRDB
// GetTenant response.
func (s *sdkTenantBarrierClient) TenantIsolationType(ctx context.Context, tenantID string) (string, error) {
	resp, err := s.c.GetTenant(ctx, tenantID)
	if err != nil {
		return "", err
	}
	if resp == nil {
		return "", ErrNilTenantInfo
	}
	return string(resp.Tenant.IsolationType), nil
}
