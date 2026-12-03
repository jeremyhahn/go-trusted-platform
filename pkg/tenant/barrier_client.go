// Copyright (c) 2025 Jeremy Hahn
// SPDX-License-Identifier: AGPL-3.0-only

package tenant

import (
	"context"
	"errors"
	"fmt"
	"sync"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
)

// TenantClientFactory returns a fresh QRDB tenant client. The daemon passes
// the SDK's TenantMgmtService().Tenant so every tenant gets its own client.
type TenantClientFactory func() (quicbaassdk.QRDBTenantClient, error)

// ErrBarrierTenantMismatch is returned when a tenant-bound barrier client is
// asked to act on a tenant other than the one it is bound to.
var ErrBarrierTenantMismatch = errors.New("tenant barrier client is bound to another tenant")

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
func (p *perTenantBarrierClient) clientFor(tenantID string) (*boundTenantBarrierClient, bool, error) {
	if tenantID == "" {
		return nil, false, ErrInvalidRequest{Reason: "tenant ID is required"}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if c, ok := p.clients[tenantID]; ok {
		return c, false, nil
	}
	tc, err := p.factory()
	if err != nil {
		return nil, false, fmt.Errorf("resolve tenant barrier client for %s: %w", tenantID, err)
	}
	if tc == nil {
		return nil, false, fmt.Errorf("resolve tenant barrier client for %s: no client", tenantID)
	}
	c := &boundTenantBarrierClient{tenantID: tenantID, inner: &sdkTenantBarrierClient{c: tc}}
	p.clients[tenantID] = c
	return c, true, nil
}

// settle keeps the client bound to tenantID only while its tenant is known:
// a not-found answer drops it, and so does any failure of the call that
// created it, so IDs that never named a tenant do not stay cached.
func (p *perTenantBarrierClient) settle(tenantID string, created bool, err error) error {
	if err != nil && (created || isIAMNotFound(err)) {
		p.forget(tenantID)
	}
	return err
}

// forget drops the client bound to tenantID (after its tenant is deleted).
func (p *perTenantBarrierClient) forget(tenantID string) {
	p.mu.Lock()
	delete(p.clients, tenantID)
	p.mu.Unlock()
}

// tenantClientForgetter is implemented by barrier clients that cache
// per-tenant state; the manager calls it once a tenant is deleted.
type tenantClientForgetter interface {
	forget(tenantID string)
}

func (p *perTenantBarrierClient) TenantBarrierInit(ctx context.Context, req *quicbaassdk.QRDBTenantBarrierInitRequest) error {
	if req == nil {
		return ErrInvalidRequest{Reason: "request is required"}
	}
	c, created, err := p.clientFor(req.TenantID)
	if err != nil {
		return err
	}
	return p.settle(req.TenantID, created, c.TenantBarrierInit(ctx, req))
}

func (p *perTenantBarrierClient) TenantBarrierUnseal(ctx context.Context, req *quicbaassdk.QRDBTenantBarrierUnsealRequest) error {
	if req == nil {
		return ErrInvalidRequest{Reason: "request is required"}
	}
	c, created, err := p.clientFor(req.TenantID)
	if err != nil {
		return err
	}
	return p.settle(req.TenantID, created, c.TenantBarrierUnseal(ctx, req))
}

func (p *perTenantBarrierClient) TenantBarrierSeal(ctx context.Context, req *quicbaassdk.QRDBTenantBarrierSealRequest) error {
	if req == nil {
		return ErrInvalidRequest{Reason: "request is required"}
	}
	c, created, err := p.clientFor(req.TenantID)
	if err != nil {
		return err
	}
	return p.settle(req.TenantID, created, c.TenantBarrierSeal(ctx, req))
}

func (p *perTenantBarrierClient) TenantBarrierStatus(ctx context.Context, req *quicbaassdk.QRDBTenantBarrierStatusRequest) (*quicbaassdk.QRDBTenantBarrierStatusResponse, error) {
	if req == nil {
		return nil, ErrInvalidRequest{Reason: "request is required"}
	}
	c, created, err := p.clientFor(req.TenantID)
	if err != nil {
		return nil, err
	}
	resp, err := c.TenantBarrierStatus(ctx, req)
	return resp, p.settle(req.TenantID, created, err)
}

func (p *perTenantBarrierClient) TenantIsolationType(ctx context.Context, tenantID string) (string, error) {
	c, created, err := p.clientFor(tenantID)
	if err != nil {
		return "", err
	}
	iso, err := c.TenantIsolationType(ctx, tenantID)
	return iso, p.settle(tenantID, created, err)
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

// newSDKTenantBarrierClient wraps one QRDB tenant client for every tenant,
// with no per-tenant binding, so it stays unexported: callers outside the
// package build the backend with NewPerTenantBarrierClient, which binds one
// client to each tenant ID. A nil client returns a nil interface, so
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
	_, err := s.c.TenantBarrierInit(ctx, req)
	return err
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
