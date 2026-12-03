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

package iam

import (
	"context"
	"net/http"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The pinned embedded transport answers unknown-method for app update and
// rotation: the adapter reports both unsupported, and every other probed
// operation that answers (here: not found) supported.
func TestSupportsOperation_UnknownMethodIsUnsupported(t *testing.T) {
	t.Parallel()
	apps := &unimplementedApps{orderedApps: &orderedApps{}}
	adapter := NewQuicBaaSIAMAdapter(&unimplementedAppsClient{cov964Client: cov964NewClient(), apps: apps})
	ctx := context.Background()

	assert.False(t, adapter.SupportsOperation(ctx, OpUpdateApp))
	assert.False(t, adapter.SupportsOperation(ctx, OpRotateAppSecret))
	assert.True(t, adapter.SupportsOperation(ctx, OpValidatePolicy))
	assert.True(t, adapter.SupportsOperation(ctx, "GetApp"), "an operation the adapter does not probe is served")
}

func TestSupportsOperation_PolicyUpdateUnknownMethodIsUnsupported(t *testing.T) {
	t.Parallel()
	adapter := NewQuicBaaSIAMAdapter(&unknownMethodPolicyClient{
		cov964Client: cov964NewClient(),
		policies:     &unknownMethodPolicies{cov964Policies: &cov964Policies{}},
	})
	assert.False(t, adapter.SupportsOperation(context.Background(), OpUpdatePolicy))
}

// The capabilities gate on a route follows the client's support.
type fixedSupport map[string]bool

func (f fixedSupport) SupportsOperation(_ context.Context, op string) bool { return f[op] }

func TestBackendOp_CapabilityFollowsSupport(t *testing.T) {
	t.Parallel()
	noop := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	h := &backendOperation{Handler: noop, op: OpUpdateApp, support: fixedSupport{OpUpdateApp: false}}
	assert.True(t, h.CapabilityUnimplemented())
	h = &backendOperation{Handler: noop, op: OpUpdateApp, support: fixedSupport{OpUpdateApp: true}}
	assert.False(t, h.CapabilityUnimplemented())
}

// The IAM router wraps the four backend-dependent routes, and only those,
// when its client reports support.
func TestRouter_WrapsBackendDependentRoutes(t *testing.T) {
	t.Parallel()
	apps := &unimplementedApps{orderedApps: &orderedApps{}}
	adapter := NewQuicBaaSIAMAdapter(&unimplementedAppsClient{cov964Client: cov964NewClient(), apps: apps})
	r := &IAMRouter{handlers: NewIAMHandlers(nil, adapter, &mockPEPClient{}, nil), authz: Authorization{
		Authenticate:        func(h http.Handler) http.Handler { return h },
		RequireAdmin:        func(h http.Handler) http.Handler { return h },
		RequireSystemTenant: func(h http.Handler) http.Handler { return h },
		RequireOwnTenant:    func(h http.Handler) http.Handler { return h },
	}}
	router := mux.NewRouter()
	r.registerPolicyRoutes(router)
	r.registerAppRoutes(router)

	gated := map[string]bool{}
	require.NoError(t, router.Walk(func(route *mux.Route, _ *mux.Router, _ []*mux.Route) error {
		tpl, _ := route.GetPathTemplate()
		methods, _ := route.GetMethods()
		if gate, ok := route.GetHandler().(*backendOperation); ok {
			gated[methods[0]+" "+tpl] = gate.CapabilityUnimplemented()
		}
		return nil
	}))
	assert.Equal(t, map[string]bool{
		"POST /tenants/{tenant}/policies/validate": false,
		"PUT /tenants/{tenant}/policies/{id}":      false,
		"PUT /tenants/{tenant}/apps/{id}":          true,
		"POST /tenants/{tenant}/apps/{id}/rotate":  true,
	}, gated)
}
