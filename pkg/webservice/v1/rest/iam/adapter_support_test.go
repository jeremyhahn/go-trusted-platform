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
	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/transport/embedded"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// probePolicies is a policy client whose validate and test answer with
// fixed errors and count their calls; every other method, a write among
// them, panics through the nil embedded interface, so a probe that writes
// fails the test.
type probePolicies struct {
	iamsdk.PolicyClient
	validateErr, testErr error
	validated, tested    int
}

func (p *probePolicies) Validate(context.Context, string, *iamsdk.Policy) (*iamsdk.ValidationResult, error) {
	p.validated++
	if p.validateErr != nil {
		return nil, p.validateErr
	}
	return &iamsdk.ValidationResult{Valid: true}, nil
}

func (p *probePolicies) Test(context.Context, string, *iamsdk.TestPolicyRequest) (*iamsdk.TestPolicyResponse, error) {
	p.tested++
	return nil, p.testErr
}

// trapApps panics on every call: capability discovery never calls the
// app client.
type trapApps struct{ iamsdk.AppClient }

type probeClient struct {
	*cov964Client
	policies *probePolicies
}

func (c *probeClient) Policy() iamsdk.PolicyClient { return c.policies }
func (c *probeClient) App() iamsdk.AppClient       { return trapApps{} }

func unknownMethod() error { return embedded.NewUnknownMethodError("quicbaas.IAM.Policy", "Validate") }

// Capability discovery never calls a write verb: policy update, app update
// and secret rotation are reported served until they answer otherwise.
func TestSupportsOperation_WriteVerbsAreNeverProbed(t *testing.T) {
	t.Parallel()
	adapter := NewQuicBaaSIAMAdapter(&probeClient{cov964Client: cov964NewClient(), policies: &probePolicies{}})
	ctx := context.Background()
	for _, op := range []string{OpUpdatePolicy, OpUpdateApp, OpRotateAppSecret, "GetApp"} {
		assert.True(t, adapter.SupportsOperation(ctx, op), op)
	}
}

// The read-only verbs are probed; a typed unknown-method answer is
// definitive and cached, a not-found or a verdict means served.
func TestSupportsOperation_ReadOnlyProbesCacheDefinitiveAnswers(t *testing.T) {
	t.Parallel()
	policies := &probePolicies{validateErr: unknownMethod(), testErr: status.Error(codes.NotFound, "no such policy")}
	adapter := NewQuicBaaSIAMAdapter(&probeClient{cov964Client: cov964NewClient(), policies: policies})
	ctx := context.Background()

	assert.False(t, adapter.SupportsOperation(ctx, OpValidatePolicy))
	assert.False(t, adapter.SupportsOperation(ctx, OpValidatePolicy))
	assert.Equal(t, 1, policies.validated, "a definitive answer is cached")
	assert.True(t, adapter.SupportsOperation(ctx, OpTestPolicy))
	assert.True(t, adapter.SupportsOperation(ctx, OpTestPolicy))
	assert.Equal(t, 1, policies.tested, "a not-found proves the verb is served and is cached")
}

// A transient failure says nothing about support: it is not cached, and
// the next lookup asks the backend again.
func TestSupportsOperation_TransientFailureIsRetried(t *testing.T) {
	t.Parallel()
	for name, transient := range map[string]error{
		"unavailable": status.Error(codes.Unavailable, "backend down"),
		"timeout":     context.DeadlineExceeded,
		"invalid":     status.Error(codes.InvalidArgument, "bad probe"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			policies := &probePolicies{validateErr: transient}
			adapter := NewQuicBaaSIAMAdapter(&probeClient{cov964Client: cov964NewClient(), policies: policies})
			ctx := context.Background()

			assert.True(t, adapter.SupportsOperation(ctx, OpValidatePolicy), "an unknown answer is not a refusal")
			policies.validateErr = unknownMethod()
			assert.False(t, adapter.SupportsOperation(ctx, OpValidatePolicy), "the backend is asked again after a transient failure")
			assert.Equal(t, 2, policies.validated)
		})
	}
}

// A write verb's support is learned from the backend's answer to the
// operation itself: unknown-method disables it, a transient error does not.
func TestSupportsOperation_WriteVerbLearnedFromItsAnswer(t *testing.T) {
	t.Parallel()
	apps := &unimplementedApps{orderedApps: &orderedApps{apps: []iamsdk.Application{
		{ClientID: "c1", TenantID: "tenant-a", Name: "one", ResourcePrefix: "one/", ResponseTypes: []string{"code"}},
	}}}
	adapter := NewQuicBaaSIAMAdapter(&unimplementedAppsClient{cov964Client: cov964NewClient(), apps: apps})
	ctx := context.Background()

	assert.True(t, adapter.SupportsOperation(ctx, OpUpdateApp), "unknown until the backend answers")
	_, err := adapter.UpdateApp(ctx, "tenant-a", "c1", &iamsdk.UpdateAppRequest{Name: "x"})
	require.Error(t, err)
	assert.False(t, adapter.SupportsOperation(ctx, OpUpdateApp))
	assert.True(t, adapter.SupportsOperation(ctx, OpRotateAppSecret), "rotation has not answered yet")
	_, err = adapter.RotateAppSecret(ctx, "tenant-a", "c1")
	require.Error(t, err)
	assert.False(t, adapter.SupportsOperation(ctx, OpRotateAppSecret))

	transient := NewQuicBaaSIAMAdapter(&unknownMethodPolicyClient{
		cov964Client: cov964NewClient(),
		policies:     &unknownMethodPolicies{cov964Policies: &cov964Policies{}, err: status.Error(codes.Unavailable, "down")},
	})
	_, err = transient.UpdatePolicy(ctx, "tenant-a", "read-only", &UpdatePolicyRequest{Description: "x"})
	require.Error(t, err)
	assert.True(t, transient.SupportsOperation(ctx, OpUpdatePolicy), "a transient failure is not cached as unsupported")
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

// The IAM router wraps the backend-dependent routes, and only those, in
// both their tenant-explicit and flat forms, so the capabilities give the
// same answer for every alias of an operation.
func TestRouter_WrapsBackendDependentRoutes(t *testing.T) {
	t.Parallel()
	apps := &unimplementedApps{orderedApps: &orderedApps{apps: []iamsdk.Application{
		{ClientID: "c1", TenantID: "tenant-a", Name: "one", ResourcePrefix: "one/", ResponseTypes: []string{"code"}},
	}}}
	adapter := NewQuicBaaSIAMAdapter(&unimplementedAppsClient{cov964Client: cov964NewClient(), apps: apps})
	// The backend has refused app update and rotation once.
	_, _ = adapter.UpdateApp(context.Background(), "tenant-a", "c1", &iamsdk.UpdateAppRequest{Name: "x"})
	_, _ = adapter.RotateAppSecret(context.Background(), "tenant-a", "c1")
	r := &IAMRouter{handlers: NewIAMHandlers(nil, adapter, &mockPEPClient{}, nil), authz: Authorization{
		Authenticate:        func(h http.Handler) http.Handler { return h },
		RequireAdmin:        func(h http.Handler) http.Handler { return h },
		RequireSystemTenant: func(h http.Handler) http.Handler { return h },
		RequireOwnTenant:    func(h http.Handler) http.Handler { return h },
	}}
	router := mux.NewRouter()
	r.registerPolicyRoutes(router)
	r.registerAppRoutes(router)
	r.registerFlatRoutes(router)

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
		"POST /policies/validate":                  false,
		"POST /tenants/{tenant}/policies/test":     false,
		"POST /policies/test":                      false,
		"PUT /tenants/{tenant}/policies/{id}":      false,
		"PUT /policies/{id}":                       false,
		"PUT /tenants/{tenant}/apps/{id}":          true,
		"PUT /apps/{id}":                           true,
		"POST /tenants/{tenant}/apps/{id}/rotate":  true,
		"POST /apps/{id}/rotate":                   true,
	}, gated)
}
