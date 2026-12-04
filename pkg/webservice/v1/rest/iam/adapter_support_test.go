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
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/mux"
	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

// supportTenant is the tenant the former write-based probe addressed.
const supportTenant = "system"

// supportProbeName is the name the former write-based probe used for the
// policy and app it addressed.
const supportProbeName = "capability-probe-does-not-exist"

// embeddedIAM starts a real in-memory QuicBaaS and returns its IAM SDK
// client (embedded transport) and its factory, with the system tenant
// present.
func embeddedIAM(t *testing.T) (iamsdk.Client, *quicbaas.Factory) {
	t.Helper()
	ctx := context.Background()
	f, err := quicbaas.NewFactory(quicbaas.MemoryTestConfig(t), logging.DefaultLogger(), nil)
	require.NoError(t, err)
	require.NoError(t, f.Start(ctx))
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := f.Stop(stopCtx); err != nil {
			t.Errorf("Stop: %v", err)
		}
	})
	client := f.SDK().Identity().IAM()
	if _, err := client.Tenant().Get(ctx, supportTenant); err != nil {
		_, err = NewQuicBaaSIAMAdapter(client).CreateTenant(ctx, &CreateTenantRequest{ID: supportTenant, Name: supportTenant})
		require.NoError(t, err)
	}
	return client, f
}

// writeRecordingClient is the real embedded IAM client with every call of
// the four backend-dependent operations recorded before it is passed on.
type writeRecordingClient struct {
	iamsdk.Client
	mu    sync.Mutex
	calls []string
}

func (c *writeRecordingClient) record(call string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, call)
}

func (c *writeRecordingClient) recorded() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.calls...)
}

func (c *writeRecordingClient) Policy() iamsdk.PolicyClient {
	return recordingPolicies{PolicyClient: c.Client.Policy(), rec: c}
}

func (c *writeRecordingClient) App() iamsdk.AppClient {
	return recordingApps{AppClient: c.Client.App(), rec: c}
}

type recordingPolicies struct {
	iamsdk.PolicyClient
	rec *writeRecordingClient
}

func (p recordingPolicies) Update(ctx context.Context, tenantID, name string, req *iamsdk.UpdatePolicyRequest) (*iamsdk.Policy, error) {
	p.rec.record("Policy.Update " + tenantID + "/" + name)
	return p.PolicyClient.Update(ctx, tenantID, name, req)
}

func (p recordingPolicies) Validate(ctx context.Context, tenantID string, policy *iamsdk.Policy) (*iamsdk.ValidationResult, error) {
	p.rec.record("Policy.Validate " + tenantID)
	return p.PolicyClient.Validate(ctx, tenantID, policy)
}

type recordingApps struct {
	iamsdk.AppClient
	rec *writeRecordingClient
}

func (a recordingApps) Update(ctx context.Context, tenantID, clientID string, req *iamsdk.UpdateAppRequest) (*iamsdk.Application, error) {
	a.rec.record("App.Update " + tenantID + "/" + clientID)
	return a.AppClient.Update(ctx, tenantID, clientID, req)
}

func (a recordingApps) RotateSecret(ctx context.Context, tenantID, clientID string) (*iamsdk.RotateSecretResponse, error) {
	a.rec.record("App.RotateSecret " + tenantID + "/" + clientID)
	return a.AppClient.RotateSecret(ctx, tenantID, clientID)
}

func passAuthz() Authorization {
	pass := func(h http.Handler) http.Handler { return h }
	return Authorization{Authenticate: pass, RequireAdmin: pass, RequireSystemTenant: pass, RequireOwnTenant: pass}
}

// capabilityGates registers the flat and tenant-explicit IAM routes on a
// real router over adapter and reads every route's capability gate, as
// the capabilities endpoint does.
func capabilityGates(t *testing.T, adapter *QuicBaaSIAMAdapter) map[string]bool {
	t.Helper()
	r := &IAMRouter{handlers: NewIAMHandlers(nil, adapter, &mockPEPClient{}, nil), authz: passAuthz()}
	router := mux.NewRouter()
	r.registerFlatRoutes(router)
	r.registerPolicyRoutes(router)
	r.registerAppRoutes(router)
	gated := map[string]bool{}
	require.NoError(t, router.Walk(func(route *mux.Route, _ *mux.Router, _ []*mux.Route) error {
		tpl, _ := route.GetPathTemplate()
		methods, _ := route.GetMethods()
		if gate, ok := route.GetHandler().(interface{ CapabilityUnimplemented() bool }); ok {
			gated[methods[0]+" "+tpl] = gate.CapabilityUnimplemented()
		}
		return nil
	}))
	return gated
}

// Finding P0: a capabilities read issues no IAM operation call at all,
// so an existing policy and app named like the former probe stay as they
// are (the app's secret is not rotated), over the real embedded backend
// and over a client the adapter cannot classify.
func TestCapabilitiesRead_IssuesNoBackendWrite(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	client, _ := embeddedIAM(t)
	_, err := client.Policy().Create(ctx, supportTenant, &iamsdk.CreatePolicyRequest{
		Name: supportProbeName, Description: "keep me", Enabled: true,
		Rules: []iamsdk.Rule{{Name: "r", Effect: iamsdk.EffectAllow, Actions: []iamsdk.ActionMatcher{{Pattern: "read"}}, Resources: []iamsdk.ResourceMatcher{{Pattern: "*"}}}},
	})
	require.NoError(t, err)
	app, err := client.App().Register(ctx, supportTenant, &iamsdk.RegisterAppRequest{Name: supportProbeName, Type: iamsdk.ApplicationTypeService, GrantTypes: []iamsdk.GrantType{iamsdk.ParseGrantType("client_credentials")}})
	require.NoError(t, err)
	policyBefore, err := client.Policy().Get(ctx, supportTenant, supportProbeName)
	require.NoError(t, err)
	appBefore, err := client.App().Get(ctx, supportTenant, app.ClientID)
	require.NoError(t, err)

	rec := &writeRecordingClient{Client: client}
	capabilityGates(t, NewQuicBaaSIAMAdapter(rec))
	capabilityGates(t, NewQuicBaaSIAMAdapter(client))
	assert.Empty(t, rec.recorded(), "a capabilities read must not call a backend-dependent IAM operation")

	policyAfter, err := client.Policy().Get(ctx, supportTenant, supportProbeName)
	require.NoError(t, err)
	appAfter, err := client.App().Get(ctx, supportTenant, app.ClientID)
	require.NoError(t, err)
	assert.Equal(t, policyBefore, policyAfter)
	assert.Equal(t, appBefore, appAfter)
}

// The adapter's embedded method table matches the real embedded
// transport: every operation it reports unsupported is unknown to the
// transport's dispatch (which answers before any handler runs).
func TestSupportsOperation_EmbeddedTableMatchesTransport(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	client, f := embeddedIAM(t)
	adapter := NewQuicBaaSIAMAdapter(client)
	for _, op := range []string{OpValidatePolicy, OpUpdatePolicy, OpUpdateApp, OpRotateAppSecret} {
		method, ok := backendMethods[op]
		require.True(t, ok, op)
		_, err := f.SDK().Transport().Request(ctx, method.service, method.method, nil)
		assert.Equal(t, isUnknownMethod(err), !adapter.SupportsOperation(ctx, op), op)
	}
	assert.True(t, adapter.SupportsOperation(ctx, "GetApp"), "an operation outside the table is served")
}

// scriptedSupportClient answers the typed capability call from a script.
type scriptedSupportClient struct {
	iamsdk.Client
	mu      sync.Mutex
	answers []scriptedAnswer
	calls   int
}

type scriptedAnswer struct {
	supported bool
	err       error
}

func (c *scriptedSupportClient) SupportsMethod(_ context.Context, _, _ string) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	a := c.answers[c.calls]
	c.calls++
	return a.supported, a.err
}

// Finding 3: a transient failure is not cached; the next definitive
// answer is, for the adapter's lifetime.
func TestSupportsOperation_CachesOnlyDefinitiveAnswers(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	client, _ := embeddedIAM(t)
	scripted := &scriptedSupportClient{Client: client, answers: []scriptedAnswer{
		{err: errors.New("transient: connection reset")},
		{supported: false},
	}}
	adapter := NewQuicBaaSIAMAdapter(scripted)
	assert.True(t, adapter.SupportsOperation(ctx, OpRotateAppSecret), "an unknown answer leaves the route enabled")
	assert.False(t, adapter.SupportsOperation(ctx, OpRotateAppSecret), "the definitive answer after a transient error is taken")
	assert.False(t, adapter.SupportsOperation(ctx, OpRotateAppSecret))
	assert.Equal(t, 2, scripted.calls, "only the definitive answer is cached")
}

// Finding 4: the flat alias routes carry the same capability gate as the
// tenant-explicit routes; over the embedded backend, which lacks all four
// operations, every one is reported unimplemented.
func TestRouter_GatesFlatAndTenantRoutes(t *testing.T) {
	t.Parallel()
	client, _ := embeddedIAM(t)
	assert.Equal(t, map[string]bool{
		"POST /policies/validate":                  true,
		"PUT /policies/{id}":                       true,
		"PUT /apps/{id}":                           true,
		"POST /apps/{id}/rotate":                   true,
		"POST /tenants/{tenant}/policies/validate": true,
		"PUT /tenants/{tenant}/policies/{id}":      true,
		"PUT /tenants/{tenant}/apps/{id}":          true,
		"POST /tenants/{tenant}/apps/{id}/rotate":  true,
	}, capabilityGates(t, NewQuicBaaSIAMAdapter(client)))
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

// Finding 2: a rule effect is allow or deny in any case; anything else
// written is refused rather than read as allow. (A rule with no effect
// keeps its documented allow default; see TestCov964ParsePolicyRulesFromYAML.)
func TestCreatePolicy_EffectIsStrict(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	client, _ := embeddedIAM(t)
	capture := &createCapturingClient{Client: client}
	adapter := NewQuicBaaSIAMAdapter(capture)
	spec := func(effect string) string {
		return "spec:\n  rules:\n    - name: r\n      effect: " + effect + "\n      actions: [\"read\"]\n      resources: [\"*\"]\n"
	}
	for i, tc := range []struct {
		effect string
		want   iamsdk.Effect
	}{
		{"Deny", iamsdk.EffectDeny},
		{"DENY", iamsdk.EffectDeny},
		{"deny", iamsdk.EffectDeny},
		{"Allow", iamsdk.EffectAllow},
		{"allow", iamsdk.EffectAllow},
	} {
		name := "effect-" + strings.ToLower(tc.effect) + "-" + string(rune('a'+i))
		_, err := adapter.CreatePolicy(ctx, supportTenant, &CreatePolicyRequest{Name: name, SpecYAML: spec(tc.effect)})
		require.NoError(t, err, tc.effect)
		_, err = client.Policy().Get(ctx, supportTenant, name)
		require.NoError(t, err, "the policy is stored (%s)", tc.effect)
		sent := capture.last()
		require.NotNil(t, sent, tc.effect)
		require.Len(t, sent.Rules, 1, tc.effect)
		assert.Equal(t, tc.want, sent.Rules[0].Effect, tc.effect)
	}
	for _, bad := range []string{"dney", "permit", "\"allow \"", "denied"} {
		capture.reset()
		_, err := adapter.CreatePolicy(ctx, supportTenant, &CreatePolicyRequest{Name: "effect-bad", SpecYAML: spec(bad)})
		var invalid ErrInvalidPolicySpec
		require.ErrorAs(t, err, &invalid, bad)
		assert.Nil(t, capture.last(), "a refused policy never reaches IAM (%s)", bad)
		_, err = client.Policy().Get(ctx, supportTenant, "effect-bad")
		assert.Error(t, err, "a refused policy is not stored (%s)", bad)
	}
}

// createCapturingClient is the real embedded IAM client with the last
// policy create request kept before it is passed on.
type createCapturingClient struct {
	iamsdk.Client
	mu   sync.Mutex
	sent *iamsdk.CreatePolicyRequest
}

func (c *createCapturingClient) Policy() iamsdk.PolicyClient {
	return capturingPolicies{PolicyClient: c.Client.Policy(), c: c}
}

func (c *createCapturingClient) last() *iamsdk.CreatePolicyRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sent
}

func (c *createCapturingClient) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sent = nil
}

type capturingPolicies struct {
	iamsdk.PolicyClient
	c *createCapturingClient
}

func (p capturingPolicies) Create(ctx context.Context, tenantID string, req *iamsdk.CreatePolicyRequest) (*iamsdk.Policy, error) {
	p.c.mu.Lock()
	p.c.sent = req
	p.c.mu.Unlock()
	return p.PolicyClient.Create(ctx, tenantID, req)
}
