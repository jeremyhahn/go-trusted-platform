package iam

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// recordingPolicies is an upstream policy client with the pinned embedded
// transport's contracts: List applies Limit to the head of the collection
// and returns no cursor and no TotalCount. It records what reaches it.
type recordingPolicies struct {
	iamsdk.PolicyClient
	policies  []iamsdk.Policy
	creates   int
	updates   []*iamsdk.UpdatePolicyRequest
	listLimit []int
	tested    []*iamsdk.TestPolicyRequest
	simulated []*iamsdk.SimulateRequest
	simTenant string
	// orders, when set, gives the policy names List returns on each call
	// (call i answers orders[i]), as a map-backed upstream may reorder them.
	orders [][]string
}

func (p *recordingPolicies) Create(_ context.Context, _ string, req *iamsdk.CreatePolicyRequest) (*iamsdk.Policy, error) {
	p.creates++
	return &iamsdk.Policy{Name: req.Name}, nil
}

func (p *recordingPolicies) List(_ context.Context, _ string, req *iamsdk.ListPoliciesRequest) (*iamsdk.ListPoliciesResponse, error) {
	p.listLimit = append(p.listLimit, req.Limit)
	if call := len(p.listLimit) - 1; call < len(p.orders) {
		out := make([]iamsdk.Policy, 0, len(p.orders[call]))
		for _, n := range p.orders[call] {
			out = append(out, iamsdk.Policy{Name: n})
		}
		return &iamsdk.ListPoliciesResponse{Policies: out}, nil
	}
	end := len(p.policies)
	if req.Limit > 0 && req.Limit < end {
		end = req.Limit
	}
	return &iamsdk.ListPoliciesResponse{Policies: append([]iamsdk.Policy(nil), p.policies[:end]...)}, nil
}

func (p *recordingPolicies) Test(_ context.Context, _ string, req *iamsdk.TestPolicyRequest) (*iamsdk.TestPolicyResponse, error) {
	p.tested = append(p.tested, req)
	return &iamsdk.TestPolicyResponse{}, nil
}

// Simulate answers the tenant-wide decision: allowed when the subject holds
// the "reader" role and the action is "read".
func (p *recordingPolicies) Simulate(_ context.Context, tenantID string, req *iamsdk.SimulateRequest) (*iamsdk.SimulateResponse, error) {
	p.simulated = append(p.simulated, req)
	p.simTenant = tenantID
	if req.Action == "read" && slices.Contains(req.Subject.Roles, "reader") {
		return &iamsdk.SimulateResponse{Allowed: true, Effect: iamsdk.EffectAllow,
			MatchedPolicies: []string{"readers"}, MatchedRules: []string{"read-all"}, EvaluationTimeNs: 42}, nil
	}
	return &iamsdk.SimulateResponse{Allowed: false, Effect: iamsdk.EffectDeny}, nil
}

type recordingPolicyClient struct {
	*cov964Client
	policies *recordingPolicies
}

func (c *recordingPolicyClient) Policy() iamsdk.PolicyClient { return c.policies }

func newRecordingAdapter() (*QuicBaaSIAMAdapter, *recordingPolicies) {
	up := &recordingPolicies{}
	return NewQuicBaaSIAMAdapter(&recordingPolicyClient{cov964Client: cov964NewClient(), policies: up}), up
}

// A rule carrying when/unless is refused before the upstream is called: the
// pinned upstream persists only the flat Rules, which carry no conditions,
// so a conditional allow would be stored as an unconditional one.
func TestQuicBaaSIAMAdapter_CreatePolicyRefusesConditions(t *testing.T) {
	t.Parallel()
	for name, spec := range map[string]string{
		"when":   "spec:\n  rules:\n    - name: r\n      effect: allow\n      actions: [\"read\"]\n      resources: [\"*\"]\n      when:\n        - attr: mfa\n",
		"unless": "rules:\n  - name: r\n    effect: allow\n    actions: [\"read\"]\n    resources: [\"*\"]\n    unless:\n      - attr: guest\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			adapter, up := newRecordingAdapter()
			_, err := adapter.CreatePolicy(context.Background(), "tenant-a", &CreatePolicyRequest{Name: "p", SpecYAML: spec})
			require.Error(t, err)
			assert.ErrorAs(t, err, new(ErrInvalidRequestBody))
			assert.Contains(t, err.Error(), name)
			assert.Zero(t, up.creates, "no create may reach the upstream")
		})
	}

	adapter, up := newRecordingAdapter()
	_, err := adapter.CreatePolicy(context.Background(), "tenant-a", &CreatePolicyRequest{
		Name: "p", SpecYAML: "rules:\n  - name: r\n    effect: allow\n    actions: [\"read\"]\n    resources: [\"*\"]\n",
	})
	require.NoError(t, err)
	assert.Equal(t, 1, up.creates)
}

func (p *recordingPolicies) Update(_ context.Context, _ string, name string, req *iamsdk.UpdatePolicyRequest) (*iamsdk.Policy, error) {
	p.updates = append(p.updates, req)
	return &iamsdk.Policy{Name: name}, nil
}

// A rule field the flat translation does not know (a conditions mapping)
// and a rule whose known field has the wrong type are both refused before
// the upstream is called: neither may be stored as an unconditional allow
// or replaced by the default deny rule.
func TestQuicBaaSIAMAdapter_CreatePolicyRefusesUnknownOrMalformedRuleFields(t *testing.T) {
	t.Parallel()
	for name, spec := range map[string]string{
		"conditions mapping": "spec:\n  rules:\n    - name: r\n      effect: allow\n      actions: [\"read\"]\n      resources: [\"*\"]\n      conditions:\n        mfa: true\n",
		"scalar actions":     "rules:\n  - name: r\n    effect: allow\n    actions: read\n    resources: [\"*\"]\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			adapter, up := newRecordingAdapter()
			_, err := adapter.CreatePolicy(context.Background(), "tenant-a", &CreatePolicyRequest{Name: "p", SpecYAML: spec})
			require.Error(t, err)
			assert.ErrorAs(t, err, new(ErrInvalidRequestBody))
			assert.Zero(t, up.creates, "no create may reach the upstream")
		})
	}
}

// A description-only update over REST leaves the stored priority alone; a
// body naming priority 0 still sets it.
func TestQuicBaaSIAMAdapter_UpdatePolicyKeepsOmittedPriority(t *testing.T) {
	t.Parallel()
	adapter, up := newRecordingAdapter()
	var onlyDesc, zeroPrio UpdatePolicyRequest
	require.NoError(t, json.Unmarshal([]byte(`{"description":"d"}`), &onlyDesc))
	require.NoError(t, json.Unmarshal([]byte(`{"priority":0}`), &zeroPrio))
	_, err := adapter.UpdatePolicy(context.Background(), "tenant-a", "p", &onlyDesc)
	require.NoError(t, err)
	_, err = adapter.UpdatePolicy(context.Background(), "tenant-a", "p", &zeroPrio)
	require.NoError(t, err)
	require.Len(t, up.updates, 2)
	require.NotNil(t, up.updates[0].Description)
	assert.Equal(t, "d", *up.updates[0].Description)
	assert.Nil(t, up.updates[0].Priority, "an omitted priority must not be sent")
	assert.Nil(t, up.updates[1].Description, "an omitted description must not be sent")
	require.NotNil(t, up.updates[1].Priority)
	assert.Equal(t, 0, *up.updates[1].Priority)
}

// TestQuicBaaSIAMAdapter_CreatePolicyRefusesUnknownEffect pins that a rule
// effect other than allow or deny is refused before anything is created: the
// pinned upstream persists the translated Rules only, so a `DENY` rule would
// otherwise be stored as an allow rule.
func TestQuicBaaSIAMAdapter_CreatePolicyRefusesUnknownEffect(t *testing.T) {
	t.Parallel()
	spec := func(effect string) string {
		return "rules:\n  - name: r1\n    effect: \"" + effect + "\"\n    actions: [\"read\"]\n    resources: [\"*\"]\n"
	}
	for _, effect := range []string{"DENY", "Deny", "block", ""} {
		t.Run("bad/"+effect, func(t *testing.T) {
			t.Parallel()
			adapter, up := newRecordingAdapter()
			_, err := adapter.CreatePolicy(context.Background(), "tenant-a", &CreatePolicyRequest{Name: "p", SpecYAML: spec(effect)})
			require.Error(t, err)
			assert.ErrorAs(t, err, new(ErrInvalidRequestBody))
			assert.Contains(t, err.Error(), `"r1"`)
			assert.Contains(t, err.Error(), `"`+effect+`"`)
			assert.Zero(t, up.creates, "no create may reach the upstream")
		})
	}
	for _, effect := range []string{"deny", "allow"} {
		t.Run("ok/"+effect, func(t *testing.T) {
			t.Parallel()
			adapter, up := newRecordingAdapter()
			_, err := adapter.CreatePolicy(context.Background(), "tenant-a", &CreatePolicyRequest{Name: "p", SpecYAML: spec(effect)})
			require.NoError(t, err)
			assert.Equal(t, 1, up.creates)
		})
	}
}

// A supplied document with no rules under spec.rules or rules would be
// stored upstream as a wildcard deny; it is refused before the upstream.
func TestQuicBaaSIAMAdapter_CreatePolicyRefusesADocumentWithNoRules(t *testing.T) {
	t.Parallel()
	for name, spec := range map[string]string{
		"metadata only":    "metadata:\n  name: p\n",
		"empty rules":      "rules: []\n",
		"empty spec rules": "spec:\n  rules: []\n",
		"misspelled key":   "rule:\n  - effect: allow\n    actions: [\"read\"]\n    resources: [\"*\"]\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			adapter, up := newRecordingAdapter()
			_, err := adapter.CreatePolicy(context.Background(), "tenant-a", &CreatePolicyRequest{Name: "p", SpecYAML: spec})
			require.Error(t, err)
			assert.ErrorAs(t, err, new(ErrInvalidRequestBody))
			assert.Contains(t, err.Error(), "no rules")
			assert.Zero(t, up.creates, "no create may reach the upstream")
		})
	}
}

// A document with rules under both spec.rules and rules is refused before
// the upstream: only one collection would be installed, so a deny in the
// other would be validated and then silently dropped.
func TestQuicBaaSIAMAdapter_CreatePolicyRefusesBothRuleCollections(t *testing.T) {
	t.Parallel()
	spec := "spec:\n  rules:\n    - effect: allow\n      actions: [\"read\"]\n      resources: [\"*\"]\n" +
		"rules:\n  - effect: deny\n    actions: [\"read\"]\n    resources: [\"secret\"]\n"
	adapter, up := newRecordingAdapter()
	_, err := adapter.CreatePolicy(context.Background(), "tenant-a", &CreatePolicyRequest{Name: "p", SpecYAML: spec})
	require.Error(t, err)
	assert.ErrorAs(t, err, new(ErrInvalidRequestBody))
	assert.Contains(t, err.Error(), "both spec.rules and rules")
	assert.Zero(t, up.creates, "no policy may be created")
}

// TestQuicBaaSIAMAdapter_CreatePolicyRefusesSubjects: the pinned backend
// stores only the flat rules and drops the subject selector, and an empty
// selector matches every subject, so a subject-scoped policy would grant its
// rules to everyone. CreatePolicy refuses it before anything is created.
func TestQuicBaaSIAMAdapter_CreatePolicyRefusesSubjects(t *testing.T) {
	t.Parallel()
	const rule = "  rules:\n    - name: r\n      effect: allow\n      actions: [read]\n      resources: [\"*\"]\n"
	for name, spec := range map[string]string{
		"spec roles":     "spec:\n  subjects:\n    roles: [reader]\n" + rule,
		"top-level":      "subjects:\n  users: [u1]\nrules:\n  - name: r\n    effect: allow\n    actions: [read]\n    resources: [\"*\"]\n",
		"spec any":       "spec:\n  subjects:\n    any: true\n" + rule,
		"spec attribute": "spec:\n  subjects:\n    match: {dept: eng}\n" + rule,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			adapter, up := newRecordingAdapter()
			_, err := adapter.CreatePolicy(context.Background(), "tenant-a", &CreatePolicyRequest{Name: "p", SpecYAML: spec})
			require.Error(t, err)
			assert.ErrorAs(t, err, new(ErrInvalidRequestBody))
			assert.Contains(t, err.Error(), "subjects")
			assert.Zero(t, up.creates, "no create may reach the upstream")
		})
	}

	adapter, up := newRecordingAdapter()
	_, err := adapter.CreatePolicy(context.Background(), "tenant-a", &CreatePolicyRequest{
		Name: "p", SpecYAML: "spec:\n  subjects: {}\n" + rule,
	})
	require.NoError(t, err)
	assert.Equal(t, 1, up.creates)
}

// A subject selector that is not a mapping must be refused, not read as no
// selector: the rules parser ignores subjects, so the allow rule would reach
// the upstream and apply to every subject.
func TestQuicBaaSIAMAdapter_CreatePolicyRefusesMalformedSubjects(t *testing.T) {
	t.Parallel()
	const rule = "  rules:\n    - name: r\n      effect: allow\n      actions: [read]\n      resources: [\"*\"]\n"
	for name, spec := range map[string]string{
		"spec list":   "spec:\n  subjects: [reader]\n" + rule,
		"spec scalar": "spec:\n  subjects: reader\n" + rule,
		// The rules decode on their own while the selector does not: the
		// guard must refuse, never fall through to a selector-less create.
		"spec undecodable": "spec:\n  subjects: !!int not-an-int\n" + rule,
		"top-level list":   "subjects: [u1]\nrules:\n  - name: r\n    effect: allow\n    actions: [read]\n    resources: [\"*\"]\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			adapter, up := newRecordingAdapter()
			_, err := adapter.CreatePolicy(context.Background(), "tenant-a", &CreatePolicyRequest{Name: "p", SpecYAML: spec})
			require.Error(t, err)
			assert.ErrorAs(t, err, new(ErrInvalidRequestBody))
			assert.Contains(t, err.Error(), "subjects")
			assert.Zero(t, up.creates, "no create may reach the upstream")
		})
	}

	for name, spec := range map[string]string{
		"absent":    "spec:\n" + rule,
		"empty map": "spec:\n  subjects: {}\n" + rule,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			adapter, up := newRecordingAdapter()
			_, err := adapter.CreatePolicy(context.Background(), "tenant-a", &CreatePolicyRequest{Name: "p", SpecYAML: spec})
			require.NoError(t, err)
			assert.Equal(t, 1, up.creates)
		})
	}
}

// Paging is done over the whole collection: the upstream supplies no cursor
// and no total, so the adapter asks for everything and slices it.
func TestQuicBaaSIAMAdapter_ListPoliciesWithoutCursor(t *testing.T) {
	t.Parallel()
	adapter, up := newRecordingAdapter()
	for _, n := range []string{"p1", "p2", "p3", "p4", "p5"} {
		up.policies = append(up.policies, iamsdk.Policy{Name: n})
	}
	resp, err := adapter.ListPolicies(context.Background(), "tenant-a", 2, 2)
	require.NoError(t, err)
	var names []string
	for _, p := range resp.Policies {
		names = append(names, p.Name)
	}
	assert.Equal(t, []string{"p3", "p4"}, names)
	assert.Equal(t, int64(5), resp.Total)
	assert.Equal(t, []int{0}, up.listLimit, "one unlimited upstream list")

	resp, err = adapter.ListPolicies(context.Background(), "tenant-a", 2, 9)
	require.NoError(t, err)
	assert.Empty(t, resp.Policies)
	assert.Equal(t, int64(5), resp.Total)
}

// The upstream's memory storage ranges over a map, so each List may return
// the policies in another order; the pages are cut from a name-sorted copy,
// so consecutive pages neither repeat nor omit a policy.
func TestQuicBaaSIAMAdapter_ListPoliciesSortsByNameAcrossPages(t *testing.T) {
	t.Parallel()
	adapter, up := newRecordingAdapter()
	up.orders = [][]string{
		{"p5", "p3", "p1", "p4", "p2"},
		{"p2", "p4", "p5", "p1", "p3"},
		{"p4", "p1", "p3", "p2", "p5"},
	}
	var names []string
	for _, offset := range []int32{0, 2, 4} {
		resp, err := adapter.ListPolicies(context.Background(), "tenant-a", 2, offset)
		require.NoError(t, err)
		assert.Equal(t, int64(5), resp.Total)
		for _, p := range resp.Policies {
			names = append(names, p.Name)
		}
	}
	assert.Equal(t, []string{"p1", "p2", "p3", "p4", "p5"}, names)
}

// TestPolicy evaluates against the named policy; the pinned SDK refuses a
// request without one, so a request naming none is refused explicitly.
// TestPolicy asks the IAM service for the tenant-wide decision (Simulate),
// carrying the subject, its roles, groups and attributes, and the request
// context; the decision and the first matched policy and rule come back.
func TestQuicBaaSIAMAdapter_TestPolicyEvaluatesThroughTheIAMService(t *testing.T) {
	t.Parallel()
	adapter, up := newRecordingAdapter()

	allowed, err := adapter.TestPolicy(context.Background(), "tenant-a", &TestPolicyRequest{
		SubjectID: "u1", Roles: []string{"reader"}, Groups: []string{"g1"},
		Action: "read", Resource: "doc/1",
		Context: map[string]string{"ip": "10.0.0.1"}, Attributes: map[string]string{"dept": "eng"},
	})
	require.NoError(t, err)
	assert.True(t, allowed.Allowed)
	assert.Equal(t, "readers", allowed.MatchedPolicy)
	assert.Equal(t, "read-all", allowed.MatchedRule)
	assert.Equal(t, int64(42), allowed.EvaluationTimeNs)

	require.Len(t, up.simulated, 1)
	got := up.simulated[0]
	assert.Equal(t, "tenant-a", up.simTenant)
	assert.Equal(t, "u1", got.Subject.ID)
	assert.Equal(t, []string{"g1"}, got.Subject.Groups)
	assert.Equal(t, "eng", got.Subject.Attributes["dept"])
	assert.Equal(t, "10.0.0.1", got.Context["ip"])
	assert.Equal(t, "doc/1", got.Resource)
	assert.Empty(t, up.tested, "the named-policy Test is not used")

	denied, err := adapter.TestPolicy(context.Background(), "tenant-a", &TestPolicyRequest{
		SubjectID: "u2", Action: "write", Resource: "doc/1",
	})
	require.NoError(t, err)
	assert.False(t, denied.Allowed)
	assert.Empty(t, denied.MatchedPolicy)

	typ := reflect.TypeOf(TestPolicyRequest{})
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		assert.False(t, strings.HasPrefix(f.Tag.Get("json"), "policy_name"),
			"TestPolicyRequest.%s carries a REST-only policy_name the SDK request lacks", f.Name)
	}
}
