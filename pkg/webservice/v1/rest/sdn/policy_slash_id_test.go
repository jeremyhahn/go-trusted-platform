package sdn

import (
	"context"
	"net/http"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// policyStore is an SDN service holding policies by ID, so a REST round trip
// shows which ID each route handed the service.
type policyStore struct {
	platformv1.UnimplementedSDNServiceServer
	mu       sync.Mutex
	policies map[string]*platformv1.Policy
}

func (s *policyStore) CreatePolicy(_ context.Context, req *platformv1.CreatePolicyRequest) (*platformv1.CreatePolicyResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.policies[req.GetPolicyId()]; ok {
		return nil, status.Errorf(codes.AlreadyExists, "policy %q already exists", req.GetPolicyId())
	}
	p := &platformv1.Policy{Id: req.GetPolicyId(), Config: req.GetConfig()}
	s.policies[p.Id] = p
	return &platformv1.CreatePolicyResponse{Status: &platformv1.Status{Success: true}, Policy: p}, nil
}

func (s *policyStore) GetPolicy(_ context.Context, req *platformv1.GetPolicyRequest) (*platformv1.GetPolicyResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.policies[req.GetPolicyId()]
	if !ok {
		return nil, status.Errorf(codes.NotFound, "policy %q not found", req.GetPolicyId())
	}
	return &platformv1.GetPolicyResponse{Policy: p}, nil
}

func (s *policyStore) DeletePolicy(_ context.Context, req *platformv1.DeletePolicyRequest) (*platformv1.DeletePolicyResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.policies[req.GetPolicyId()]; !ok {
		return nil, status.Errorf(codes.NotFound, "policy %q not found", req.GetPolicyId())
	}
	delete(s.policies, req.GetPolicyId())
	return &platformv1.DeletePolicyResponse{Status: &platformv1.Status{Success: true}}, nil
}

// TestPolicyIDWithSlash_RoundTrip: a policy ID holding a slash, sent as one
// %2F-encoded segment, is created, read and deleted under that exact ID.
func TestPolicyIDWithSlash_RoundTrip(t *testing.T) {
	store := &policyStore{policies: map[string]*platformv1.Policy{}}

	rec := serve(store, http.MethodPost, "/api/v1/sdn/policies/create",
		`{"policy_id":"team/web","config":{"name":"web"}}`)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())

	rec = serve(store, http.MethodGet, "/api/v1/sdn/policies/team%2Fweb", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var got platformv1.GetPolicyResponse
	payload(t, rec, &got)
	assert.Equal(t, "team/web", got.GetPolicy().GetId())

	rec = serve(store, http.MethodDelete, "/api/v1/sdn/policies/team%2Fweb", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Empty(t, store.policies, "the delete removed the slashed ID")

	rec = serve(store, http.MethodGet, "/api/v1/sdn/policies/team%2Fweb", "")
	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
}

// exactDeleteStore offers the exact-ID delete: DELETE /policies/{id} must
// use it, so a name matching the ID never stands in for a missing policy.
type exactDeleteStore struct {
	policyStore
	byID   []string
	byName int
}

func (s *exactDeleteStore) DeletePolicyByID(_ context.Context, id string) (*platformv1.DeletePolicyResponse, error) {
	s.byID = append(s.byID, id)
	return &platformv1.DeletePolicyResponse{Status: &platformv1.Status{Success: true}}, nil
}

func (s *exactDeleteStore) DeletePolicy(_ context.Context, _ *platformv1.DeletePolicyRequest) (*platformv1.DeletePolicyResponse, error) {
	s.byName++
	return &platformv1.DeletePolicyResponse{Status: &platformv1.Status{Success: true}}, nil
}

func TestDeletePolicyRoute_MatchIDUsesExactIDDelete(t *testing.T) {
	store := &exactDeleteStore{policyStore: policyStore{policies: map[string]*platformv1.Policy{}}}

	rec := serve(store, http.MethodDelete, "/api/v1/sdn/policies/team%2Fweb?match=id", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, []string{"team/web"}, store.byID)
	assert.Zero(t, store.byName, "match=id never falls back to the by-ID-or-name delete")
}

// Without match=id the route keeps the documented delete by ID or name.
func TestDeletePolicyRoute_ByNameKeepsContract(t *testing.T) {
	store := &exactDeleteStore{policyStore: policyStore{policies: map[string]*platformv1.Policy{}}}

	rec := serve(store, http.MethodDelete, "/api/v1/sdn/policies/web", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, 1, store.byName)
	assert.Empty(t, store.byID)

	rec = serve(store, http.MethodDelete, "/api/v1/sdn/policies/web?match=name", "")
	assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
}

// TestPolicyIDWithSlash_UnencodedIsNotThePolicy: a raw slash splits the path,
// so it never reaches the policy routes as one ID.
func TestPolicyIDWithSlash_UnencodedIsNotThePolicy(t *testing.T) {
	store := &policyStore{policies: map[string]*platformv1.Policy{
		"team/web": {Id: "team/web"},
	}}
	rec := serve(store, http.MethodDelete, "/api/v1/sdn/policies/team/web", "")
	assert.NotEqual(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Len(t, store.policies, 1, "an unencoded slash deletes nothing")
}
