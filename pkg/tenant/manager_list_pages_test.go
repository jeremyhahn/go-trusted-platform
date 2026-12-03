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

package tenant

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"testing"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
)

// pagedIAMClient stands for a token-paging remote IAM backend: at most 50
// tenants per page (its default page when PageSize is 0), a NextPageToken
// while more remain, and a TotalCount of 0.
type pagedIAMClient struct {
	*mockIAMClient
	ordered []iam.Tenant
}

func newPagedIAMClient(n int) *pagedIAMClient {
	p := &pagedIAMClient{mockIAMClient: newMockIAMClient()}
	p.ordered = orderedTenants(n)
	return p
}

func orderedTenants(n int) []iam.Tenant {
	out := make([]iam.Tenant, 0, n)
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("t-%03d", i)
		out = append(out, iam.Tenant{ID: id, Name: id})
	}
	return out
}

func (p *pagedIAMClient) List(_ context.Context, req *iam.ListTenantsRequest) (*iam.ListTenantsResponse, error) {
	start := 0
	if req.PageToken != "" {
		n, err := strconv.Atoi(req.PageToken)
		if err != nil {
			return nil, err
		}
		start = n
	}
	size := req.PageSize
	if size <= 0 || size > 50 {
		size = 50
	}
	if start > len(p.ordered) {
		start = len(p.ordered)
	}
	end := min(start+size, len(p.ordered))
	resp := &iam.ListTenantsResponse{Tenants: append([]iam.Tenant(nil), p.ordered[start:end]...)}
	if end < len(p.ordered) {
		resp.Pagination.NextPageToken = strconv.Itoa(end)
	}
	return resp, nil
}

// embeddedIAMClient behaves like the pinned SDK's embedded IAM tenant list
// handler: it ignores PageToken, returns the first PageSize tenants (all of
// them when PageSize is 0) and never sets Pagination.
type embeddedIAMClient struct {
	*mockIAMClient
	ordered []iam.Tenant
	lastReq iam.ListTenantsRequest
}

func (e *embeddedIAMClient) List(_ context.Context, req *iam.ListTenantsRequest) (*iam.ListTenantsResponse, error) {
	e.lastReq = *req
	end := len(e.ordered)
	if req.PageSize > 0 && req.PageSize < end {
		end = req.PageSize
	}
	return &iam.ListTenantsResponse{Tenants: append([]iam.Tenant(nil), e.ordered[:end]...)}, nil
}

func newListManager(t *testing.T, client iam.TenantClient, roles *mockIAMClient) *Manager {
	t.Helper()
	cfg := &ManagerConfig{
		IAMTenantClient: client,
		IAMRoleClient:   roles,
		Config:          DefaultConfig(),
		Logger:          newTestLogger(),
	}
	cfg.Config.EnableDEKIsolation = false
	manager, err := NewManager(cfg)
	if err != nil {
		t.Fatalf("failed to create manager: %v", err)
	}
	return manager
}

type listCase struct {
	limit, offset int
	wantLen       int
	wantFirst     string
}

func checkListCases(t *testing.T, manager *Manager, wantTotal int, cases []listCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(fmt.Sprintf("limit=%d,offset=%d", tc.limit, tc.offset), func(t *testing.T) {
			got, total, err := manager.ListTenants(context.Background(), tc.limit, tc.offset)
			if err != nil {
				t.Fatalf("ListTenants: %v", err)
			}
			if total != wantTotal {
				t.Errorf("total = %d, want %d", total, wantTotal)
			}
			if len(got) != tc.wantLen {
				t.Fatalf("len = %d, want %d", len(got), tc.wantLen)
			}
			if tc.wantLen > 0 && got[0].ID != tc.wantFirst {
				t.Errorf("first = %q, want %q", got[0].ID, tc.wantFirst)
			}
		})
	}
}

func TestListTenants_WalksIAMPageTokens(t *testing.T) {
	paged := newPagedIAMClient(120)
	manager := newListManager(t, paged, paged.mockIAMClient)
	checkListCases(t, manager, 120, []listCase{
		{50, 0, 50, "t-000"},
		{50, 50, 50, "t-050"},
		{50, 100, 20, "t-100"},
		{50, 150, 0, ""},
	})
}

// A by-name lookup with a cold cache walks every IAM page: a tenant on
// page two is found, not reported missing.
func TestGetTenantByName_ColdCacheFindsATenantOnPageTwo(t *testing.T) {
	paged := newPagedIAMClient(120)
	manager := newListManager(t, paged, paged.mockIAMClient)
	if n := manager.GetCacheSize(); n != 0 {
		t.Fatalf("cache holds %d tenants, want a cold cache", n)
	}
	got, err := manager.GetTenantByName(context.Background(), "t-075")
	if err != nil {
		t.Fatalf("GetTenantByName(t-075) on page two: %v", err)
	}
	if got.ID != "t-075" {
		t.Fatalf("GetTenantByName returned %q, want t-075", got.ID)
	}
}

// repeatingIAMClient pages like pagedIAMClient but hands back its first
// page token again on the second page, so the walk cycles.
type repeatingIAMClient struct {
	*pagedIAMClient
}

func (r *repeatingIAMClient) List(ctx context.Context, req *iam.ListTenantsRequest) (*iam.ListTenantsResponse, error) {
	resp, err := r.pagedIAMClient.List(ctx, req)
	if err != nil {
		return nil, err
	}
	if req.PageToken != "" {
		resp.Pagination.NextPageToken = req.PageToken
	}
	return resp, nil
}

// A repeated page token is a pagination error, never a short list
// published as complete; the by-name walk fails the same way.
func TestListTenants_RepeatedPageTokenIsAnError(t *testing.T) {
	paged := &repeatingIAMClient{pagedIAMClient: newPagedIAMClient(120)}
	manager := newListManager(t, paged, paged.mockIAMClient)
	ctx := context.Background()

	if _, _, err := manager.listFromIAM(ctx, 50, 0); !errors.Is(err, ErrIAMPageTokenRepeated) {
		t.Fatalf("listFromIAM error = %v, want ErrIAMPageTokenRepeated", err)
	}
	if _, err := manager.getFromIAMByName(ctx, "t-119"); !errors.Is(err, ErrIAMPageTokenRepeated) {
		t.Fatalf("getFromIAMByName error = %v, want ErrIAMPageTokenRepeated", err)
	}
}

func TestListTenants_ReadsTheWholeEmbeddedList(t *testing.T) {
	embedded := &embeddedIAMClient{mockIAMClient: newMockIAMClient(), ordered: orderedTenants(51)}
	manager := newListManager(t, embedded, embedded.mockIAMClient)
	checkListCases(t, manager, 51, []listCase{
		{50, 0, 50, "t-000"},
		{50, 50, 1, "t-050"},
	})
	if ps := embedded.lastReq.PageSize; ps != 0 && ps < 51 {
		t.Errorf("last request PageSize = %d, want 0 or at least 51", ps)
	}
}

// A limit of math.MaxInt asks for everything from offset on; adding it to the
// offset must not wrap and panic the slice.
func TestListTenants_MaxIntLimitReturnsTheRest(t *testing.T) {
	embedded := &embeddedIAMClient{mockIAMClient: newMockIAMClient(), ordered: orderedTenants(51)}
	manager := newListManager(t, embedded, embedded.mockIAMClient)
	checkListCases(t, manager, 51, []listCase{
		{math.MaxInt, 1, 50, "t-001"},
		{math.MaxInt, 0, 51, "t-000"},
		{math.MaxInt - 1, 50, 1, "t-050"},
	})
}

// scriptedPage is one IAM List answer keyed by the request's page token.
type scriptedPage struct {
	tenants []iam.Tenant
	next    string
	err     error
}

// scriptedIAMClient answers List from a fixed page script; every other call
// goes to the embedded mock (Create records into it).
type scriptedIAMClient struct {
	*mockIAMClient
	pages map[string]scriptedPage
}

func (s *scriptedIAMClient) List(_ context.Context, req *iam.ListTenantsRequest) (*iam.ListTenantsResponse, error) {
	p, ok := s.pages[req.PageToken]
	if !ok {
		return nil, fmt.Errorf("unexpected page token %q", req.PageToken)
	}
	if p.err != nil {
		return nil, p.err
	}
	return &iam.ListTenantsResponse{
		Tenants:    p.tenants,
		Pagination: iam.PaginationInfo{NextPageToken: p.next, HasMore: p.next != ""},
	}, nil
}

// An empty IAM page that carries a fresh continuation token does not end the
// walk: the rows on later pages stay in the directory and in name lookups.
func TestListTenants_EmptyPageWithTokenContinues(t *testing.T) {
	client := &scriptedIAMClient{mockIAMClient: newMockIAMClient(), pages: map[string]scriptedPage{
		"":   {tenants: []iam.Tenant{{ID: "t-1", Name: "one"}}, next: "p2"},
		"p2": {next: "p3"},
		"p3": {tenants: []iam.Tenant{{ID: "t-3", Name: "three"}}},
	}}
	manager := newListManager(t, client, client.mockIAMClient)
	ctx := context.Background()

	all, err := manager.listAllIAMTenants(ctx)
	if err != nil {
		t.Fatalf("listAllIAMTenants: %v", err)
	}
	if len(all) != 2 || all[1].ID != "t-3" {
		t.Fatalf("listAllIAMTenants = %+v, want t-1 and t-3", all)
	}
	got, err := manager.GetTenantByName(ctx, "three")
	if err != nil || got.ID != "t-3" {
		t.Fatalf("GetTenantByName(three) = %+v, %v; want t-3", got, err)
	}
}

// A failed IAM page read is a storage error, not "tenant not found", and
// CreateTenant does not fall through to the IAM create on it.
func TestGetTenantByName_FailedPageReadIsNotNotFound(t *testing.T) {
	pageErr := errors.New("iam page 2 unavailable")
	client := &scriptedIAMClient{mockIAMClient: newMockIAMClient(), pages: map[string]scriptedPage{
		"":   {tenants: []iam.Tenant{{ID: "t-1", Name: "one"}}, next: "p2"},
		"p2": {err: pageErr},
	}}
	manager := newListManager(t, client, client.mockIAMClient)
	ctx := context.Background()

	_, err := manager.GetTenantByName(ctx, "two")
	var nf ErrTenantNotFound
	if err == nil || errors.As(err, &nf) {
		t.Fatalf("GetTenantByName error = %v, want the page error, not ErrTenantNotFound", err)
	}
	if !errors.Is(err, pageErr) {
		t.Fatalf("GetTenantByName error = %v, want it to wrap the page error", err)
	}

	if _, err := manager.CreateTenant(ctx, &CreateTenantRequest{Name: "two"}); err == nil {
		t.Fatal("CreateTenant after a failed uniqueness lookup: want an error")
	}
	if n := len(client.mockIAMClient.tenants); n != 0 {
		t.Fatalf("IAM create ran after a failed lookup: %d tenants created", n)
	}
}

// A completed walk that finds no match still reports ErrTenantNotFound.
func TestGetTenantByName_CompletedWalkNoMatchIsNotFound(t *testing.T) {
	client := &scriptedIAMClient{mockIAMClient: newMockIAMClient(), pages: map[string]scriptedPage{
		"": {tenants: []iam.Tenant{{ID: "t-1", Name: "one"}}},
	}}
	manager := newListManager(t, client, client.mockIAMClient)
	var nf ErrTenantNotFound
	if _, err := manager.GetTenantByName(context.Background(), "two"); !errors.As(err, &nf) {
		t.Fatalf("GetTenantByName error = %v, want ErrTenantNotFound", err)
	}
}
