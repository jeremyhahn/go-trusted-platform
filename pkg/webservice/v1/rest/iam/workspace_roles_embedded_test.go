//go:build raft

package iam_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/iam"
)

// newEmbeddedIAMAdapter starts a real embedded QuicBaaS, the transport the
// real-server e2e config runs IAM on, and returns the REST IAM adapter over
// its SDK with one tenant created.
func newEmbeddedIAMAdapter(t *testing.T, tenantID string, maxUsers int32) *iam.QuicBaaSIAMAdapter {
	t.Helper()
	ctx := context.Background()
	f, err := quicbaas.NewFactory(quicbaas.MemoryTestConfig(t), logging.DefaultLogger(), nil)
	if err != nil {
		t.Fatalf("NewFactory: %v", err)
	}
	if err := f.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := f.Stop(stopCtx); err != nil {
			t.Errorf("Stop: %v", err)
		}
	})
	adapter := iam.NewQuicBaaSIAMAdapter(f.SDK().Identity().IAM())
	req := &iam.CreateTenantRequest{ID: tenantID, Name: tenantID}
	if maxUsers > 0 {
		req.Settings = &iam.TenantSettings{MaxUsers: maxUsers}
	}
	if _, err := adapter.CreateTenant(ctx, req); err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	return adapter
}

func createEmbeddedUser(t *testing.T, adapter *iam.QuicBaaSIAMAdapter, tenantID, username, email, role string) {
	t.Helper()
	_, err := adapter.CreateUser(context.Background(), tenantID, &iamsdk.CreateUserRequest{
		Username: username,
		Email:    email,
		Roles:    []string{role},
	})
	if err != nil {
		t.Fatalf("CreateUser %s: %v", email, err)
	}
}

// The adapter stores role IDs on the user; the session guards check role
// names. Over the embedded SDK the resolver must answer the names (#2150:
// the e2e admin got 403 "required role not present").
func TestWorkspaceRoleResolverReturnsRoleNamesOverTheEmbeddedSDK(t *testing.T) {
	const tenantID = "workspace-e2e"
	adapter := newEmbeddedIAMAdapter(t, tenantID, 0)
	createEmbeddedUser(t, adapter, tenantID, "admin", "admin@example.com", "admin")

	resolver, err := iam.NewWorkspaceRoleResolver(adapter)
	if err != nil {
		t.Fatalf("NewWorkspaceRoleResolver: %v", err)
	}
	roles, err := resolver.Roles(context.Background(), tenantID, "admin@example.com")
	if err != nil {
		t.Fatalf("Roles: %v", err)
	}
	if !slices.Equal(roles, []string{"admin"}) {
		t.Fatalf("expected the role name [admin], got %v", roles)
	}
}

// The embedded ListUsers only ever reads the first page of users. A user
// beyond it must not be answered "no roles": the resolver fails closed with
// ErrWorkspaceUserListingIncomplete.
func TestWorkspaceRoleResolverRefusesAnIncompleteEmbeddedListing(t *testing.T) {
	const tenantID = "workspace-big"
	adapter := newEmbeddedIAMAdapter(t, tenantID, 1000)
	// "admin" is a system role on every tenant; "member" is not seeded
	// by the embedded store.
	var last string
	for i := 0; i < 101; i++ {
		last = fmt.Sprintf("user-%03d@example.com", i)
		createEmbeddedUser(t, adapter, tenantID, fmt.Sprintf("user-%03d", i), last, "admin")
	}

	resolver, err := iam.NewWorkspaceRoleResolver(adapter)
	if err != nil {
		t.Fatalf("NewWorkspaceRoleResolver: %v", err)
	}
	roles, err := resolver.Roles(context.Background(), tenantID, last)
	if err == nil && slices.Equal(roles, []string{"admin"}) {
		// A complete lookup (the upstream listing fix) is also correct.
		return
	}
	// The adapter's listing fallback fails closed on a truncated listing
	// with an Unavailable error naming the tenant, never a NotFound.
	if !sdkerrors.IsUnavailable(err) {
		t.Fatalf("expected an Unavailable error for a user beyond the first page, got roles %v err %v", roles, err)
	}
	if sdkerrors.IsNotFound(err) {
		t.Fatalf("a truncated listing must not answer NotFound, got %v", err)
	}
	if !strings.Contains(err.Error(), tenantID) {
		t.Fatalf("expected tenant %q in the error, got %v", tenantID, err)
	}
	if roles != nil {
		t.Fatalf("an incomplete listing must grant no roles, got %v", roles)
	}
}

// Over the embedded SDK a readable group stays readable: GET group answers
// 200 with the group's metadata even when the backend cannot list its
// members, and says why in members_unavailable (Codex round 9 P1 on #2521).
func TestEmbeddedGetGroupAnswersTheGroupWhenMembersAreUnavailable(t *testing.T) {
	const tenantID = "groups-e2e"
	adapter := newEmbeddedIAMAdapter(t, tenantID, 0)
	group, err := adapter.CreateGroup(context.Background(), tenantID, &iamsdk.CreateGroupRequest{
		ID:   "engineering",
		Name: "engineering",
	})
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}

	handlers := iam.NewIAMHandlers(logging.DefaultLogger(), adapter, nil, response.NewResponseWriter(logging.DefaultLogger(), nil))
	req := httptest.NewRequest(http.MethodGet, "/api/v1/iam/tenants/"+tenantID+"/groups/"+group.ID, nil)
	req.Header.Set("Accept", "application/json")
	req = mux.SetURLVars(req, map[string]string{"tenant": tenantID, "id": group.ID})
	rec := httptest.NewRecorder()

	handlers.GetGroup(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for a readable group, got %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"engineering"`) {
		t.Fatalf("expected the group in the answer, got %s", body)
	}
	if _, err := adapter.ListGroupMembers(context.Background(), tenantID, group.ID); err == nil {
		// The pinned SDK serves ListMembers: the answer carries no reason.
		if strings.Contains(body, `"members_unavailable"`) {
			t.Fatalf("members are listable, yet the answer says unavailable: %s", body)
		}
		return
	}
	if !strings.Contains(body, `"members_unavailable":"`) {
		t.Fatalf("expected members_unavailable in the answer, got %s", body)
	}
}

// TestEmbeddedGroupMemberWritesAnswer501WhenUnsupported drives the group
// member writes through the real embedded adapter and handler: an operation
// the pinned backend does not serve must answer 501, which the console reads
// as unavailable, never 500.
func TestEmbeddedGroupMemberWritesAnswer501WhenUnsupported(t *testing.T) {
	const tenantID = "groups-members"
	ctx := context.Background()
	adapter := newEmbeddedIAMAdapter(t, tenantID, 0)
	for _, id := range []string{"ops", "probe"} {
		if _, err := adapter.CreateGroup(ctx, tenantID, &iamsdk.CreateGroupRequest{ID: id, Name: id}); err != nil {
			t.Fatalf("CreateGroup %s: %v", id, err)
		}
	}
	user, err := adapter.CreateUser(ctx, tenantID, &iamsdk.CreateUserRequest{
		Username: "member",
		Email:    "member@example.com",
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	// Probe the backend on a separate group, so the handler call below sees
	// the same answer on a fresh group.
	addErr := adapter.AddGroupMember(ctx, tenantID, "probe", user.ID)
	removeErr := adapter.RemoveGroupMember(ctx, tenantID, "probe", user.ID)

	handlers := iam.NewIAMHandlers(logging.DefaultLogger(), adapter, nil, response.NewResponseWriter(logging.DefaultLogger(), nil))
	call := func(method string, fn http.HandlerFunc) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/api/v1/iam/tenants/"+tenantID+"/groups/ops/members/"+user.ID, nil)
		req.Header.Set("Accept", "application/json")
		req = mux.SetURLVars(req, map[string]string{"tenant": tenantID, "id": "ops", "user": user.ID})
		rec := httptest.NewRecorder()
		fn(rec, req)
		return rec
	}
	check := func(op string, rec *httptest.ResponseRecorder, opErr error) {
		t.Helper()
		if opErr != nil {
			if rec.Code != http.StatusNotImplemented {
				t.Fatalf("%s: backend answered %v, expected 501, got %d: %s", op, opErr, rec.Code, rec.Body.String())
			}
			return
		}
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: backend serves it, expected 200, got %d: %s", op, rec.Code, rec.Body.String())
		}
	}
	check("AddGroupMember", call(http.MethodPost, handlers.AddGroupMember), addErr)
	check("RemoveGroupMember", call(http.MethodDelete, handlers.RemoveGroupMember), removeErr)
}
