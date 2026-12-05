//go:build raft

package iam_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gorilla/mux"
	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/iam"
)

// TestCheckPermissionOverEmbeddedPEP drives POST .../permissions/check over a
// real embedded QuicBaaS, the transport the real-server e2e config runs IAM
// on, with the request the Web Console's Check permission card sends for an
// existing user. A well-formed request is never answered 400: the server
// either decides (200) or says the transport cannot serve the check (501).
// The pinned go-quicbaas embedded transport refuses PEP/Check with
// InvalidRequestTypeError, which was written as 400 (the Web Console E2E red
// on iam-groups-members.spec.ts:219).
func TestCheckPermissionOverEmbeddedPEP(t *testing.T) {
	ctx := context.Background()
	const tenantID = "tenant-check"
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
	client := f.SDK().Identity().IAM()
	if _, err := client.Tenant().Create(ctx, &iamsdk.CreateTenantRequest{ID: tenantID, Name: tenantID}); err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	user, err := client.User().Create(ctx, tenantID, &iamsdk.CreateUserRequest{Username: "check-subject", Email: "check-subject@example.com"})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	handlers := iam.NewIAMHandlers(logging.DefaultLogger(), iam.NewQuicBaaSIAMAdapter(client),
		iam.NewQuicBaaSPEPAdapter(client.PEP()), response.NewResponseWriter(logging.DefaultLogger(), nil))
	body, err := json.Marshal(map[string]any{
		"subject_id": user.ID,
		"action":     "device:read",
		"resource":   "device://e2e-check",
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/iam/tenants/"+tenantID+"/permissions/check", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req = mux.SetURLVars(req, map[string]string{"tenant": tenantID})
	rec := httptest.NewRecorder()

	handlers.CheckPermission(rec, req)

	if rec.Code != http.StatusOK && rec.Code != http.StatusNotImplemented {
		t.Fatalf("permission check answered %d, want 200 (a verdict) or 501 (the transport cannot serve it): %s", rec.Code, rec.Body.String())
	}
}
