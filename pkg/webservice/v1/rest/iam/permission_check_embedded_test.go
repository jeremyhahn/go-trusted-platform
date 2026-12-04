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

// TestEmbeddedCheckPermissionAnswersTheConsoleBody posts the body the web
// console's Check permission card sends (a real user of the tenant, its
// roles, groups and attributes as GetUser answers them, a "type:operation"
// action on a "type://path" resource) to the REST handler wired to the
// embedded decision point, and expects a verdict, not 400 (#2053).
func TestEmbeddedCheckPermissionAnswersTheConsoleBody(t *testing.T) {
	const tenantID = "perm-check"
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
	sdkIAM := f.SDK().Identity().IAM()
	adapter := iam.NewQuicBaaSIAMAdapter(sdkIAM)
	if _, err := adapter.CreateTenant(ctx, &iam.CreateTenantRequest{ID: tenantID, Name: tenantID}); err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	user, err := adapter.CreateUser(ctx, tenantID, &iamsdk.CreateUserRequest{
		Username:    "e2e-p",
		Email:       "e2e-p@example.com",
		DisplayName: "E2E permission subject",
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	handlers := iam.NewIAMHandlers(logging.DefaultLogger(), adapter, iam.NewQuicBaaSPEPAdapter(sdkIAM.PEP()),
		response.NewResponseWriter(logging.DefaultLogger(), nil))

	body := map[string]any{
		"subject_id": user.ID,
		"roles":      user.Roles,
		"groups":     user.Groups,
		"resource":   "device://e2e-check",
		"action":     "device:read",
	}
	if len(user.Metadata) > 0 {
		body["attributes"] = user.Metadata
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/iam/tenants/"+tenantID+"/permissions/check", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req = mux.SetURLVars(req, map[string]string{"tenant": tenantID})
	rec := httptest.NewRecorder()
	handlers.CheckPermission(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("check answered %d for %s: %s", rec.Code, raw, rec.Body.String())
	}
}
