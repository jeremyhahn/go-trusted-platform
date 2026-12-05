package daemon

import (
	"context"
	"encoding/base64"
	"testing"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
	"google.golang.org/grpc/codes"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/mcp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/eab"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// newMCPEABTenantFixture seeds one credential for tenant-a and one for
// tenant-b behind an MCP provider whose system tenant is "system" (#2704).
func newMCPEABTenantFixture(t *testing.T) (*MCPServiceProvider, *eab.Credential, *eab.Credential) {
	t.Helper()
	svc := newFakeEABService()
	credA, err := svc.Generate(context.Background(), eab.GenerateParams{ProfileID: 1, TenantID: "tenant-a"})
	if err != nil {
		t.Fatalf("seed tenant-a: %v", err)
	}
	credB, err := svc.Generate(context.Background(), eab.GenerateParams{ProfileID: 1, TenantID: "tenant-b"})
	if err != nil {
		t.Fatalf("seed tenant-b: %v", err)
	}
	p := NewMCPServiceProvider(&MCPServiceProviderConfig{
		EABService:       svc,
		EABDelivery:      &fakeEABDelivery{qrPayload: []byte("png"), url: "https://acme.example/enroll?kid=x", urlWithPath: "https://acme.example/p?kid=x"},
		PlatformTenantID: "system",
	})
	return p, credA, credB
}

// TestMCPEAB_PerCredentialToolsRefuseAnotherTenant: a caller bound to
// tenant-a gets PermissionDenied for tenant-b's credential from every MCP
// per-credential read, and its HMAC key, QR code or URL is never returned.
func TestMCPEAB_PerCredentialToolsRefuseAnotherTenant(t *testing.T) {
	p, credA, credB := newMCPEABTenantFixture(t)
	ctx := mcpCallerContext("tenant-a")

	res, err := p.EABGetCredentialQRCode(ctx, credB.ID, 0)
	requireEABCode(t, "qr tenant-b", err, codes.PermissionDenied)
	if res != nil {
		t.Fatalf("qr tenant-b returned %v", res)
	}
	res, err = p.EABGetEnrollmentURL(ctx, credB.ID, "")
	requireEABCode(t, "url tenant-b", err, codes.PermissionDenied)
	if res != nil {
		t.Fatalf("url tenant-b returned %v", res)
	}
	_, err = p.EABGetEnrollmentURL(ctx, credB.ID, "/p")
	requireEABCode(t, "url path tenant-b", err, codes.PermissionDenied)
	_, err = p.EABGetCredential(ctx, credB.ID)
	requireEABCode(t, "get tenant-b", err, codes.PermissionDenied)
	_, err = p.EABGetCredentialByKeyID(ctx, credB.KeyID)
	requireEABCode(t, "get by key tenant-b", err, codes.PermissionDenied)

	// The owning tenant keeps every read.
	if _, err := p.EABGetCredentialQRCode(ctx, credA.ID, 0); err != nil {
		t.Fatalf("qr tenant-a: %v", err)
	}
	if _, err := p.EABGetEnrollmentURL(ctx, credA.ID, ""); err != nil {
		t.Fatalf("url tenant-a: %v", err)
	}
	if _, err := p.EABGetCredential(ctx, credA.ID); err != nil {
		t.Fatalf("get tenant-a: %v", err)
	}
	if _, err := p.EABGetCredentialByKeyID(ctx, credA.KeyID); err != nil {
		t.Fatalf("get by key tenant-a: %v", err)
	}
}

// TestMCPEAB_DispatchRefusesAnotherTenant drives the two secret-delivery
// tools through MCP tool dispatch into the daemon provider.
func TestMCPEAB_DispatchRefusesAnotherTenant(t *testing.T) {
	p, credA, credB := newMCPEABTenantFixture(t)
	registry := mcp.NewToolRegistry(p, logging.DefaultLogger())
	ctx := mcpCallerContext("tenant-a")

	for _, tool := range []string{"platform_eab_get_credential_qr_code", "platform_eab_get_enrollment_url"} {
		res, err := registry.ExecuteTool(ctx, tool, map[string]interface{}{"credential_id": float64(credB.ID)})
		requireEABCode(t, tool+" tenant-b", err, codes.PermissionDenied)
		if res != nil {
			t.Fatalf("%s tenant-b returned %v", tool, res)
		}
		if _, err := registry.ExecuteTool(ctx, tool, map[string]interface{}{"credential_id": float64(credA.ID)}); err != nil {
			t.Fatalf("%s tenant-a: %v", tool, err)
		}
	}
}

// TestMCPEAB_ValidateRefusesAnotherTenant pins #2714: the validate tool
// applies the gRPC ValidateCredential tenant rule after Validate, so
// tenant-a holding tenant-b's KeyID and HMAC key gets PermissionDenied and
// no record, while the owner, the system tenant and an operator are
// admitted.
func TestMCPEAB_ValidateRefusesAnotherTenant(t *testing.T) {
	const tool = "platform_eab_validate_credential"
	hmacKey := base64.RawURLEncoding.EncodeToString([]byte{0x01, 0x02, 0x03, 0x04})
	p, credA, credB := newMCPEABTenantFixture(t)
	registry := mcp.NewToolRegistry(p, logging.DefaultLogger())

	res, err := registry.ExecuteTool(mcpCallerContext("tenant-a"), tool,
		map[string]interface{}{"key_id": credB.KeyID, "hmac_key": hmacKey})
	requireEABCode(t, "validate tenant-b", err, codes.PermissionDenied)
	if res != nil {
		t.Fatalf("validate tenant-b returned %v", res)
	}

	callers := map[string]context.Context{
		"own":      mcpCallerContext("tenant-a"),
		"owner":    mcpCallerContext("tenant-b"),
		"system":   mcpCallerContext("system"),
		"operator": operatorContext(),
	}
	for name, ctx := range callers {
		keyID := credB.KeyID
		if name == "own" {
			keyID = credA.KeyID
		}
		res, err := registry.ExecuteTool(ctx, tool, map[string]interface{}{"key_id": keyID, "hmac_key": hmacKey})
		if err != nil {
			t.Fatalf("validate %s: %v", name, err)
		}
		if m, ok := res.(map[string]interface{}); !ok || m["valid"] != true {
			t.Fatalf("validate %s: got %v, want valid", name, res)
		}
	}

	// The invalid-key answer keeps its shape: valid=false, no error.
	res, err = registry.ExecuteTool(mcpCallerContext("tenant-a"), tool,
		map[string]interface{}{"key_id": "missing", "hmac_key": hmacKey})
	if err != nil {
		t.Fatalf("validate missing: %v", err)
	}
	if m, ok := res.(map[string]interface{}); !ok || m["valid"] != false {
		t.Fatalf("validate missing: got %v, want valid=false", res)
	}
}

// TestMCPEAB_SystemTenantAndOperatorReadEveryTenant: the system tenant and
// an unbound local caller with kernel peer credentials read any tenant's
// credential; an unbound caller without peer credentials is refused.
func TestMCPEAB_SystemTenantAndOperatorReadEveryTenant(t *testing.T) {
	p, _, credB := newMCPEABTenantFixture(t)
	for name, ctx := range map[string]context.Context{
		"system":   tokenCallerContext("system"),
		"operator": operatorContext(),
	} {
		if _, err := p.EABGetCredentialQRCode(ctx, credB.ID, 0); err != nil {
			t.Fatalf("%s qr: %v", name, err)
		}
		if _, err := p.EABGetEnrollmentURL(ctx, credB.ID, ""); err != nil {
			t.Fatalf("%s url: %v", name, err)
		}
		if _, err := p.EABGetCredential(ctx, credB.ID); err != nil {
			t.Fatalf("%s get: %v", name, err)
		}
		if _, err := p.EABGetCredentialByKeyID(ctx, credB.KeyID); err != nil {
			t.Fatalf("%s get by key: %v", name, err)
		}
	}
	_, err := p.EABGetCredentialQRCode(context.Background(), credB.ID, 0)
	requireEABCode(t, "unbound qr", err, codes.PermissionDenied)
	_, err = p.EABGetEnrollmentURL(context.Background(), credB.ID, "")
	requireEABCode(t, "unbound url", err, codes.PermissionDenied)
}

// mcpCallerContext is an MCP caller whose platform token is bound to
// tenantID, as the MCP transport binds it after AuthorizeToken.
func mcpCallerContext(tenantID string) context.Context {
	return mcp.ContextWithAuthorizedContext(context.Background(), &platformtoken.AuthorizedContext{TenantID: tenantID})
}

// mcpEABMutationTools are the per-credential MCP mutations (#2708).
var mcpEABMutationTools = []string{
	"platform_eab_revoke_credential",
	"platform_eab_delete_credential",
	"platform_eab_mark_credential_used",
}

// TestMCPEAB_MutationsRefuseAnotherTenant: a caller bound to tenant-a gets
// PermissionDenied when it revokes, deletes or marks used tenant-b's
// credential through MCP dispatch, and the credential is unchanged.
func TestMCPEAB_MutationsRefuseAnotherTenant(t *testing.T) {
	for _, tool := range mcpEABMutationTools {
		p, _, credB := newMCPEABTenantFixture(t)
		registry := mcp.NewToolRegistry(p, logging.DefaultLogger())
		before := *credB

		_, err := registry.ExecuteTool(mcpCallerContext("tenant-a"), tool, map[string]interface{}{"credential_id": float64(credB.ID)})
		requireEABCode(t, tool+" tenant-a on tenant-b", err, codes.PermissionDenied)

		stored, err := p.eabService.Get(context.Background(), credB.ID)
		if err != nil {
			t.Fatalf("%s: tenant-b credential gone after refused call: %v", tool, err)
		}
		if stored.Status != before.Status || !stored.UsedAt.Equal(before.UsedAt) {
			t.Fatalf("%s: tenant-b credential changed: status %v used %v, want %v %v",
				tool, stored.Status, stored.UsedAt, before.Status, before.UsedAt)
		}
	}
}

// TestMCPEAB_MutationsAdmitOwnerSystemAndOperator: the owning tenant, the
// system tenant and a local operator with peer credentials may revoke,
// delete and mark used tenant-b's credential.
func TestMCPEAB_MutationsAdmitOwnerSystemAndOperator(t *testing.T) {
	callers := map[string]func() context.Context{
		"owner":    func() context.Context { return mcpCallerContext("tenant-b") },
		"system":   func() context.Context { return mcpCallerContext("system") },
		"operator": operatorContext,
	}
	for name, caller := range callers {
		for _, tool := range mcpEABMutationTools {
			p, _, credB := newMCPEABTenantFixture(t)
			registry := mcp.NewToolRegistry(p, logging.DefaultLogger())
			if _, err := registry.ExecuteTool(caller(), tool, map[string]interface{}{"credential_id": float64(credB.ID)}); err != nil {
				t.Fatalf("%s %s: %v", name, tool, err)
			}
			stored, err := p.eabService.Get(context.Background(), credB.ID)
			switch tool {
			case "platform_eab_delete_credential":
				if err == nil {
					t.Fatalf("%s %s: credential still stored", name, tool)
				}
			case "platform_eab_revoke_credential":
				if err != nil || stored.Status != eab.StatusRevoked {
					t.Fatalf("%s %s: stored %v err %v, want revoked", name, tool, stored, err)
				}
			default:
				if err != nil || stored.Status != eab.StatusUsed {
					t.Fatalf("%s %s: stored %v err %v, want used", name, tool, stored, err)
				}
			}
		}
	}
}

// TestMCPEAB_UnboundCallerNoExistenceOracle: an unbound caller without peer
// credentials gets the same code for a known and an unknown credential from
// every per-credential tool, so the answer reveals nothing about the store.
func TestMCPEAB_UnboundCallerNoExistenceOracle(t *testing.T) {
	p, _, credB := newMCPEABTenantFixture(t)
	registry := mcp.NewToolRegistry(p, logging.DefaultLogger())
	const unknownID = float64(987654)
	tools := append([]string{
		"platform_eab_get_credential",
		"platform_eab_get_credential_qr_code",
		"platform_eab_get_enrollment_url",
	}, mcpEABMutationTools...)
	for _, tool := range tools {
		_, errKnown := registry.ExecuteTool(context.Background(), tool, map[string]interface{}{"credential_id": float64(credB.ID)})
		requireEABCode(t, tool+" unbound known", errKnown, codes.PermissionDenied)
		_, errUnknown := registry.ExecuteTool(context.Background(), tool, map[string]interface{}{"credential_id": unknownID})
		requireEABCode(t, tool+" unbound unknown", errUnknown, codes.PermissionDenied)
	}
	tool := "platform_eab_get_credential_by_key_id"
	_, errKnown := registry.ExecuteTool(context.Background(), tool, map[string]interface{}{"key_id": credB.KeyID})
	requireEABCode(t, tool+" unbound known", errKnown, codes.PermissionDenied)
	_, errUnknown := registry.ExecuteTool(context.Background(), tool, map[string]interface{}{"key_id": "no-such-key"})
	requireEABCode(t, tool+" unbound unknown", errUnknown, codes.PermissionDenied)

	if _, err := p.eabService.Get(context.Background(), credB.ID); err != nil {
		t.Fatalf("credential gone after unbound calls: %v", err)
	}
}
