package daemon

import (
	"context"
	"testing"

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
	ctx := tokenCallerContext("tenant-a")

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
	ctx := tokenCallerContext("tenant-a")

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
