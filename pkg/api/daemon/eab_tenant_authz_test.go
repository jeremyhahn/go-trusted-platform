package daemon

import (
	"context"
	"encoding/base64"
	"os"
	"testing"

	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/eab"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util/peercred"
	iammw "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware/iam"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// newEABTwoTenantFixture seeds one credential for tenant-a and one for
// tenant-b, with "system" as the platform tenant.
func newEABTwoTenantFixture(t *testing.T) (*EABGRPCService, *fakeEABService, *eab.Credential, *eab.Credential) {
	t.Helper()
	service, svc, _ := newEABGRPCFixture()
	service.SetSystemTenant("system")
	credA, err := svc.Generate(context.Background(), eab.GenerateParams{ProfileID: 1, TenantID: "tenant-a"})
	if err != nil {
		t.Fatalf("seed tenant-a: %v", err)
	}
	credB, err := svc.Generate(context.Background(), eab.GenerateParams{ProfileID: 1, TenantID: "tenant-b"})
	if err != nil {
		t.Fatalf("seed tenant-b: %v", err)
	}
	return service, svc, credA, credB
}

func requireEABCode(t *testing.T, what string, err error, want codes.Code) {
	t.Helper()
	if got := status.Code(err); got != want {
		t.Fatalf("%s: code = %v (err %v), want %v", what, got, err, want)
	}
}

func listedEABTenants(t *testing.T, service *EABGRPCService, ctx context.Context) map[string]int {
	t.Helper()
	resp, err := service.ListCredentials(ctx, &platformv1.ListEABCredentialsRequest{})
	if err != nil {
		t.Fatalf("ListCredentials: %v", err)
	}
	tenants := map[string]int{}
	for _, cred := range resp.GetCredentials() {
		tenants[cred.GetTenantId()]++
	}
	return tenants
}

func requireEABUntouched(t *testing.T, svc *fakeEABService, id uint64) {
	t.Helper()
	cred, ok := svc.byID[id]
	if !ok {
		t.Fatalf("credential %d was deleted", id)
	}
	if cred.Status != eab.StatusActive {
		t.Fatalf("credential %d status = %v, want active", id, cred.Status)
	}
}

func TestEABGRPCService_TenantBoundCallerSeesOnlyItsTenant(t *testing.T) {
	service, svc, credA, credB := newEABTwoTenantFixture(t)
	ctx := tokenCallerContext("tenant-a")

	tenants := listedEABTenants(t, service, ctx)
	if tenants["tenant-a"] != 1 || len(tenants) != 1 {
		t.Fatalf("unfiltered list = %v, want only tenant-a", tenants)
	}
	_, err := service.ListCredentials(ctx, &platformv1.ListEABCredentialsRequest{TenantId: "tenant-b"})
	requireEABCode(t, "list tenant-b", err, codes.PermissionDenied)

	// Another tenant's credential: every read, secret delivery and mutation is refused.
	_, err = service.GetCredential(ctx, &platformv1.GetEABCredentialRequest{CredentialId: credB.ID})
	requireEABCode(t, "get tenant-b", err, codes.PermissionDenied)
	_, err = service.GetCredentialByKeyID(ctx, &platformv1.GetEABCredentialByKeyIDRequest{KeyId: credB.KeyID})
	requireEABCode(t, "get by key tenant-b", err, codes.PermissionDenied)
	_, err = service.GetCredentialQRCode(ctx, &platformv1.GetEABCredentialQRCodeRequest{CredentialId: credB.ID})
	requireEABCode(t, "qr tenant-b", err, codes.PermissionDenied)
	_, err = service.GetEnrollmentURL(ctx, &platformv1.GetEABEnrollmentURLRequest{CredentialId: credB.ID})
	requireEABCode(t, "url tenant-b", err, codes.PermissionDenied)
	_, err = service.RevokeCredential(ctx, &platformv1.RevokeEABCredentialRequest{CredentialId: credB.ID})
	requireEABCode(t, "revoke tenant-b", err, codes.PermissionDenied)
	_, err = service.DeleteCredential(ctx, &platformv1.DeleteEABCredentialRequest{CredentialId: credB.ID})
	requireEABCode(t, "delete tenant-b", err, codes.PermissionDenied)
	_, err = service.MarkCredentialUsed(ctx, &platformv1.MarkEABCredentialUsedRequest{CredentialId: credB.ID})
	requireEABCode(t, "mark used tenant-b", err, codes.PermissionDenied)
	requireEABUntouched(t, svc, credB.ID)

	// The caller's own credential: the same calls succeed.
	if _, err := service.GetCredential(ctx, &platformv1.GetEABCredentialRequest{CredentialId: credA.ID}); err != nil {
		t.Fatalf("get tenant-a: %v", err)
	}
	if _, err := service.GetCredentialByKeyID(ctx, &platformv1.GetEABCredentialByKeyIDRequest{KeyId: credA.KeyID}); err != nil {
		t.Fatalf("get by key tenant-a: %v", err)
	}
	if _, err := service.GetCredentialQRCode(ctx, &platformv1.GetEABCredentialQRCodeRequest{CredentialId: credA.ID}); err != nil {
		t.Fatalf("qr tenant-a: %v", err)
	}
	if _, err := service.GetEnrollmentURL(ctx, &platformv1.GetEABEnrollmentURLRequest{CredentialId: credA.ID}); err != nil {
		t.Fatalf("url tenant-a: %v", err)
	}
	if _, err := service.MarkCredentialUsed(ctx, &platformv1.MarkEABCredentialUsedRequest{CredentialId: credA.ID}); err != nil {
		t.Fatalf("mark used tenant-a: %v", err)
	}
	if _, err := service.RevokeCredential(ctx, &platformv1.RevokeEABCredentialRequest{CredentialId: credA.ID}); err != nil {
		t.Fatalf("revoke tenant-a: %v", err)
	}
	if _, err := service.DeleteCredential(ctx, &platformv1.DeleteEABCredentialRequest{CredentialId: credA.ID}); err != nil {
		t.Fatalf("delete tenant-a: %v", err)
	}

	// Create: another tenant is refused; no tenant means the caller's own.
	_, err = service.CreateCredential(ctx, &platformv1.CreateEABCredentialRequest{ProfileId: 1, TenantId: "tenant-b"})
	requireEABCode(t, "create tenant-b", err, codes.PermissionDenied)
	if _, err := service.CreateCredential(ctx, &platformv1.CreateEABCredentialRequest{ProfileId: 1}); err != nil {
		t.Fatalf("create own tenant: %v", err)
	}
	if svc.lastGenerate.TenantID != "tenant-a" {
		t.Fatalf("created for tenant %q, want tenant-a", svc.lastGenerate.TenantID)
	}

	// Cleanup: another tenant is refused; no tenant never runs the store-wide cleanup.
	_, err = service.CleanupExpiredCredentials(ctx, &platformv1.CleanupExpiredEABCredentialsRequest{TenantId: "tenant-b"})
	requireEABCode(t, "cleanup tenant-b", err, codes.PermissionDenied)
	svc.cleanupCount = 99
	resp, err := service.CleanupExpiredCredentials(ctx, &platformv1.CleanupExpiredEABCredentialsRequest{})
	if err != nil {
		t.Fatalf("cleanup own tenant: %v", err)
	}
	if resp.GetDeletedCount() == 99 {
		t.Fatal("a tenant-bound cleanup ran the store-wide cleanup")
	}
	requireEABUntouched(t, svc, credB.ID)
}

func TestEABGRPCService_RESTSessionTenantIsEnforced(t *testing.T) {
	service, svc, _, credB := newEABTwoTenantFixture(t)
	ctx := iammw.SetSessionInContext(context.Background(),
		iammw.NewIAMSession(&sdkiam.User{TenantID: "tenant-a"}))

	tenants := listedEABTenants(t, service, ctx)
	if tenants["tenant-a"] != 1 || len(tenants) != 1 {
		t.Fatalf("unfiltered list = %v, want only tenant-a", tenants)
	}
	_, err := service.GetEnrollmentURL(ctx, &platformv1.GetEABEnrollmentURLRequest{CredentialId: credB.ID})
	requireEABCode(t, "url tenant-b", err, codes.PermissionDenied)
	_, err = service.DeleteCredential(ctx, &platformv1.DeleteEABCredentialRequest{CredentialId: credB.ID})
	requireEABCode(t, "delete tenant-b", err, codes.PermissionDenied)
	requireEABUntouched(t, svc, credB.ID)
}

func TestEABGRPCService_SystemTenantAndOperatorSeeEveryTenant(t *testing.T) {
	for name, ctx := range map[string]context.Context{
		"system tenant": tokenCallerContext("system"),
		"operator":      operatorContext(),
	} {
		t.Run(name, func(t *testing.T) {
			service, _, _, credB := newEABTwoTenantFixture(t)
			tenants := listedEABTenants(t, service, ctx)
			if tenants["tenant-a"] != 1 || tenants["tenant-b"] != 1 {
				t.Fatalf("unfiltered list = %v, want both tenants", tenants)
			}
			if _, err := service.GetCredential(ctx, &platformv1.GetEABCredentialRequest{CredentialId: credB.ID}); err != nil {
				t.Fatalf("get tenant-b: %v", err)
			}
		})
	}
}

// TestEABGRPCService_UnboundCallerWithoutPeerCredentialsRefused checks that a
// caller with neither a tenant binding nor kernel peer credentials is refused
// by every EAB entry point and changes nothing.
func TestEABGRPCService_UnboundCallerWithoutPeerCredentialsRefused(t *testing.T) {
	service, svc, _, credB := newEABTwoTenantFixture(t)
	ctx := context.Background()

	_, err := service.ListCredentials(ctx, &platformv1.ListEABCredentialsRequest{})
	requireEABCode(t, "list", err, codes.PermissionDenied)
	_, err = service.GetCredential(ctx, &platformv1.GetEABCredentialRequest{CredentialId: credB.ID})
	requireEABCode(t, "get tenant-b", err, codes.PermissionDenied)
	_, err = service.CreateCredential(ctx, &platformv1.CreateEABCredentialRequest{ProfileId: 1, TenantId: "tenant-b"})
	requireEABCode(t, "create tenant-b", err, codes.PermissionDenied)
	_, err = service.RevokeCredential(ctx, &platformv1.RevokeEABCredentialRequest{CredentialId: credB.ID})
	requireEABCode(t, "revoke tenant-b", err, codes.PermissionDenied)
	_, err = service.CleanupExpiredCredentials(ctx, &platformv1.CleanupExpiredEABCredentialsRequest{})
	requireEABCode(t, "cleanup", err, codes.PermissionDenied)

	// Validation and reads are refused before the store answers: an unknown
	// id and a wrong HMAC get the same refusal as an existing credential, and
	// the store's Validate (which can save StatusExpired) is never reached.
	badHMAC := base64.RawURLEncoding.EncodeToString([]byte{1, 2, 3})
	_, err = service.ValidateCredential(ctx, &platformv1.ValidateEABCredentialRequest{KeyId: "missing", HmacKey: badHMAC})
	requireEABCode(t, "validate unknown key", err, codes.PermissionDenied)
	_, err = service.ValidateCredential(ctx, &platformv1.ValidateEABCredentialRequest{KeyId: credB.KeyID, HmacKey: badHMAC})
	requireEABCode(t, "validate wrong hmac", err, codes.PermissionDenied)
	if svc.lastValidateHMAC != nil {
		t.Fatal("unbound caller reached the store's Validate")
	}
	_, err = service.GetCredential(ctx, &platformv1.GetEABCredentialRequest{CredentialId: 404})
	requireEABCode(t, "get unknown", err, codes.PermissionDenied)
	_, err = service.GetCredentialByKeyID(ctx, &platformv1.GetEABCredentialByKeyIDRequest{KeyId: "nope"})
	requireEABCode(t, "get by unknown key id", err, codes.PermissionDenied)
	_, err = service.GetCredentialQRCode(ctx, &platformv1.GetEABCredentialQRCodeRequest{CredentialId: 404})
	requireEABCode(t, "qr unknown", err, codes.PermissionDenied)
	_, err = service.GetEnrollmentURL(ctx, &platformv1.GetEABEnrollmentURLRequest{CredentialId: 404})
	requireEABCode(t, "enrollment url unknown", err, codes.PermissionDenied)
	requireEABUntouched(t, svc, credB.ID)
}

func TestEABCallerTenantScope(t *testing.T) {
	cases := []struct {
		name      string
		system    string
		caller    string
		bound     bool
		requested string
		want      string
		refused   bool
	}{
		{name: "unbound keeps the request", system: "system", requested: "tenant-b", want: "tenant-b"},
		{name: "unbound with no request", system: "system", want: ""},
		{name: "bound empty caller refused", system: "system", bound: true, requested: "tenant-a", refused: true},
		{name: "bound empty caller no request refused", system: "system", bound: true, refused: true},
		{name: "empty system tenant and empty caller refused", bound: true, refused: true},
		{name: "system tenant keeps the request", system: "system", caller: "system", bound: true, requested: "tenant-b", want: "tenant-b"},
		{name: "system tenant with no request", system: "system", caller: "system", bound: true, want: ""},
		{name: "empty system tenant makes no caller system", caller: "tenant-a", bound: true, requested: "tenant-b", refused: true},
		{name: "tenant with no request gets its own", system: "system", caller: "tenant-a", bound: true, want: "tenant-a"},
		{name: "tenant asking for its own", system: "system", caller: "tenant-a", bound: true, requested: "tenant-a", want: "tenant-a"},
		{name: "tenant asking for another refused", system: "system", caller: "tenant-a", bound: true, requested: "tenant-b", refused: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := eabTenantScope(tc.system, tc.caller, tc.bound, tc.requested)
			if tc.refused {
				var forbidden ErrIAMTenantForbidden
				if !errorAsIAMTenantForbidden(err, &forbidden) {
					t.Fatalf("err = %v, want ErrIAMTenantForbidden", err)
				}
				if forbidden.Requested != tc.requested {
					t.Fatalf("Requested = %q, want %q", forbidden.Requested, tc.requested)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("scope = %q, want %q", got, tc.want)
			}
		})
	}
}

func errorAsIAMTenantForbidden(err error, target *ErrIAMTenantForbidden) bool {
	forbidden, ok := err.(ErrIAMTenantForbidden)
	if ok {
		*target = forbidden
	}
	return ok
}

// requireEABCreateListCleanupRefused calls create, list and cleanup on
// service with ctx, each naming tenant, and requires every call to answer
// codes.PermissionDenied with the store untouched.
func requireEABCreateListCleanupRefused(t *testing.T, service *EABGRPCService, svc *fakeEABService, ctx context.Context, tenant string, keep uint64) {
	t.Helper()
	svc.lastGenerate = eab.GenerateParams{}
	svc.cleanupCount = 99
	before := len(svc.byID)

	_, err := service.CreateCredential(ctx, &platformv1.CreateEABCredentialRequest{ProfileId: 1, TenantId: tenant})
	requireEABCode(t, "create "+tenant, err, codes.PermissionDenied)
	_, err = service.ListCredentials(ctx, &platformv1.ListEABCredentialsRequest{TenantId: tenant})
	requireEABCode(t, "list "+tenant, err, codes.PermissionDenied)
	_, err = service.CleanupExpiredCredentials(ctx, &platformv1.CleanupExpiredEABCredentialsRequest{TenantId: tenant})
	requireEABCode(t, "cleanup "+tenant, err, codes.PermissionDenied)

	if svc.lastGenerate.TenantID != "" || svc.lastGenerate.ProfileID != 0 {
		t.Fatalf("refused create reached Generate: %+v", svc.lastGenerate)
	}
	if len(svc.byID) != before {
		t.Fatalf("store size = %d after refused calls, want %d", len(svc.byID), before)
	}
	requireEABUntouched(t, svc, keep)
}

func TestEABGRPCService_CreateListCleanup_OtherTenantPermissionDenied(t *testing.T) {
	service, svc, _, credB := newEABTwoTenantFixture(t)
	requireEABCreateListCleanupRefused(t, service, svc, tokenCallerContext("tenant-a"), "tenant-b", credB.ID)
}

func TestEABGRPCService_CreateListCleanup_EmptyCallerTenantPermissionDenied(t *testing.T) {
	service, svc, _, credB := newEABTwoTenantFixture(t)
	ctx := tokenCallerContext("")
	requireEABCreateListCleanupRefused(t, service, svc, ctx, "tenant-b", credB.ID)
	requireEABCreateListCleanupRefused(t, service, svc, ctx, "", credB.ID)
}

func TestEABGRPCService_CreateListCleanup_UnixPeerOtherUIDPermissionDenied(t *testing.T) {
	uid := uint32(4242424)
	if int(uid) == os.Getuid() {
		uid++
	}
	service, svc, _, credB := newEABTwoTenantFixture(t)
	ctx := peercred.ContextWithUnixCredentials(context.Background(), peercred.UnixCredentials{UID: uid})
	requireEABCreateListCleanupRefused(t, service, svc, ctx, "tenant-b", credB.ID)
	requireEABCreateListCleanupRefused(t, service, svc, ctx, "", credB.ID)
}

// TestScopeEABTenant_MatchesMethod compares the shared decision function with
// the gRPC service's method for the rows of TestEABCallerTenantScope; it states
// no expected standing of its own.
func TestScopeEABTenant_MatchesMethod(t *testing.T) {
	cases := []struct {
		system, caller, requested string
		bound                     bool
	}{
		{system: "system", requested: "tenant-b"},
		{system: "system"},
		{system: "system", bound: true, requested: "tenant-a"},
		{system: "system", bound: true},
		{bound: true},
		{system: "system", caller: "system", bound: true, requested: "tenant-b"},
		{system: "system", caller: "system", bound: true},
		{caller: "tenant-a", bound: true, requested: "tenant-b"},
		{system: "system", caller: "tenant-a", bound: true},
		{system: "system", caller: "tenant-a", bound: true, requested: "tenant-a"},
		{system: "system", caller: "tenant-a", bound: true, requested: "tenant-b"},
	}
	for _, tc := range cases {
		ctx := operatorContext()
		if tc.bound {
			ctx = tokenCallerContext(tc.caller)
		}
		service, _, _ := newEABGRPCFixture()
		service.SetSystemTenant(tc.system)
		fromFunc, funcErr := scopeEABTenant(ctx, tc.system, tc.requested)
		fromMethod, methodErr := service.scopeTenant(ctx, tc.requested)
		if fromFunc != fromMethod || status.Code(funcErr) != status.Code(methodErr) {
			t.Fatalf("%+v: scopeEABTenant = (%q, %v), scopeTenant = (%q, %v)",
				tc, fromFunc, funcErr, fromMethod, methodErr)
		}
	}
}
