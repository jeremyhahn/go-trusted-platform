package daemon

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/auth"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TestBMCToggles_CertCallerTenant pins the system-tenant rule for callers
// that authenticate by client certificate on gRPC: the operator certificate
// (subject OU = the system tenant) still toggles a BMC user, while a trusted
// certificate of any other tenant is refused before the backend is reached.
func TestBMCToggles_CertCallerTenant(t *testing.T) {
	cases := map[string]struct {
		tenant string
		want   codes.Code
		calls  int
	}{
		"operator certificate":         {tenant: bmcSDKSystemTenant, want: codes.OK, calls: 1},
		"another tenant's certificate": {tenant: "tenant-other", want: codes.PermissionDenied, calls: 0},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newBMCSDKFixture(goodEnrollResult(), goodRestoreResult())
			ctx := context.WithValue(context.Background(), ContextKeyIdentity, &auth.Identity{ID: "cert-1", Name: "cert-1", TenantID: tc.tenant})
			_, err := f.server.EnableUser(ctx, &platformv1.BMCEnableUserRequest{ProfileId: bmcSDKProfile, Slot: 3})
			require.Equal(t, tc.want, status.Code(err), "EnableUser: %v", err)
			_, err = f.server.DisableUser(ctx, &platformv1.BMCDisableUserRequest{ProfileId: bmcSDKProfile, Slot: 3})
			require.Equal(t, tc.want, status.Code(err), "DisableUser: %v", err)
			require.Equal(t, 2*tc.calls, f.bmc.calls().enabledCalls)
		})
	}
}
