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

package daemon

import (
	"context"
	"testing"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
	"google.golang.org/grpc/codes"

	grpcapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/grpc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/mcp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/quic"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

const toggleSystemTenant = "system-tenant"

func toggleGrant(tenant string) *platformtoken.AuthorizedContext {
	return &platformtoken.AuthorizedContext{Subject: "u", TenantID: tenant, Scopes: []string{"bmc:admin"}}
}

// The BMC account toggles admit a platform-token caller only in the system
// tenant, on every transport and validation path, and a caller
// authenticated by its operator certificate (a peer grant with no token)
// whatever tenant its certificate names.
func TestBMCToggle_TokenCallerTenantRule(t *testing.T) {
	bg := context.Background()
	cases := []struct {
		name  string
		ctx   context.Context
		admit bool
	}{
		{"no credential on ctx (embedded host, unix socket)", bg, true},

		{"gRPC token in the system tenant", grpcapi.ContextWithToken(grpcapi.ContextWithAuthorizedContext(bg, toggleGrant(toggleSystemTenant)), "tok"), true},
		{"gRPC token in another tenant", grpcapi.ContextWithToken(grpcapi.ContextWithAuthorizedContext(bg, toggleGrant("tenant-b")), "tok"), false},
		{"gRPC legacy token with no verified tenant", grpcapi.ContextWithToken(bg, "tok"), false},

		{"QUIC token in the system tenant", quic.ContextWithToken(quic.ContextWithAuthorizedContext(bg, toggleGrant(toggleSystemTenant)), "tok"), true},
		{"QUIC token in another tenant", quic.ContextWithToken(quic.ContextWithAuthorizedContext(bg, toggleGrant("tenant-b")), "tok"), false},
		{"QUIC legacy token with no verified tenant", quic.ContextWithToken(bg, "tok"), false},
		{"QUIC certificate of another OU", quic.ContextWithAuthorizedContext(bg, toggleGrant("operators")), false},
		{"QUIC operator certificate in the system tenant", quic.ContextWithAuthorizedContext(bg, toggleGrant(toggleSystemTenant)), true},

		{"MCP token in the system tenant", mcp.ContextWithToken(mcp.ContextWithAuthorizedContext(bg, toggleGrant(toggleSystemTenant)), "tok"), true},
		{"MCP token in another tenant", mcp.ContextWithToken(mcp.ContextWithAuthorizedContext(bg, toggleGrant("tenant-b")), "tok"), false},
		{"MCP legacy token with no verified tenant", mcp.ContextWithToken(bg, "tok"), false},
		{"MCP legacy PEP token in the system tenant", mcp.ContextWithPEPTenant(mcp.ContextWithToken(bg, "tok"), toggleSystemTenant), true},
		{"MCP legacy PEP token in another tenant", mcp.ContextWithPEPTenant(mcp.ContextWithToken(bg, "tok"), "tenant-b"), false},
		{"MCP certificate of another OU", mcp.ContextWithAuthorizedContext(bg, toggleGrant("operators")), false},
		{"MCP operator certificate in the system tenant", mcp.ContextWithAuthorizedContext(bg, toggleGrant(toggleSystemTenant)), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeBMCService{}
			svc := newTestService(fake, nil)
			svc.SetSystemTenant(toggleSystemTenant)

			_, enableErr := svc.EnableUser(tc.ctx, &platformv1.BMCEnableUserRequest{ProfileId: 1, Slot: 3})
			_, disableErr := svc.DisableUser(tc.ctx, &platformv1.BMCDisableUserRequest{ProfileId: 1, Slot: 3})
			if tc.admit {
				if enableErr != nil || disableErr != nil {
					t.Fatalf("enable=%v disable=%v, want both admitted", enableErr, disableErr)
				}
				if fake.enabledCalls != 2 {
					t.Fatalf("backend calls = %d, want 2", fake.enabledCalls)
				}
				return
			}
			if got := statusCode(enableErr); got != codes.PermissionDenied {
				t.Errorf("EnableUser code = %v, want PermissionDenied", got)
			}
			if got := statusCode(disableErr); got != codes.PermissionDenied {
				t.Errorf("DisableUser code = %v, want PermissionDenied", got)
			}
			if fake.enabledCalls != 0 {
				t.Errorf("backend calls = %d, want 0", fake.enabledCalls)
			}
		})
	}
}
