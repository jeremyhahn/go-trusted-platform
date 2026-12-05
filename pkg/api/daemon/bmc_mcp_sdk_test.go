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
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/mcp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// connectBMCMCP serves server through the daemon's MCP server and connects
// the SDK's MCP adapter as a caller holding scopes.
func connectBMCMCP(t *testing.T, server platformv1.BMCServiceServer, scopes ...string) grpc.ClientConnInterface {
	t.Helper()
	return connectBMCMCPTenant(t, server, bmcSDKSystemTenant, scopes...)
}

// connectBMCMCPTenant connects with a token of tenant holding scopes.
func connectBMCMCPTenant(t *testing.T, server platformv1.BMCServiceServer, tenant string, scopes ...string) grpc.ClientConnInterface {
	t.Helper()
	provider := &MCPServiceProvider{}
	provider.SetBMCServer(server)
	config := mcp.DefaultConfig()
	config.AuthManager = tenantMCPTokens{tokenContexts{phase35MCPToken: &platformtoken.AuthorizedContext{
		Subject:  "operator",
		TenantID: tenant,
		Scopes:   scopes,
	}}}
	return serveMCPConfig(t, provider, config).Connection()
}

// TestSDKMCP_BMCMethods drives every BMCService method through the SDK's MCP
// adapter and the daemon's MCP server.
func TestSDKMCP_BMCMethods(t *testing.T) {
	testSDKBMCMethods(t, "MCP", connectBMCMCP)
}

// TestSDKMCP_BMCMethodsRefuse checks the MCP path refuses a missing scope and
// a missing profile with the codes gRPC gives.
func TestSDKMCP_BMCMethodsRefuse(t *testing.T) {
	testSDKBMCRefusesScope(t, "MCP", connectBMCMCP)
	testSDKBMCRefusesNotFound(t, "MCP", connectBMCMCP)
	testSDKBMCTogglesRefuseOtherTenant(t, "MCP", connectBMCMCPTenant)
}

// TestSDKMCP_BMCTogglePendingIsDeadlineExceeded pins that a Redfish toggle
// still running as a task reaches an MCP SDK caller as DeadlineExceeded, as
// it does on gRPC, not as an internal error.
func TestSDKMCP_BMCTogglePendingIsDeadlineExceeded(t *testing.T) {
	cases := map[string]struct {
		req  any
		resp any
	}{
		platformv1.BMCService_EnableUser_FullMethodName: {
			&platformv1.BMCEnableUserRequest{ProfileId: bmcSDKProfile, Slot: 3}, &platformv1.BMCEnableUserResponse{},
		},
		platformv1.BMCService_DisableUser_FullMethodName: {
			&platformv1.BMCDisableUserRequest{ProfileId: bmcSDKProfile, Slot: 3}, &platformv1.BMCDisableUserResponse{},
		},
	}
	for method, tc := range cases {
		t.Run(method, func(t *testing.T) {
			f := newBMCSDKFixture(goodEnrollResult(), goodRestoreResult())
			f.bmc.setEnabledErr = bmc.ErrRedfishPending{Method: "PATCH", Path: "/redfish/v1/AccountService/Accounts/3", TaskMonitor: "/redfish/v1/TaskService/Tasks/7"}
			conn := connectBMCMCP(t, f.server, "*:*")
			err := conn.Invoke(context.Background(), method, tc.req, tc.resp)
			require.Equal(t, codes.DeadlineExceeded, status.Code(err), "MCP: %v", err)
		})
	}
}
