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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/auth"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

func tenantCallerCtx(tenantID string) context.Context {
	return context.WithValue(context.Background(), ContextKeyIdentity, &auth.Identity{TenantID: tenantID})
}

// A tenant administrator must not change a host port: the call is refused
// before any OVS write, and before the port is even looked up.
func TestSDNServiceUnit_SetPortState_TenantCallerRefused(t *testing.T) {
	mockClient := NewConfigurableMockOVSClient()
	wrote := false
	mockClient.OnSetPortState(func(context.Context, string, ovs.PortState) error {
		wrote = true
		return nil
	})
	svc := newSetPortStateTestService(mockClient)
	svc.systemTenantID = "system"

	_, err := svc.SetPortState(tenantCallerCtx("tenant-a"), &platformv1.SetPortStateRequest{
		BridgeId: "br0", PortId: "port0", AdminState: "down",
	})
	require.Error(t, err)
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
	assert.False(t, wrote, "no OVS write for a tenant caller")
}

// With no system tenant configured, every bound caller is refused.
func TestSDNServiceUnit_SetPortState_NoSystemTenantRefusesBoundCaller(t *testing.T) {
	svc := newSetPortStateTestService(NewConfigurableMockOVSClient())

	_, err := svc.SetPortState(tenantCallerCtx("tenant-a"), &platformv1.SetPortStateRequest{
		BridgeId: "br0", PortId: "port0", AdminState: "up",
	})
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
}

// The system tenant still sets host port state.
func TestSDNServiceUnit_SetPortState_SystemTenantAdmitted(t *testing.T) {
	mockClient := NewConfigurableMockOVSClient()
	wrote := false
	mockClient.OnSetPortState(func(context.Context, string, ovs.PortState) error {
		wrote = true
		return nil
	})
	svc := newSetPortStateTestService(mockClient)
	svc.systemTenantID = "system"

	_, err := svc.SetPortState(tenantCallerCtx("system"), &platformv1.SetPortStateRequest{
		BridgeId: "br0", PortId: "port0", AdminState: "down",
	})
	require.NoError(t, err)
	assert.True(t, wrote)
}
