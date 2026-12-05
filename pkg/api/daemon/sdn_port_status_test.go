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

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// newPortStatusTestService serves two ports on br0 whose interfaces carry
// the given admin states; a port missing from adminStates has no interface
// of its own name.
func newPortStatusTestService(adminStates map[string]string) *SDNService {
	mockOVS := NewConfigurableMockOVSClient()
	mockOVS.OnListPorts(func(ctx context.Context, bridgeName string) ([]*ovs.Port, error) {
		return []*ovs.Port{{UUID: "uuid-p-up", Name: "p-up"}, {UUID: "uuid-p-down", Name: "p-down"}, {UUID: "uuid-bond0", Name: "bond0"}}, nil
	})
	mockOVS.OnGetInterface(func(ctx context.Context, name string) (*ovs.Interface, error) {
		adminState, ok := adminStates[name]
		if !ok {
			return nil, ovs.ErrPortNotFound
		}
		return &ovs.Interface{Name: name, AdminState: adminState}, nil
	})
	svc := createMCPTestSDNService(mockOVS)
	svc.bridges["br0"] = &bridgeResource{id: "br0-uuid", name: "br0"}
	svc.ports["p-down"] = &portResource{id: "uuid-p-down", name: "p-down", bridgeID: "br0-uuid"}
	return svc
}

// A port set down reads down afterwards: Get and List report the interface's
// admin_state, not a fixed up.
func TestSDNService_PortsReportTheirAdminState(t *testing.T) {
	svc := newPortStatusTestService(map[string]string{"p-up": "up", "p-down": "down"})
	ctx := context.Background()

	got, err := svc.GetPort(ctx, &platformv1.GetPortRequest{BridgeId: "br0-uuid", PortId: "uuid-p-down"})
	require.NoError(t, err)
	assert.Equal(t, platformv1.PortStatus_PORT_STATUS_DOWN, got.GetPort().GetStatus())

	list, err := svc.ListPorts(ctx, &platformv1.ListPortsRequest{BridgeId: "br0-uuid"})
	require.NoError(t, err)
	statuses := make(map[string]platformv1.PortStatus)
	for _, p := range list.GetPorts() {
		statuses[p.GetConfig().GetName()] = p.GetStatus()
	}
	assert.Equal(t, map[string]platformv1.PortStatus{
		"p-up":   platformv1.PortStatus_PORT_STATUS_UP,
		"p-down": platformv1.PortStatus_PORT_STATUS_DOWN,
		"bond0":  platformv1.PortStatus_PORT_STATUS_UNSPECIFIED,
	}, statuses)
}

// An OVSDB failure reading the state is an internal error, never a guessed
// status.
func TestSDNService_PortStateReadFailureIsInternal(t *testing.T) {
	mockOVS := NewConfigurableMockOVSClient()
	mockOVS.OnGetInterface(func(ctx context.Context, name string) (*ovs.Interface, error) {
		return nil, ovs.ErrNotConnected
	})
	svc := createMCPTestSDNService(mockOVS)
	svc.bridges["br0"] = &bridgeResource{id: "br0-uuid", name: "br0"}
	svc.ports["p0"] = &portResource{id: "uuid-p0", name: "p0", bridgeID: "br0-uuid"}

	_, err := svc.GetPort(context.Background(), &platformv1.GetPortRequest{BridgeId: "br0-uuid", PortId: "uuid-p0"})
	require.Error(t, err)
	assert.Equal(t, codes.Internal, status.Code(err))
}

// A cached port answers only on its own bridge: asking for it through
// another bridge, or a bridge that does not exist, is NotFound.
func TestSDNService_CachedPortScopedToBridge(t *testing.T) {
	mockOVS := NewConfigurableMockOVSClient()
	mockOVS.OnListPorts(func(ctx context.Context, bridgeName string) ([]*ovs.Port, error) {
		return nil, nil // br0 has no such port in OVS either
	})
	svc := createMCPTestSDNService(mockOVS)
	svc.bridges["br0"] = &bridgeResource{id: "br0-uuid", name: "br0"}
	svc.bridges["br1"] = &bridgeResource{id: "br1-uuid", name: "br1"}
	svc.ports["p1"] = &portResource{id: "uuid-p1", name: "p1", bridgeID: "br1-uuid"}

	for _, bridge := range []string{"br0", "no-such-bridge"} {
		_, err := svc.GetPort(context.Background(), &platformv1.GetPortRequest{BridgeId: bridge, PortId: "p1"})
		assert.Equal(t, codes.NotFound, status.Code(err), bridge)
		_, err = svc.GetPortStats(context.Background(), &platformv1.GetPortStatsRequest{BridgeId: bridge, PortId: "p1"})
		assert.Equal(t, codes.NotFound, status.Code(err), bridge)
	}
	assert.Zero(t, mockOVS.GetCallCount("GetInterface"), "no read of a port outside the named bridge")
}

// A cached port is answered only when the live bridge still carries a port
// with its UUID: a port removed (or re-created under a new UUID) outside this
// process is NotFound by its old UUID, and never read.
func TestSDNService_CachedPortCheckedLiveByUUID(t *testing.T) {
	live := []*ovs.Port{}
	mockOVS := NewConfigurableMockOVSClient()
	mockOVS.OnListPorts(func(ctx context.Context, bridgeName string) ([]*ovs.Port, error) {
		return live, nil
	})
	svc := createMCPTestSDNService(mockOVS)
	svc.bridges["br0"] = &bridgeResource{id: "br0-uuid", name: "br0"}
	svc.ports["p0"] = &portResource{id: "uuid-p0", name: "p0", bridgeID: "br0-uuid"}

	_, err := svc.GetPortStats(context.Background(), &platformv1.GetPortStatsRequest{BridgeId: "br0", PortId: "p0"})
	assert.Equal(t, codes.NotFound, status.Code(err), "port gone from the live bridge")

	live = []*ovs.Port{{UUID: "uuid-p0-new", Name: "p0"}}
	_, err = svc.GetPortStats(context.Background(), &platformv1.GetPortStatsRequest{BridgeId: "br0", PortId: "uuid-p0"})
	assert.Equal(t, codes.NotFound, status.Code(err), "stale UUID of a re-created port")
	assert.Zero(t, mockOVS.GetCallCount("GetInterface"), "no read of a port the live bridge lacks")

	_, err = svc.GetPortStats(context.Background(), &platformv1.GetPortStatsRequest{BridgeId: "br0", PortId: "p0"})
	assert.NotEqual(t, codes.NotFound, status.Code(err), "live port found by name")
}

// A failed OVS port lookup is not absence: it is never NotFound.
func TestSDNService_PortLookupFailureIsNotNotFound(t *testing.T) {
	mockOVS := NewConfigurableMockOVSClient()
	mockOVS.OnListPorts(func(ctx context.Context, bridgeName string) ([]*ovs.Port, error) {
		return nil, ovs.ErrConnectionFailed
	})
	svc := createMCPTestSDNService(mockOVS)
	svc.bridges["br0"] = &bridgeResource{id: "br0-uuid", name: "br0"}

	_, err := svc.GetPort(context.Background(), &platformv1.GetPortRequest{BridgeId: "br0", PortId: "eth9"})
	require.Error(t, err)
	assert.Equal(t, codes.Unavailable, status.Code(err))
	_, err = svc.GetPortStats(context.Background(), &platformv1.GetPortStatsRequest{BridgeId: "br0", PortId: "eth9"})
	assert.Equal(t, codes.Unavailable, status.Code(err))
}

// TestSDNService_PortActionsReachPortsOnlyOVSKnows covers a port the page
// lists from OVS that this process never added (created before a restart or
// outside the service): port stats and port state reach it by UUID and by
// name, and a port the bridge does not have is still NotFound.
func TestSDNService_PortActionsReachPortsOnlyOVSKnows(t *testing.T) {
	svc := newPortStatusTestService(map[string]string{"p-up": "up", "p-down": "down"})
	ctx := context.Background()

	for _, portID := range []string{"uuid-p-up", "p-up"} {
		_, err := svc.GetPortStats(ctx, &platformv1.GetPortStatsRequest{BridgeId: "br0-uuid", PortId: portID})
		require.NoError(t, err, "GetPortStats %s", portID)

		_, err = svc.SetPortState(ctx, &platformv1.SetPortStateRequest{BridgeId: "br0-uuid", PortId: portID, AdminState: "down"})
		require.NoError(t, err, "SetPortState %s", portID)
	}

	_, err := svc.GetPortStats(ctx, &platformv1.GetPortStatsRequest{BridgeId: "br0-uuid", PortId: "uuid-missing"})
	assert.Equal(t, codes.NotFound, status.Code(err))

	_, err = svc.SetPortState(ctx, &platformv1.SetPortStateRequest{BridgeId: "br0-uuid", PortId: "uuid-missing", AdminState: "down"})
	assert.Equal(t, codes.NotFound, status.Code(err))
}

// The port state dialog reads the port before it enables Apply: a port OVS
// lists but this process never created (created elsewhere, or before a daemon
// restart) is found by its UUID or name, not answered NotFound.
func TestSDNService_GetPortReachesPortsOnlyOVSKnows(t *testing.T) {
	svc := newPortStatusTestService(map[string]string{"p-up": "up", "p-down": "down"})
	ctx := context.Background()

	for _, portID := range []string{"uuid-p-up", "p-up"} {
		got, err := svc.GetPort(ctx, &platformv1.GetPortRequest{BridgeId: "br0-uuid", PortId: portID})
		require.NoError(t, err, "GetPort %s", portID)
		assert.Equal(t, platformv1.PortStatus_PORT_STATUS_UP, got.GetPort().GetStatus(), "GetPort %s", portID)
	}

	_, err := svc.GetPort(ctx, &platformv1.GetPortRequest{BridgeId: "br0-uuid", PortId: "uuid-missing"})
	assert.Equal(t, codes.NotFound, status.Code(err))
}

func TestPortAdminStatus(t *testing.T) {
	assert.Equal(t, platformv1.PortStatus_PORT_STATUS_UP, portAdminStatus["up"])
	assert.Equal(t, platformv1.PortStatus_PORT_STATUS_DOWN, portAdminStatus["down"])
	assert.Equal(t, platformv1.PortStatus_PORT_STATUS_UNSPECIFIED, portAdminStatus[""], "a state OVS has not recorded")
}
