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

// partialPortsClient is a switch whose bridge carries port0 and port1 but
// whose port list could read only port1: the concrete OVS client skips a
// Port row it fails to select or parse and still answers with a nil error.
func partialPortsClient(listed ...*ovs.Port) *ConfigurableMockOVSClient {
	mockClient := NewConfigurableMockOVSClient()
	mockClient.OnGetBridge(func(_ context.Context, name string) (*ovs.Bridge, error) {
		return &ovs.Bridge{UUID: "uuid-br0", Name: name, Ports: []string{"uuid-port0", "uuid-port1"}}, nil
	})
	mockClient.OnListPorts(func(context.Context, string) ([]*ovs.Port, error) {
		return listed, nil
	})
	return mockClient
}

// A port the list failed to read is not a missing port: the lookup fails,
// it does not answer NotFound, and nothing is written.
func TestSDNServiceUnit_ResolvePortName_PartialListIsNotNotFound(t *testing.T) {
	mockClient := partialPortsClient(&ovs.Port{UUID: "uuid-port1", Name: "port1"})
	wrote := false
	mockClient.OnSetPortState(func(context.Context, string, ovs.PortState) error {
		wrote = true
		return nil
	})
	svc := newSetPortStateTestService(mockClient)

	_, err := svc.SetPortState(context.Background(), &platformv1.SetPortStateRequest{
		BridgeId: "br0", PortId: "port0", AdminState: "down",
	})
	require.Error(t, err)
	assert.NotEqual(t, codes.NotFound, status.Code(err), "a failed read is not absence: %v", err)
	assert.False(t, wrote, "no OVS write when the port could not be read")

	_, err = svc.GetPort(context.Background(), &platformv1.GetPortRequest{BridgeId: "br0", PortId: "port0"})
	require.Error(t, err)
	assert.NotEqual(t, codes.NotFound, status.Code(err))
}

// A port found in a partial list still resolves.
func TestSDNServiceUnit_ResolvePortName_PartialListStillFindsListedPort(t *testing.T) {
	svc := newSetPortStateTestService(partialPortsClient(&ovs.Port{UUID: "uuid-port1", Name: "port1"}))

	name, found, err := svc.resolvePortName(context.Background(), "br0", "port1")
	require.NoError(t, err)
	assert.True(t, found)
	assert.Equal(t, "port1", name)
}

// A complete list that lacks the port still answers NotFound.
func TestSDNServiceUnit_ResolvePortName_CompleteListMissingPort(t *testing.T) {
	svc := newSetPortStateTestService(partialPortsClient(
		&ovs.Port{UUID: "uuid-port0", Name: "port0"},
		&ovs.Port{UUID: "uuid-port1", Name: "port1"},
	))

	_, found, err := svc.resolvePortName(context.Background(), "br0", "port9")
	require.NoError(t, err)
	assert.False(t, found)
}
