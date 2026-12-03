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
	"errors"
	"fmt"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// guardedDeleteOVSClient is an OVS client with the one-step delete of an
// unoccupied bridge, as ovs.Client has.
type guardedDeleteOVSClient struct {
	*ConfigurableMockOVSClient
	guardedErr   error
	guardedCalls int
}

func (c *guardedDeleteOVSClient) DeleteBridgeIfUnoccupied(_ context.Context, _ string) error {
	c.guardedCalls++
	return c.guardedErr
}

func TestSDNServiceUnit_DeleteBridge_OccupancyCheckedInTheDeletingStep(t *testing.T) {
	t.Run("an occupied bridge or an unreadable port is refused, nothing else deletes", func(t *testing.T) {
		for _, guardErr := range []error{
			fmt.Errorf("%w: port vnet0", ovs.ErrBridgeOccupied),
			fmt.Errorf("%w: port p1 could not be read: no such row", ovs.ErrBridgeOccupied),
			fmt.Errorf("%w: a port was attached while deleting", ovs.ErrBridgeOccupied),
		} {
			client := &guardedDeleteOVSClient{ConfigurableMockOVSClient: NewConfigurableMockOVSClient(), guardedErr: guardErr}
			svc := newTestSDNService(client.ConfigurableMockOVSClient)
			svc.ovsClient = client
			svc.bridges["br0"] = &bridgeResource{id: "uuid-br0", name: "br0"}

			_, err := svc.DeleteBridge(context.Background(), &platformv1.DeleteBridgeRequest{Id: "br0"})
			require.Error(t, err)
			assert.Equal(t, codes.FailedPrecondition, status.Code(err))
			assert.Contains(t, err.Error(), "delete with force")
			assert.Equal(t, 1, client.guardedCalls)
			assert.Zero(t, client.GetCallCount("ListPorts"), "the check is not a separate read")
			assert.Zero(t, client.GetCallCount("DeleteBridge"))
			assert.Contains(t, svc.bridges, "br0")
		}
	})

	t.Run("an unoccupied bridge is deleted by the guarded step alone", func(t *testing.T) {
		client := &guardedDeleteOVSClient{ConfigurableMockOVSClient: NewConfigurableMockOVSClient()}
		svc := newTestSDNService(client.ConfigurableMockOVSClient)
		svc.ovsClient = client
		svc.bridges["br0"] = &bridgeResource{id: "uuid-br0", name: "br0"}

		resp, err := svc.DeleteBridge(context.Background(), &platformv1.DeleteBridgeRequest{Id: "br0"})
		require.NoError(t, err)
		assert.True(t, resp.GetStatus().GetSuccess())
		assert.Equal(t, 1, client.guardedCalls)
		assert.Zero(t, client.GetCallCount("DeleteBridge"))
		assert.NotContains(t, svc.bridges, "br0")
	})

	t.Run("another failure of the guarded step is internal, not a refusal", func(t *testing.T) {
		client := &guardedDeleteOVSClient{ConfigurableMockOVSClient: NewConfigurableMockOVSClient(), guardedErr: errors.New("connection reset")}
		svc := newTestSDNService(client.ConfigurableMockOVSClient)
		svc.ovsClient = client
		svc.bridges["br0"] = &bridgeResource{id: "uuid-br0", name: "br0"}

		_, err := svc.DeleteBridge(context.Background(), &platformv1.DeleteBridgeRequest{Id: "br0"})
		require.Error(t, err)
		assert.Equal(t, codes.Internal, status.Code(err))
		assert.Contains(t, svc.bridges, "br0")
	})

	t.Run("force skips the guard and deletes", func(t *testing.T) {
		client := &guardedDeleteOVSClient{ConfigurableMockOVSClient: NewConfigurableMockOVSClient(), guardedErr: ovs.ErrBridgeOccupied}
		svc := newTestSDNService(client.ConfigurableMockOVSClient)
		svc.ovsClient = client
		svc.bridges["br0"] = &bridgeResource{id: "uuid-br0", name: "br0"}

		_, err := svc.DeleteBridge(context.Background(), &platformv1.DeleteBridgeRequest{Id: "br0", Force: true})
		require.NoError(t, err)
		assert.Zero(t, client.guardedCalls)
		assert.Equal(t, 1, client.GetCallCount("DeleteBridge"))
	})
}

// A flush deletes one cookie group at a time: a failure after earlier
// groups were removed says the bridge is partly flushed and how far it got.
func TestSDNServiceUnit_FlushFlows_ReportsAPartialFlush(t *testing.T) {
	newSvc := func(failOn uint64) (*SDNService, *[]uint64) {
		client := NewConfigurableMockOVSClient()
		client.OnListFlows(func(context.Context, string) ([]*ovs.Flow, error) {
			return []*ovs.Flow{{Cookie: "0x10"}, {Cookie: "0x10"}, {Cookie: "0x20"}}, nil
		})
		deleted := &[]uint64{}
		client.OnDeleteFlowsByCookie(func(_ context.Context, _ string, cookie, _ uint64) error {
			if cookie == failOn {
				return errors.New("ofctl exited 1")
			}
			*deleted = append(*deleted, cookie)
			return nil
		})
		svc := newTestSDNService(client)
		svc.bridges["br0"] = &bridgeResource{id: "uuid-br0", name: "br0"}
		return svc, deleted
	}

	t.Run("second group fails", func(t *testing.T) {
		svc, deleted := newSvc(0x20)
		_, err := svc.FlushFlows(context.Background(), &platformv1.FlushFlowsRequest{BridgeId: "br0"})
		require.Error(t, err)
		assert.Equal(t, codes.Internal, status.Code(err))
		assert.Contains(t, err.Error(), "stopped part way")
		assert.Contains(t, err.Error(), "1 of 2 cookie groups (2 of 3 flows)")
		assert.Contains(t, err.Error(), "partly flushed")
		assert.Equal(t, []uint64{0x10}, *deleted)
	})

	t.Run("first group fails", func(t *testing.T) {
		svc, deleted := newSvc(0x10)
		_, err := svc.FlushFlows(context.Background(), &platformv1.FlushFlowsRequest{BridgeId: "br0"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "nothing was removed")
		assert.Empty(t, *deleted)
	})

	t.Run("all groups removed", func(t *testing.T) {
		svc, deleted := newSvc(0)
		resp, err := svc.FlushFlows(context.Background(), &platformv1.FlushFlowsRequest{BridgeId: "br0"})
		require.NoError(t, err)
		assert.Equal(t, uint32(3), resp.GetDeletedCount())
		assert.Equal(t, []uint64{0x10, 0x20}, *deleted)
	})
}
