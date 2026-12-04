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

package ovs

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func startUnoccupiedDeleteServer(t *testing.T) (*mockOVSDBServer, *Client) {
	t.Helper()
	socketPath := filepath.Join(shortSocketDir(t), "db.sock")
	server, err := newMockOVSDBServer(t, socketPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = server.Close() })
	server.Start()
	client, err := NewClient(socketPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	require.NoError(t, client.Connect(context.Background()))
	return server, client
}

func mockBridgeExists(server *mockOVSDBServer, uuid string) bool {
	table := server.databases[DefaultDatabase].tables["Bridge"]
	table.mu.RLock()
	defer table.mu.RUnlock()
	_, ok := table.rows[uuid]
	return ok
}

// The occupancy check and the delete are one transaction: it opens with a
// wait (timeout 0) on the bridge's port set as read.
func TestDeleteBridgeIfUnoccupied_DeletesInOneGuardedTransaction(t *testing.T) {
	server, client := startUnoccupiedDeleteServer(t)
	server.AddBridge("br-empty", "br-empty-uuid")
	server.ResetTransactOps()

	require.NoError(t, client.DeleteBridgeIfUnoccupied(context.Background(), "br-empty"))
	assert.False(t, mockBridgeExists(server, "br-empty-uuid"))

	var txn []Operation
	for _, op := range server.TransactOps() {
		if op.Op == "wait" || op.Op == "mutate" || op.Op == "delete" {
			txn = append(txn, op)
		}
	}
	require.Len(t, txn, 3)
	wait := txn[0]
	assert.Equal(t, "wait", wait.Op)
	assert.Equal(t, "Bridge", wait.Table)
	assert.Equal(t, "==", wait.Until)
	assert.Equal(t, []string{"ports"}, wait.Columns)
	require.NotNil(t, wait.Timeout)
	assert.Equal(t, uint(0), *wait.Timeout)
	assert.Equal(t, "delete", txn[2].Op)
}

func TestDeleteBridgeIfUnoccupied_RefusesAnAttachedPort(t *testing.T) {
	server, client := startUnoccupiedDeleteServer(t)
	server.AddBridge("br-busy", "br-busy-uuid")
	_, err := client.AddPort(context.Background(), "br-busy", "vm-tap0")
	require.NoError(t, err)

	err = client.DeleteBridgeIfUnoccupied(context.Background(), "br-busy")
	require.ErrorIs(t, err, ErrBridgeOccupied)
	assert.Contains(t, err.Error(), "vm-tap0")
	assert.True(t, mockBridgeExists(server, "br-busy-uuid"))
}

// A port of the bridge that cannot be read counts as occupied: the delete
// never goes through on an incomplete port list.
func TestDeleteBridgeIfUnoccupied_FailsClosedOnAnUnreadablePort(t *testing.T) {
	server, client := startUnoccupiedDeleteServer(t)
	server.AddBridge("br-ghost", "br-ghost-uuid")
	table := server.databases[DefaultDatabase].tables["Bridge"]
	table.mu.Lock()
	table.rows["br-ghost-uuid"]["ports"] = []interface{}{"set", []interface{}{
		[]interface{}{"uuid", "br-ghost-uuid-port"},
		[]interface{}{"uuid", "ghost-port-uuid"},
	}}
	table.mu.Unlock()

	err := client.DeleteBridgeIfUnoccupied(context.Background(), "br-ghost")
	require.ErrorIs(t, err, ErrBridgeOccupied)
	assert.Contains(t, err.Error(), "could not be read")
	assert.True(t, mockBridgeExists(server, "br-ghost-uuid"))
}

// A port attached after the read changes the bridge's port set: the wait
// fails and the delete in the same transaction never runs.
func TestDeleteBridgeIfUnoccupied_WaitAbortsTheDeleteOnAChangedPortSet(t *testing.T) {
	server, client := startUnoccupiedDeleteServer(t)
	server.AddBridge("br-race", "br-race-uuid")
	_, err := client.AddPort(context.Background(), "br-race", "late-port") // attached after the read
	require.NoError(t, err)

	where := []Condition{NewCondition("_uuid", "==", []interface{}{"uuid", "br-race-uuid"})}
	zero := uint(0)
	wait := NewDeleteOperation(bridgeTable, where)
	wait.Op = "wait"
	wait.Columns = []string{"ports"}
	wait.Until = "=="
	wait.Rows = []map[string]interface{}{{"ports": []interface{}{"set", []interface{}{[]interface{}{"uuid", "br-race-uuid-port"}}}}}
	wait.Timeout = &zero

	_, err = client.Transact(context.Background(), wait, NewDeleteOperation(bridgeTable, where))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "timed out")
	assert.True(t, mockBridgeExists(server, "br-race-uuid"))
}

func TestOperation_WaitTimeoutZeroIsSent(t *testing.T) {
	zero := uint(0)
	data, err := json.Marshal(Operation{Op: "wait", Timeout: &zero, Until: "=="})
	require.NoError(t, err)
	assert.Contains(t, string(data), `"timeout":0`)
	assert.Contains(t, string(data), `"until":"=="`)

	data, err = json.Marshal(Operation{Op: "select"})
	require.NoError(t, err)
	assert.NotContains(t, string(data), "timeout")
}
