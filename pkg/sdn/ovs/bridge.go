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
	"fmt"
	"strings"
	"time"
)

const (
	bridgeTable = "Bridge"
	ovsTable    = "Open_vSwitch"
)

// BridgeOptions configures optional Bridge row columns applied at creation
// time. The zero value (or a nil pointer) produces the same row as
// CreateBridge: default kernel datapath, no fail mode, no protocols.
type BridgeOptions struct {
	// DatapathType selects the OVS datapath implementation. An empty
	// string selects the default kernel datapath; "system" is the
	// explicit form of the same; "netdev" selects the userspace/DPDK
	// datapath.
	DatapathType string

	// FailMode is the bridge fail mode ("standalone", "secure", or empty
	// to leave the column unset).
	FailMode string

	// Protocols lists the OpenFlow protocol versions to enable. An empty
	// slice leaves the column unset.
	Protocols []string
}

// CreateBridge creates a new OVS bridge
// This creates the bridge along with the required internal port and interface
// (same as ovs-vsctl add-br)
func (c *Client) CreateBridge(ctx context.Context, name string) (*Bridge, error) {
	return c.CreateBridgeWithOptions(ctx, name, nil)
}

// CreateBridgeWithOptions creates a new OVS bridge with the given optional
// row columns. A nil opts is equivalent to CreateBridge.
func (c *Client) CreateBridgeWithOptions(ctx context.Context, name string, opts *BridgeOptions) (*Bridge, error) {
	if name == "" {
		return nil, ErrInvalidBridgeName
	}

	datapathType := ""
	if opts != nil {
		datapathType = opts.DatapathType
		if !isValidFailMode(opts.FailMode) {
			return nil, &ErrInvalidFailMode{FailMode: opts.FailMode}
		}
		for _, proto := range opts.Protocols {
			if !isValidProtocol(proto) {
				return nil, ErrInvalidProtocol
			}
		}
	}

	// Check if bridge already exists
	existing, err := c.GetBridge(ctx, name)
	if err == nil && existing != nil {
		return nil, ErrBridgeExists
	}

	// Get OVS UUID first
	ovsUUID, err := c.getOpenVSwitchUUID(ctx)
	if err != nil {
		return nil, &WrappedError{Msg: "failed to get Open_vSwitch UUID", Err: err}
	}

	// Create internal interface (required for bridge to work properly)
	interfaceRow := map[string]interface{}{
		"name": name,
		"type": "internal",
	}
	interfaceInsert := NewInsertOperation(interfaceTable, interfaceRow, "new_interface")

	// Create internal port referencing the interface
	portRow := map[string]interface{}{
		"name":       name,
		"interfaces": NamedUUID{NamedUUID: "new_interface"},
	}
	portInsert := NewInsertOperation(portTable, portRow, "new_port")

	// Create bridge row with reference to the port. Optional columns are
	// only included when set so the default row stays byte-identical to
	// the historical CreateBridge insert.
	bridgeRow := map[string]interface{}{
		"name":          name,
		"datapath_type": datapathType,
		"ports":         NamedUUID{NamedUUID: "new_port"},
	}
	if opts != nil {
		if opts.FailMode != "" {
			bridgeRow["fail_mode"] = opts.FailMode
		}
		if len(opts.Protocols) > 0 {
			protocols := Set{Set: make([]interface{}, len(opts.Protocols))}
			for i, p := range opts.Protocols {
				protocols.Set[i] = p
			}
			bridgeRow["protocols"] = protocols
		}
	}
	bridgeInsert := NewInsertOperation(bridgeTable, bridgeRow, "new_bridge")

	// Mutate OVS table to add bridge reference
	ovsMutate := NewMutateOperation(
		ovsTable,
		[]Condition{NewCondition("_uuid", "==", []interface{}{"uuid", ovsUUID})},
		[]Mutation{NewMutation("bridges", "insert", NamedUUID{NamedUUID: "new_bridge"})},
	)

	// Execute transaction: interface -> port -> bridge -> OVS mutation,
	// and wait for ovs-vswitchd to apply it. Until it has, the bridge has
	// no OpenFlow management socket, and a flow written straight after
	// creation fails to connect (the SDN suite's gRPC and QUIC flow tests
	// did, every run).
	results, err := c.transactApplied(ctx, interfaceInsert, portInsert, bridgeInsert, ovsMutate)
	if err != nil {
		return nil, &WrappedError{Msg: "failed to create bridge", Err: err}
	}

	if len(results) < 3 || results[2].UUID == nil {
		return nil, ErrTransactionFailed
	}

	// Retrieve the created bridge
	return c.GetBridge(ctx, name)
}

// DeleteBridge deletes an OVS bridge
func (c *Client) DeleteBridge(ctx context.Context, name string) error {
	if name == "" {
		return ErrInvalidBridgeName
	}

	// Get bridge to ensure it exists
	bridge, err := c.GetBridge(ctx, name)
	if err != nil {
		return err
	}
	if bridge == nil {
		return ErrBridgeNotFound
	}

	// Get OVS UUID
	ovsUUID, err := c.getOpenVSwitchUUID(ctx)
	if err != nil {
		return &WrappedError{Msg: "failed to get Open_vSwitch UUID", Err: err}
	}

	// Remove bridge from OVS table
	ovsMutate := NewMutateOperation(
		ovsTable,
		[]Condition{NewCondition("_uuid", "==", []interface{}{"uuid", ovsUUID})},
		[]Mutation{NewMutation("bridges", "delete", []interface{}{"uuid", bridge.UUID})},
	)

	// Delete bridge
	bridgeDelete := NewDeleteOperation(
		bridgeTable,
		[]Condition{NewCondition("_uuid", "==", []interface{}{"uuid", bridge.UUID})},
	)

	// Execute transaction
	_, err = c.Transact(ctx, ovsMutate, bridgeDelete)
	if err != nil {
		return &WrappedError{Msg: "failed to delete bridge", Err: err}
	}

	return nil
}

// DeleteBridgeIfUnoccupied deletes the bridge only when it carries no port
// but its own internal one (the port named after the bridge). Every port
// of the bridge is read; a port that cannot be read counts as occupied, so
// a failed read never lets the delete through. The occupancy check and the
// delete are one step: the deleting transaction starts with a wait (timeout
// 0) asserting the bridge's port set is still the one read, so a port
// attached after the read aborts the delete with ErrBridgeOccupied.
func (c *Client) DeleteBridgeIfUnoccupied(ctx context.Context, name string) error {
	if name == "" {
		return ErrInvalidBridgeName
	}
	bridge, err := c.GetBridge(ctx, name)
	if err != nil {
		return err
	}
	if bridge == nil {
		return ErrBridgeNotFound
	}

	portSet := make([]interface{}, 0, len(bridge.Ports))
	for _, portUUID := range bridge.Ports {
		rows, err := c.Select(ctx, portTable, []Condition{NewCondition("_uuid", "==", []interface{}{"uuid", portUUID})}, []string{"name"})
		if err != nil {
			return fmt.Errorf("%w: port %s could not be read: %v", ErrBridgeOccupied, portUUID, err)
		}
		if len(rows) == 0 {
			return fmt.Errorf("%w: port %s could not be read: no such row", ErrBridgeOccupied, portUUID)
		}
		portName, _ := rows[0]["name"].(string)
		if portName != name {
			return fmt.Errorf("%w: port %s", ErrBridgeOccupied, portName)
		}
		portSet = append(portSet, []interface{}{"uuid", portUUID})
	}

	ovsUUID, err := c.getOpenVSwitchUUID(ctx)
	if err != nil {
		return &WrappedError{Msg: "failed to get Open_vSwitch UUID", Err: err}
	}

	bridgeWhere := []Condition{NewCondition("_uuid", "==", []interface{}{"uuid", bridge.UUID})}
	zero := uint(0)
	unchanged := NewDeleteOperation(bridgeTable, bridgeWhere) // where clause only
	unchanged.Op = "wait"
	unchanged.Columns = []string{"ports"}
	unchanged.Until = "=="
	unchanged.Rows = []map[string]interface{}{{"ports": []interface{}{"set", portSet}}}
	unchanged.Timeout = &zero

	ovsMutate := NewMutateOperation(
		ovsTable,
		[]Condition{NewCondition("_uuid", "==", []interface{}{"uuid", ovsUUID})},
		[]Mutation{NewMutation("bridges", "delete", []interface{}{"uuid", bridge.UUID})},
	)
	bridgeDelete := NewDeleteOperation(bridgeTable, bridgeWhere)

	if _, err := c.Transact(ctx, unchanged, ovsMutate, bridgeDelete); err != nil {
		if strings.Contains(err.Error(), "timed out") {
			return fmt.Errorf("%w: a port was attached while deleting", ErrBridgeOccupied)
		}
		return &WrappedError{Msg: "failed to delete bridge", Err: err}
	}
	return nil
}

// GetBridge retrieves a bridge by name
func (c *Client) GetBridge(ctx context.Context, name string) (*Bridge, error) {
	if name == "" {
		return nil, ErrInvalidBridgeName
	}

	rows, err := c.Select(ctx, bridgeTable, []Condition{NewCondition("name", "==", name)}, nil)
	if err != nil {
		return nil, err
	}

	if len(rows) == 0 {
		return nil, ErrBridgeNotFound
	}

	return parseBridge(rows[0])
}

// ListBridges returns all bridges
func (c *Client) ListBridges(ctx context.Context) ([]*Bridge, error) {
	rows, err := c.Select(ctx, bridgeTable, nil, nil)
	if err != nil {
		return nil, err
	}

	bridges := make([]*Bridge, 0, len(rows))
	for _, row := range rows {
		bridge, err := parseBridge(row)
		if err != nil {
			continue // Skip unparseable bridges
		}
		bridges = append(bridges, bridge)
	}

	return bridges, nil
}

// UpdateBridge updates bridge properties
func (c *Client) UpdateBridge(ctx context.Context, name string, updates map[string]interface{}) error {
	if name == "" {
		return ErrInvalidBridgeName
	}

	bridge, err := c.GetBridge(ctx, name)
	if err != nil {
		return err
	}

	updateOp := NewUpdateOperation(
		bridgeTable,
		[]Condition{NewCondition("_uuid", "==", []interface{}{"uuid", bridge.UUID})},
		updates,
	)

	_, err = c.Transact(ctx, updateOp)
	if err != nil {
		return &WrappedError{Msg: "failed to update bridge", Err: err}
	}

	return nil
}

// SetBridgeFailMode sets the fail mode for a bridge and returns once
// ovs-vswitchd has applied it.
//
// The wait is load-bearing. On a bridge with no configured controller,
// vswitchd flushes every flow when the fail mode changes, and it does so
// when it applies the new configuration, after the OVSDB commit has
// returned. A caller that installs flows straight after an unwaited commit
// can have them flushed under it: the gateway pipeline was, in the SDN
// suite on Open vSwitch 3.5 (#614).
func (c *Client) SetBridgeFailMode(ctx context.Context, name string, failMode string) error {
	if !isValidFailMode(failMode) {
		return &ErrInvalidFailMode{FailMode: failMode}
	}
	if name == "" {
		return ErrInvalidBridgeName
	}

	var value interface{}
	if failMode == "" {
		value = Set{Set: []interface{}{}}
	} else {
		value = failMode
	}

	bridge, err := c.GetBridge(ctx, name)
	if err != nil {
		return err
	}
	update := NewUpdateOperation(
		bridgeTable,
		[]Condition{NewCondition("_uuid", "==", []interface{}{"uuid", bridge.UUID})},
		map[string]interface{}{"fail_mode": value},
	)
	if _, err := c.transactApplied(ctx, update); err != nil {
		return &WrappedError{Msg: "failed to update bridge", Err: err}
	}
	return nil
}

// vswitchdApplyTimeout bounds the wait for ovs-vswitchd to apply a
// configuration when the caller's context carries no deadline of its own.
const vswitchdApplyTimeout = 30 * time.Second

// vswitchdApplyPoll is how often cur_cfg is re-read while waiting.
const vswitchdApplyPoll = 10 * time.Millisecond

// transactApplied commits ops together with an increment of the
// Open_vSwitch next_cfg sequence, then waits until ovs-vswitchd reports
// cur_cfg at or beyond the new value: the configuration has been applied,
// not merely stored. It is the contract ovs-vsctl keeps unless --no-wait.
func (c *Client) transactApplied(ctx context.Context, ops ...Operation) (TransactResponse, error) {
	bump := Operation{
		Op:        "mutate",
		Table:     ovsTable,
		Where:     &[][]interface{}{},
		Mutations: [][]interface{}{{"next_cfg", "+=", 1}},
	}
	read := NewSelectOperation(ovsTable, nil, []string{"next_cfg"})
	result, err := c.Transact(ctx, append(ops, bump, read)...)
	if err != nil {
		return nil, err
	}
	target, ok := cfgSequence(result[len(result)-1].Rows, "next_cfg")
	if !ok {
		return nil, ErrConfigSequenceUnreadable
	}
	if err := c.waitApplied(ctx, target); err != nil {
		return nil, err
	}
	return result[:len(ops)], nil
}

// waitApplied polls cur_cfg until it reaches target or the context ends.
func (c *Client) waitApplied(ctx context.Context, target int64) error {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, vswitchdApplyTimeout)
		defer cancel()
	}
	ticker := time.NewTicker(vswitchdApplyPoll)
	defer ticker.Stop()
	// Each read runs under its own call timeout, detached from the wait's
	// deadline: the deadline is observed between reads, so it ends the
	// wait as ErrConfigNotApplied instead of cutting a read in half and
	// leaving the connection mid-response.
	readCtx := context.WithoutCancel(ctx)
	for {
		if err := ctx.Err(); err != nil {
			return &ErrConfigNotApplied{Target: target, Err: err}
		}
		rows, err := c.Select(readCtx, ovsTable, nil, []string{"cur_cfg"})
		if err != nil {
			return err
		}
		if cur, ok := cfgSequence(rows, "cur_cfg"); ok && cur >= target {
			return nil
		}
		select {
		case <-ctx.Done():
			return &ErrConfigNotApplied{Target: target, Err: ctx.Err()}
		case <-ticker.C:
		}
	}
}

// cfgSequence reads an integer sequence column from the single
// Open_vSwitch row. JSON numbers decode as float64.
func cfgSequence(rows []map[string]interface{}, column string) (int64, bool) {
	if len(rows) != 1 {
		return 0, false
	}
	v, ok := rows[0][column].(float64)
	if !ok {
		return 0, false
	}
	return int64(v), true
}

// SetBridgeProtocols sets the OpenFlow protocols for a bridge
func (c *Client) SetBridgeProtocols(ctx context.Context, name string, protocols []string) error {
	for _, proto := range protocols {
		if !isValidProtocol(proto) {
			return ErrInvalidProtocol
		}
	}

	value := Set{Set: make([]interface{}, len(protocols))}
	for i, p := range protocols {
		value.Set[i] = p
	}

	return c.UpdateBridge(ctx, name, map[string]interface{}{
		"protocols": value,
	})
}

// parseBridge parses a bridge row from OVSDB
func parseBridge(row map[string]interface{}) (*Bridge, error) {
	bridge := &Bridge{
		ExternalIDs: make(map[string]string),
		OtherConfig: make(map[string]string),
		Status:      make(map[string]string),
	}

	// Parse UUID
	if uuidVal, ok := row["_uuid"]; ok {
		if uuidArr, ok := uuidVal.([]interface{}); ok && len(uuidArr) == 2 {
			if uuidStr, ok := uuidArr[1].(string); ok {
				bridge.UUID = uuidStr
			}
		}
	}

	// Parse name
	if name, ok := row["name"].(string); ok {
		bridge.Name = name
	}

	// Parse datapath_type
	if dt, ok := row["datapath_type"].(string); ok {
		bridge.DatapathType = dt
	}

	// Parse fail_mode
	if fm, ok := row["fail_mode"].(string); ok {
		bridge.FailMode = fm
	} else if fmArr, ok := row["fail_mode"].([]interface{}); ok && len(fmArr) == 2 {
		if fmStr, ok := fmArr[1].(string); ok {
			bridge.FailMode = fmStr
		}
	}

	// Parse ports
	bridge.Ports = parseUUIDSet(row["ports"])

	// Parse protocols
	bridge.FlowProtocols = parseStringSet(row["protocols"])

	// Parse STP enable
	if stp, ok := row["stp_enable"].(bool); ok {
		bridge.STP = stp
	}

	// Parse RSTP enable
	if rstp, ok := row["rstp_enable"].(bool); ok {
		bridge.RSTP = rstp
	}

	// Parse mcast_snooping_enable
	if mcast, ok := row["mcast_snooping_enable"].(bool); ok {
		bridge.McastSnooping = mcast
	}

	// Parse external_ids
	bridge.ExternalIDs = parseMap(row["external_ids"])

	// Parse other_config
	bridge.OtherConfig = parseMap(row["other_config"])

	// Parse status
	bridge.Status = parseMap(row["status"])

	return bridge, nil
}

// parseUUIDSet parses an OVSDB set of UUIDs
func parseUUIDSet(val interface{}) []string {
	if val == nil {
		return nil
	}

	// Handle set format: ["set", [["uuid", "xxx"], ["uuid", "yyy"]]]
	if arr, ok := val.([]interface{}); ok {
		if len(arr) == 2 && arr[0] == "set" {
			if items, ok := arr[1].([]interface{}); ok {
				result := make([]string, 0, len(items))
				for _, item := range items {
					if uuidArr, ok := item.([]interface{}); ok && len(uuidArr) == 2 {
						if uuidStr, ok := uuidArr[1].(string); ok {
							result = append(result, uuidStr)
						}
					}
				}
				return result
			}
		}
		// Handle single UUID: ["uuid", "xxx"]
		if len(arr) == 2 && arr[0] == "uuid" {
			if uuidStr, ok := arr[1].(string); ok {
				return []string{uuidStr}
			}
		}
	}

	return nil
}

// parseStringSet parses an OVSDB set of strings
func parseStringSet(val interface{}) []string {
	if val == nil {
		return nil
	}

	// Handle set format: ["set", ["str1", "str2"]]
	if arr, ok := val.([]interface{}); ok {
		if len(arr) == 2 && arr[0] == "set" {
			if items, ok := arr[1].([]interface{}); ok {
				result := make([]string, 0, len(items))
				for _, item := range items {
					if s, ok := item.(string); ok {
						result = append(result, s)
					}
				}
				return result
			}
		}
	}

	// Handle single string
	if s, ok := val.(string); ok {
		return []string{s}
	}

	return nil
}

// parseMap parses an OVSDB map
func parseMap(val interface{}) map[string]string {
	result := make(map[string]string)

	if val == nil {
		return result
	}

	// Handle map format: ["map", [["key1", "val1"], ["key2", "val2"]]]
	if arr, ok := val.([]interface{}); ok && len(arr) == 2 && arr[0] == "map" {
		if items, ok := arr[1].([]interface{}); ok {
			for _, item := range items {
				if pair, ok := item.([]interface{}); ok && len(pair) == 2 {
					if key, ok := pair[0].(string); ok {
						if value, ok := pair[1].(string); ok {
							result[key] = value
						}
					}
				}
			}
		}
	}

	return result
}

// isValidFailMode checks if a bridge fail mode value is valid. An empty
// value is valid and leaves the column unset.
func isValidFailMode(mode string) bool {
	return mode == "" || mode == "standalone" || mode == "secure"
}

// isValidProtocol checks if an OpenFlow protocol version is valid
func isValidProtocol(protocol string) bool {
	validProtocols := []string{
		"OpenFlow10", "OpenFlow11", "OpenFlow12",
		"OpenFlow13", "OpenFlow14", "OpenFlow15",
	}

	for _, valid := range validProtocols {
		if strings.EqualFold(protocol, valid) {
			return true
		}
	}

	return false
}
