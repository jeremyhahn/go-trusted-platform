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

package pxe

import "fmt"

// ErrDeviceIDRequired is returned when a verb that names one device is given
// an empty device ID.
// minTargetVLAN and maxTargetVLAN bound --target-vlan: 802.1Q VLAN IDs
// 0 and 4095 are reserved.
const (
	minTargetVLAN = 1
	maxTargetVLAN = 4094
)

// ErrInvalidTargetVLAN reports a missing or out-of-range --target-vlan.
type ErrInvalidTargetVLAN struct {
	Value uint32
}

func (e *ErrInvalidTargetVLAN) Error() string {
	if e.Value == 0 {
		return "--target-vlan is required (1-4094)"
	}
	return fmt.Sprintf("--target-vlan %d is out of range (1-4094)", e.Value)
}

// ErrInvalidVLANFilter is a list --vlan outside 1-4094. The daemon narrows
// the filter VLAN to 16 bits, so an unchecked 65556 would select VLAN 20 and
// 65536 would drop the filter.
type ErrInvalidVLANFilter struct {
	Value uint32
}

func (e *ErrInvalidVLANFilter) Error() string {
	return fmt.Sprintf("--vlan %d is out of range (1-4094)", e.Value)
}

// ErrInvalidPageBound is a negative list --limit or --offset. gRPC and Unix
// would ignore it (an unlimited list or the first page) while REST refuses
// it, so the CLI refuses it before opening any transport.
type ErrInvalidPageBound struct {
	Flag  string
	Value int32
}

func (e *ErrInvalidPageBound) Error() string {
	return fmt.Sprintf("%s %d must not be negative", e.Flag, e.Value)
}

type ErrDeviceIDRequired struct {
	Verb string
}

func (e *ErrDeviceIDRequired) Error() string {
	return fmt.Sprintf("pxe %s: a device ID is required", e.Verb)
}

// ErrReasonRequired is returned when quarantine or set-state is run without
// --reason: the change is recorded in the device's audit trail and must say
// why. An empty Verb is quarantine.
type ErrReasonRequired struct {
	Verb string
}

func (e *ErrReasonRequired) Error() string {
	verb := e.Verb
	if verb == "" {
		verb = "quarantine"
	}
	return fmt.Sprintf("pxe %s: --reason is required", verb)
}

// ErrInvalidState is returned when --state names no provisioning state (or
// is missing where it is required). An empty Verb is list.
type ErrInvalidState struct {
	Verb  string
	Value string
	Valid []string
}

func (e *ErrInvalidState) Error() string {
	verb := e.Verb
	if verb == "" {
		verb = "list"
	}
	if e.Value == "" {
		return fmt.Sprintf("pxe %s: --state is required (valid: %v)", verb, e.Valid)
	}
	return fmt.Sprintf("pxe %s: unknown --state %q (valid: %v)", verb, e.Value, e.Valid)
}

// ErrCertificateSerialRequired is returned when set-enrolled is run without
// --certificate-serial.
type ErrCertificateSerialRequired struct{}

func (e *ErrCertificateSerialRequired) Error() string {
	return "pxe set-enrolled: --certificate-serial is required"
}

// ErrInvalidMAC is a missing or unparseable MAC address (--mac or a
// get-by-mac argument), refused before any call.
// ErrPortRequired is returned when register is run without --port: the
// server refuses a device with no OVS port ID, so it is refused before any call.
type ErrPortRequired struct{}

func (e *ErrPortRequired) Error() string {
	return "pxe register: --port is required"
}

type ErrInvalidMAC struct {
	Value string
}

func (e *ErrInvalidMAC) Error() string {
	if e.Value == "" {
		return "pxe: --mac is required"
	}
	return fmt.Sprintf("pxe: %q is not a MAC address", e.Value)
}

// ErrRPCFailed wraps a failed PXE service call.
type ErrRPCFailed struct {
	RPC   string
	Cause error
}

func (e *ErrRPCFailed) Error() string {
	return fmt.Sprintf("pxe %s failed: %v", e.RPC, e.Cause)
}

func (e *ErrRPCFailed) Unwrap() error { return e.Cause }
