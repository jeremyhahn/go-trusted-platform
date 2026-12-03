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

// Package pxe provides integration test adapters for PXE provisioning services.
// This file implements the PXECommands interface using the platformctl CLI binary.

//go:build integration

package pxe

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/test/integration/helpers"
)

// =============================================================================
// CLI Error Types
// =============================================================================

// ErrCLICommandFailed is returned when a CLI command fails to execute.
type ErrCLICommandFailed struct {
	Command string
	Output  string
	Err     error
}

func (e ErrCLICommandFailed) Error() string {
	if e.Output != "" {
		return fmt.Sprintf("CLI command %q failed: %v (output: %s)", e.Command, e.Err, e.Output)
	}
	return fmt.Sprintf("CLI command %q failed: %v", e.Command, e.Err)
}

// ErrCLIBinaryNotFound is returned when the platformctl binary cannot be found.
type ErrCLIBinaryNotFound struct {
	Path string
}

func (e ErrCLIBinaryNotFound) Error() string {
	return fmt.Sprintf("platformctl binary not found at path: %s", e.Path)
}

// ErrCLIPXENotImplemented is returned by every PXE verb of this adapter.
//
// docs/daemon/cli.md §3.2 documents that there is no `pxe` top-level group:
// the PXE device lifecycle is API-only. Each verb still runs
// `platformctl pxe ...` through the real binary, and this error carries the
// command line and the binary's `unknown command "pxe"` refusal, which
// testPXECLI in pxe_test.go asserts. When a `platformctl pxe` group is added
// to the CLI, the verbs answer, pxeVerb fails, and the adapter must drive the
// group (docs/provisioning/engineering.md §7 records the hole and its flip).
type ErrCLIPXENotImplemented struct {
	Method string
	// Command and Output are the platformctl invocation and its refusal.
	Command string
	Output  string
}

func (e ErrCLIPXENotImplemented) Error() string {
	return fmt.Sprintf(
		"platformctl has no pxe command group (docs/daemon/cli.md §3.2; the PXE device lifecycle is API-only), so CLI %s is refused",
		e.Method)
}

// =============================================================================
// CLI Adapter Implementation
// =============================================================================

// CLIAdapter implements PXECommands using the platformctl CLI binary.
// This adapter executes CLI commands and parses JSON output to test
// the complete CLI workflow in integration tests.
type CLIAdapter struct {
	binaryPath     string
	socketPath     string
	configDir      string
	configPath     string
	commandTimeout time.Duration
}

// NewCLIAdapter creates a new CLI adapter for integration testing.
func NewCLIAdapter() *CLIAdapter {
	binaryPath := os.Getenv(EnvPlatformctlBinary)
	if binaryPath == "" {
		binaryPath = DefaultPlatformctlBinary
	}

	socketPath := os.Getenv(EnvPlatformdSocket)
	if socketPath == "" {
		socketPath = DefaultPlatformdSocket
	}

	return &CLIAdapter{
		binaryPath:     binaryPath,
		socketPath:     socketPath,
		commandTimeout: DefaultCommandTimeout,
	}
}

// Name returns the protocol adapter identifier.
func (c *CLIAdapter) Name() string {
	return "CLI"
}

// Setup verifies the CLI binary exists and is executable.
func (c *CLIAdapter) Setup(ctx context.Context) error {
	if _, err := exec.LookPath(c.binaryPath); err != nil {
		return ErrCLIBinaryNotFound{Path: c.binaryPath}
	}

	dir, path, err := helpers.WriteTempLocalCLIConfig(c.socketPath, helpers.GetGRPCEndpoint())
	if err != nil {
		return err
	}
	c.configDir, c.configPath = dir, path

	_, err = c.runCommand(ctx, "version")
	if err != nil {
		return fmt.Errorf("CLI binary verification failed: %w", err)
	}

	return nil
}

// Teardown performs cleanup (no-op for CLI adapter).
func (c *CLIAdapter) Teardown() error {
	if c.configDir == "" {
		return nil
	}
	return os.RemoveAll(c.configDir)
}

// =============================================================================
// Command Execution
// =============================================================================

func (c *CLIAdapter) runCommand(ctx context.Context, args ...string) ([]byte, error) {
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
	}

	fullArgs := []string{"--output", "json"}

	// platformctl has no --socket flag; the harness socket reaches it through
	// the config file Setup wrote (#540).
	if c.configPath != "" {
		fullArgs = append(fullArgs, "--config", c.configPath)
	}

	fullArgs = append(fullArgs, args...)

	cmd := exec.CommandContext(ctx, c.binaryPath, fullArgs...)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	if err != nil {
		output := stdout.String()
		if stderr.Len() > 0 {
			output += "\nstderr: " + stderr.String()
		}
		return nil, ErrCLICommandFailed{
			Command: strings.Join(fullArgs, " "),
			Output:  output,
			Err:     err,
		}
	}

	return stdout.Bytes(), nil
}

// =============================================================================
// PXE Commands
//
// docs/daemon/cli.md §3.2: there is no `pxe` top-level group, the PXE
// device lifecycle is API-only. Every method below runs `platformctl pxe ...`
// through the real binary and returns ErrCLIPXENotImplemented carrying the
// binary's own `unknown command "pxe"` refusal; it never fakes a success.
// =============================================================================

// pxeVerb runs `platformctl pxe <args>` and maps the binary's refusal of the
// missing group to ErrCLIPXENotImplemented. A success is an error: the CLI
// grew a pxe group and this adapter must drive it.
func (c *CLIAdapter) pxeVerb(ctx context.Context, method string, args ...string) error {
	out, err := c.runCommand(ctx, append([]string{"pxe"}, args...)...)
	if err == nil {
		return fmt.Errorf("platformctl pxe %s answered (%s): the CLI has a pxe group now, drive it in CLIAdapter.%s",
			strings.Join(args, " "), strings.TrimSpace(string(out)), method)
	}
	var failed ErrCLICommandFailed
	if errors.As(err, &failed) && strings.Contains(failed.Output, `unknown command "pxe"`) {
		return ErrCLIPXENotImplemented{Method: method, Command: failed.Command, Output: failed.Output}
	}
	return err
}

// RegisterDevice runs `platformctl pxe device register`, which is refused.
func (c *CLIAdapter) RegisterDevice(ctx context.Context, opts RegisterDeviceOptions) (*RegisterDeviceResult, error) {
	return nil, c.pxeVerb(ctx, "RegisterDevice", "device", "register", "--mac", opts.MACAddress)
}

// GetDevice runs `platformctl pxe device get`, which is refused.
func (c *CLIAdapter) GetDevice(ctx context.Context, deviceID string) (*GetDeviceResult, error) {
	return nil, c.pxeVerb(ctx, "GetDevice", "device", "get", deviceID)
}

// GetDeviceByMAC runs `platformctl pxe device get --mac`, which is refused.
func (c *CLIAdapter) GetDeviceByMAC(ctx context.Context, mac string) (*GetDeviceResult, error) {
	return nil, c.pxeVerb(ctx, "GetDeviceByMAC", "device", "get", "--mac", mac)
}

// ListDevices runs `platformctl pxe device list`, which is refused.
func (c *CLIAdapter) ListDevices(ctx context.Context, _ ListDevicesOptions) (*ListDevicesResult, error) {
	return nil, c.pxeVerb(ctx, "ListDevices", "device", "list")
}

// RemoveDevice runs `platformctl pxe device remove`, which is refused.
func (c *CLIAdapter) RemoveDevice(ctx context.Context, deviceID string) (*RemoveDeviceResult, error) {
	return nil, c.pxeVerb(ctx, "RemoveDevice", "device", "remove", deviceID)
}

// UpdateDeviceState runs `platformctl pxe state update`, which is refused.
func (c *CLIAdapter) UpdateDeviceState(ctx context.Context, opts UpdateStateOptions) (*UpdateStateResult, error) {
	return nil, c.pxeVerb(ctx, "UpdateDeviceState", "state", "update", opts.DeviceID, string(opts.State))
}

// SetDeviceEnrolled runs `platformctl pxe state enrolled`, which is refused.
func (c *CLIAdapter) SetDeviceEnrolled(ctx context.Context, deviceID, certSerial string) (*SetEnrolledResult, error) {
	return nil, c.pxeVerb(ctx, "SetDeviceEnrolled", "state", "enrolled", deviceID, certSerial)
}

// AuthorizeDevice runs `platformctl pxe device authorize`, which is refused.
func (c *CLIAdapter) AuthorizeDevice(ctx context.Context, deviceID string, vlan uint16) (*AuthorizeResult, error) {
	return nil, c.pxeVerb(ctx, "AuthorizeDevice", "device", "authorize", deviceID, "--vlan", fmt.Sprint(vlan))
}

// QuarantineDevice runs `platformctl pxe device quarantine`, which is refused.
func (c *CLIAdapter) QuarantineDevice(ctx context.Context, deviceID, reason string) (*QuarantineResult, error) {
	return nil, c.pxeVerb(ctx, "QuarantineDevice", "device", "quarantine", deviceID, "--reason", reason)
}

// RetryDevice runs `platformctl pxe device retry`, which is refused.
func (c *CLIAdapter) RetryDevice(ctx context.Context, deviceID string) (*RetryResult, error) {
	return nil, c.pxeVerb(ctx, "RetryDevice", "device", "retry", deviceID)
}

// GetEvents runs `platformctl pxe device events`, which is refused.
func (c *CLIAdapter) GetEvents(ctx context.Context, deviceID string) (*GetEventsResult, error) {
	return nil, c.pxeVerb(ctx, "GetEvents", "device", "events", deviceID)
}

// GetStatus runs `platformctl pxe status`, which is refused.
func (c *CLIAdapter) GetStatus(ctx context.Context) (*GetStatusResult, error) {
	return nil, c.pxeVerb(ctx, "GetStatus", "status")
}

// Ensure CLIAdapter implements PXECommands interface.
var _ PXECommands = (*CLIAdapter)(nil)
