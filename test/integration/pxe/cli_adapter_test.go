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

//go:build integration

package pxe

import (
	"context"
	"os/exec"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCLIAdapter_PXEVerbsAreRefusedByTheBinary drives every PXE verb of the
// CLI adapter through the real platformctl binary. It needs no daemon: the
// binary refuses the missing `pxe` group before it dials anything, and each
// verb must surface that refusal, not one the adapter made up (#1694).
func TestCLIAdapter_PXEVerbsAreRefusedByTheBinary(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	// No Setup: its `version` probe dials the daemon, and the refusal of a
	// missing group does not.
	cli := NewCLIAdapter()
	_, err := exec.LookPath(cli.binaryPath)
	require.NoError(t, err, "the platformctl binary (PLATFORMCTL_BINARY) is on the path")

	const id, mac = "dev-cli-gap", "02:00:00:00:19:94"
	verbs := map[string]func() error{
		"RegisterDevice": func() error {
			_, err := cli.RegisterDevice(ctx, RegisterDeviceOptions{MACAddress: mac})
			return err
		},
		"GetDevice":      func() error { _, err := cli.GetDevice(ctx, id); return err },
		"GetDeviceByMAC": func() error { _, err := cli.GetDeviceByMAC(ctx, mac); return err },
		"ListDevices":    func() error { _, err := cli.ListDevices(ctx, ListDevicesOptions{}); return err },
		"RemoveDevice":   func() error { _, err := cli.RemoveDevice(ctx, id); return err },
		"UpdateDeviceState": func() error {
			_, err := cli.UpdateDeviceState(ctx, UpdateStateOptions{DeviceID: id, State: StateBooting})
			return err
		},
		"SetDeviceEnrolled": func() error { _, err := cli.SetDeviceEnrolled(ctx, id, "0a1b"); return err },
		"AuthorizeDevice":   func() error { _, err := cli.AuthorizeDevice(ctx, id, 100); return err },
		"QuarantineDevice":  func() error { _, err := cli.QuarantineDevice(ctx, id, "gap"); return err },
		"RetryDevice":       func() error { _, err := cli.RetryDevice(ctx, id); return err },
		"GetEvents":         func() error { _, err := cli.GetEvents(ctx, id); return err },
		"GetStatus":         func() error { _, err := cli.GetStatus(ctx); return err },
	}
	for name, call := range verbs {
		t.Run(name, func(t *testing.T) {
			var gap ErrCLIPXENotImplemented
			require.ErrorAs(t, call(), &gap)
			assert.Equal(t, name, gap.Method)
			assert.Contains(t, gap.Command, " pxe ", "the adapter ran platformctl pxe for %s", name)
			assert.Contains(t, gap.Output, `unknown command "pxe"`, "platformctl itself refused %s", name)
		})
	}
}
