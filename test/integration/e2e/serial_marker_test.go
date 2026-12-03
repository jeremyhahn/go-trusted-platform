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

package e2e_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Phases 2 and 3 pass only when the VM's serial log shows the marker
// (#374): a budget that merely elapses is not a verification.

func TestWaitForSerialMarker_FindsMarkerWrittenLater(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "serial.log")
	go func() {
		time.Sleep(30 * time.Millisecond)
		_ = os.WriteFile(logPath, []byte("booting\nplatform: services ready\n"), 0o600)
	}()

	err := waitForSerialMarker(context.Background(), logPath, "services ready", 2*time.Second, 10*time.Millisecond)
	require.NoError(t, err)
}

func TestWaitForSerialMarker_FailsWhenMarkerNeverAppears(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "serial.log")
	require.NoError(t, os.WriteFile(logPath, []byte("kernel panic\n"), 0o600))

	err := waitForSerialMarker(context.Background(), logPath, "services ready", 50*time.Millisecond, 10*time.Millisecond)
	require.ErrorIs(t, err, errSerialMarkerNotSeen)
	require.ErrorContains(t, err, "services ready")
}

// TestRunDependentPhases_MissingEnrollMarkerStopsNetworkTransition: when
// the client's serial log never shows the enrollment marker, Phase 3 fails
// and neither the production network transition (Phase 4) nor the
// verification after it runs.
func TestRunDependentPhases_MissingEnrollMarkerStopsNetworkTransition(t *testing.T) {
	clientLog := filepath.Join(t.TempDir(), "serial.log")
	require.NoError(t, os.WriteFile(clientLog, []byte("booting client\n"), 0o600))

	var ran []string
	results := map[string]func() bool{
		"Phase2_ServerProvisioning": func() bool { return true },
		"Phase3_ClientProvisioning": func() bool {
			return waitForSerialMarker(context.Background(), clientLog, "client enrolled",
				50*time.Millisecond, 10*time.Millisecond) == nil
		},
		"Phase4_NetworkTransition": func() bool { return true },
		"Phase5_Verification":      func() bool { return true },
	}
	var phases []provisioningPhase
	for _, name := range []string{"Phase2_ServerProvisioning", "Phase3_ClientProvisioning",
		"Phase4_NetworkTransition", "Phase5_Verification"} {
		phases = append(phases, provisioningPhase{name: name, run: func(*testing.T) { ran = append(ran, name) }})
	}
	// The fake runner stands in for t.Run: it records the phase and reports
	// the phase's real outcome, here the marker check for Phase 3.
	run := func(name string, f func(*testing.T)) bool {
		f(nil)
		return results[name]()
	}

	failed := runDependentPhases(run, phases)
	require.Equal(t, "Phase3_ClientProvisioning", failed)
	require.Equal(t, []string{"Phase2_ServerProvisioning", "Phase3_ClientProvisioning"}, ran,
		"no phase after the failed enrollment may run")
}

// TestRunDependentPhases_AllPass runs every phase in order and reports none.
func TestRunDependentPhases_AllPass(t *testing.T) {
	var ran []string
	var phases []provisioningPhase
	for _, name := range []string{"a", "b", "c"} {
		phases = append(phases, provisioningPhase{name: name, run: func(*testing.T) { ran = append(ran, name) }})
	}
	failed := runDependentPhases(func(_ string, f func(*testing.T)) bool { f(nil); return true }, phases)
	require.Empty(t, failed)
	require.Equal(t, []string{"a", "b", "c"}, ran)
}

func TestWaitForSerialMarker_FailsWhenLogNeverWritten(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "serial.log")

	err := waitForSerialMarker(context.Background(), logPath, "services ready", 50*time.Millisecond, 10*time.Millisecond)
	require.ErrorIs(t, err, errSerialMarkerNotSeen)
}

// A marker left in the serial log by an earlier boot must not verify the
// current one: the log is discarded before each VM starts.
func TestDiscardStaleSerialLog_EarlierBootMarkerDoesNotCount(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "serial.log")
	require.NoError(t, os.WriteFile(logPath, []byte("boot 1\nservices ready\n"), 0o600))

	require.NoError(t, discardStaleSerialLog(logPath))
	err := waitForSerialMarker(context.Background(), logPath, "services ready", 50*time.Millisecond, 10*time.Millisecond)
	require.ErrorIs(t, err, errSerialMarkerNotSeen)

	// No log yet (first run) is not an error.
	require.NoError(t, discardStaleSerialLog(logPath))
}

func TestWaitForSerialMarker_RefusesEmptyMarker(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "serial.log")
	require.NoError(t, os.WriteFile(logPath, []byte("anything\n"), 0o600))

	err := waitForSerialMarker(context.Background(), logPath, "", time.Second, 10*time.Millisecond)
	require.ErrorIs(t, err, errSerialMarkerUnset)
}

func TestProvisioningMarkersFromEnv_RequiresBoth(t *testing.T) {
	t.Setenv(envServerBootMarker, "services ready")
	t.Setenv(envClientEnrollMarker, "")

	_, _, err := provisioningMarkersFromEnv()
	require.True(t, errors.Is(err, errSerialMarkerUnset))
	require.ErrorContains(t, err, envClientEnrollMarker)

	t.Setenv(envClientEnrollMarker, "enrolled")
	server, client, err := provisioningMarkersFromEnv()
	require.NoError(t, err)
	require.Equal(t, "services ready", server)
	require.Equal(t, "enrolled", client)
}
