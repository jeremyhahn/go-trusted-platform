package pxe

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestPersistentStateManager_SurvivesRestart proves a state manager opened
// on a state file keeps every device, its provisioning state and its IDevID
// binding across a daemon restart (#2590 Codex item 5).
func TestPersistentStateManager_SurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pxe", "state.json")
	mac, err := net.ParseMAC("52:54:00:12:34:56")
	require.NoError(t, err)
	const fp = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	sm, err := NewPersistentStateManager(path)
	require.NoError(t, err)
	require.NoError(t, sm.Register(&DeviceInfo{ID: "dev-1", MACAddress: mac, PortID: "tap0", State: StateDiscovered}))
	require.NoError(t, sm.Transition("dev-1", StateBooting, "boot"))
	require.NoError(t, sm.Transition("dev-1", StateInstalling, "install"))
	require.NoError(t, sm.UpdateDevice("dev-1", func(d *DeviceInfo) error {
		d.IDevIDFingerprint = fp
		return nil
	}))
	mac2, err := net.ParseMAC("52:54:00:12:34:57")
	require.NoError(t, err)
	require.NoError(t, sm.Register(&DeviceInfo{ID: "dev-2", MACAddress: mac2, State: StateDiscovered}))
	require.NoError(t, sm.Unregister("dev-2"))

	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "the binding file is private to the daemon")

	// A restart: a fresh manager on the same file.
	restarted, err := NewPersistentStateManager(path)
	require.NoError(t, err)
	got, err := restarted.Get("dev-1")
	require.NoError(t, err)
	assert.Equal(t, StateInstalling, got.State)
	assert.Equal(t, fp, got.IDevIDFingerprint, "the IDevID binding survives the restart")
	assert.Equal(t, "tap0", got.PortID)
	byMAC, err := restarted.GetByMAC(mac)
	require.NoError(t, err)
	assert.Equal(t, "dev-1", byMAC.ID)
	_, err = restarted.Get("dev-2")
	assert.Error(t, err, "an unregistered device stays gone")
	assert.Equal(t, 1, restarted.Count())

	// The restored device keeps moving through the state machine.
	require.NoError(t, restarted.Transition("dev-1", StateInstallComplete, "done"))
}

// TestPersistentStateManager_RefusesCorruptFile proves an unreadable state
// file stops the backend rather than starting it with every binding lost.
func TestPersistentStateManager_RefusesCorruptFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	require.NoError(t, os.WriteFile(path, []byte("{not json"), 0o600))
	_, err := NewPersistentStateManager(path)
	assert.Error(t, err)
}
