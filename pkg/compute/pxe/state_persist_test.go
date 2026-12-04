package pxe

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// breakStateWrites points the manager's state file under a regular file, so
// every write fails (ENOTDIR, even for root) while the real file is untouched.
func breakStateWrites(t *testing.T, sm *StateManager) {
	t.Helper()
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	require.NoError(t, os.WriteFile(blocker, nil, 0o600))
	sm.path = filepath.Join(blocker, "pxe", "state.json")
}

// A failed state write leaves memory as it was, so memory and disk agree and
// a restart reverts nothing (#2590 review round 2).
func TestPersistentStateManager_FailedWriteChangesNothing(t *testing.T) {
	const fp = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "pxe", "state.json")
	sm, err := NewPersistentStateManager(path)
	require.NoError(t, err)
	cfg := createTestConfig()
	svc := &service{
		logger:       logging.DefaultLogger(),
		stateManager: sm,
		vlanManager:  NewNoopVLANIntegration(testNetPlan),
		config:       cfg,
	}
	svc.initialized.Store(true)

	dev, err := svc.RegisterDevice(ctx, "52:54:00:12:34:56", "tap0")
	require.NoError(t, err)
	require.NoError(t, sm.Transition(dev.ID, StateBooting, "boot"))
	require.NoError(t, sm.Transition(dev.ID, StateInstalling, "install"))
	require.NoError(t, sm.UpdateDevice(dev.ID, func(d *DeviceInfo) error {
		d.IDevIDFingerprint = fp
		return nil
	}))
	require.NoError(t, sm.Transition(dev.ID, StateFailed, "install failed"))
	before, err := sm.Get(dev.ID)
	require.NoError(t, err)

	breakStateWrites(t, sm)

	unchanged := func(op string) {
		t.Helper()
		got, err := sm.Get(dev.ID)
		require.NoError(t, err, op)
		assert.Equal(t, before.State, got.State, "%s: memory keeps the state", op)
		assert.Equal(t, fp, got.IDevIDFingerprint, "%s: memory keeps the binding", op)
		assert.Equal(t, before.RetryCount, got.RetryCount, "%s: memory keeps the retry count", op)
		assert.Len(t, got.Events, len(before.Events), "%s: no event recorded", op)
		byMAC, err := sm.GetByMAC(before.MACAddress)
		require.NoError(t, err, op)
		assert.Equal(t, dev.ID, byMAC.ID, op)

		disk, err := NewPersistentStateManager(path)
		require.NoError(t, err, op)
		onDisk, err := disk.Get(dev.ID)
		require.NoError(t, err, "%s: disk keeps the device", op)
		assert.Equal(t, before.State, onDisk.State, "%s: disk keeps the state", op)
		assert.Equal(t, fp, onDisk.IDevIDFingerprint, "%s: disk keeps the binding", op)
	}

	assert.Error(t, sm.Transition(dev.ID, StateDiscovered, "retry"))
	unchanged("Transition")

	assert.Error(t, svc.RetryDevice(ctx, dev.ID))
	unchanged("RetryDevice")

	assert.Error(t, sm.Unregister(dev.ID))
	unchanged("Unregister")

	mac2, err := net.ParseMAC("52:54:00:12:34:57")
	require.NoError(t, err)
	assert.Error(t, sm.Register(&DeviceInfo{ID: "dev-2", MACAddress: mac2, State: StateDiscovered}))
	_, err = sm.Get("dev-2")
	assert.Error(t, err, "Register: a device whose write failed is not in memory")
	_, err = sm.GetByMAC(mac2)
	assert.Error(t, err, "Register: its MAC is not claimed")
	assert.Equal(t, 1, sm.Count())

	// Writes work again: the manager carries on from the unchanged state.
	sm.path = path
	require.NoError(t, svc.RetryDevice(ctx, dev.ID))
	restarted, err := NewPersistentStateManager(path)
	require.NoError(t, err)
	got, err := restarted.Get(dev.ID)
	require.NoError(t, err)
	assert.Equal(t, StateDiscovered, got.State)
	assert.Empty(t, got.IDevIDFingerprint, "the retry cleared the old binding on disk")
}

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
