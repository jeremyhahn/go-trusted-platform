package pxe

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// gatedVLAN pauses ApplyProvisioningFlows until release is closed and
// records which flows reached the switch last.
type gatedVLAN struct {
	VLANIntegration
	entered chan struct{}
	release chan struct{}

	mu   sync.Mutex
	last string
}

func (g *gatedVLAN) ApplyProvisioningFlows(ctx context.Context, portID string, mac net.HardwareAddr) error {
	close(g.entered)
	<-g.release
	g.mu.Lock()
	g.last = "provisioning"
	g.mu.Unlock()
	return nil
}

func (g *gatedVLAN) ApplyQuarantineFlows(ctx context.Context, portID string, mac net.HardwareAddr) error {
	g.mu.Lock()
	g.last = "quarantine"
	g.mu.Unlock()
	return nil
}

// TestService_ConcurrentBootAndQuarantineKeepVLANWithState runs the
// interleaving where a booting update pauses in flow application while a
// quarantine runs: the recorded state, the recorded CurrentVLAN and the
// flows the switch holds last must all agree once both calls return.
func TestService_ConcurrentBootAndQuarantineKeepVLANWithState(t *testing.T) {
	cfg := createTestConfig()
	vi := &gatedVLAN{
		VLANIntegration: NewNoopVLANIntegration(testNetPlan),
		entered:         make(chan struct{}),
		release:         make(chan struct{}),
	}
	svc := &service{
		logger:       logging.DefaultLogger(),
		stateManager: NewStateManager(),
		vlanManager:  vi,
		config:       cfg,
	}
	svc.initialized.Store(true)
	ctx := context.Background()

	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)
	require.Equal(t, StateDiscovered, device.State)

	bootErr := make(chan error, 1)
	go func() { bootErr <- svc.UpdateDeviceState(ctx, device.ID, StateBooting, "pxe boot") }()
	<-vi.entered

	quarantineErr := make(chan error, 1)
	go func() { quarantineErr <- svc.QuarantineDevice(ctx, device.ID, "operator") }()
	// The quarantine either finishes while the boot is paused (the defect)
	// or waits for it; give it the chance to finish first.
	select {
	case err := <-quarantineErr:
		quarantineErr <- err
	case <-time.After(200 * time.Millisecond):
	}
	close(vi.release)
	require.NoError(t, <-bootErr, "the boot transition succeeds")
	require.NoError(t, <-quarantineErr, "the quarantine succeeds after the boot")

	got, err := svc.GetDevice(ctx, device.ID)
	require.NoError(t, err)
	require.Equal(t, StateQuarantined, got.State, "the quarantine lands after the boot")
	wantVLAN, ok := svc.vlanForState(StateQuarantined)
	require.True(t, ok)
	require.Equal(t, wantVLAN, got.CurrentVLAN, "CurrentVLAN is the quarantine VLAN")

	vi.mu.Lock()
	last := vi.last
	vi.mu.Unlock()
	require.Equal(t, "quarantine", last, "the switch holds the quarantine flows")
}

// TestStateManager_TransitionWithCommitsOnlyWithTheState checks the apply
// function's fields are not committed when the transition is refused.
func TestStateManager_TransitionWithCommitsOnlyWithTheState(t *testing.T) {
	svc, _ := initializeTestService(t)
	sm := svc.(*service).stateManager
	device, err := svc.RegisterDevice(context.Background(), "00:11:22:33:44:66", "port-2")
	require.NoError(t, err)
	before := device.CurrentVLAN
	vlan := uint16(4000)

	err = sm.transitionWithVLAN(device.ID, StateEnrolled, "skip ahead", &vlan)
	require.Error(t, err)
	got, err := sm.Get(device.ID)
	require.NoError(t, err)
	require.Equal(t, before, got.CurrentVLAN)

	require.NoError(t, sm.transitionWithVLAN(device.ID, StateBooting, "boot", &vlan))
	got, err = sm.Get(device.ID)
	require.NoError(t, err)
	require.Equal(t, StateBooting, got.State)
	require.Equal(t, uint16(4000), got.CurrentVLAN)
}
