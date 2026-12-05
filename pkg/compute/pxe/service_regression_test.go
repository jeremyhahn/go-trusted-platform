package pxe

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// registerGatedVLAN pauses ApplyQuarantineFlows (the registration's flow
// step, taken under the device lock) until release is closed.
type registerGatedVLAN struct {
	VLANIntegration
	entered chan struct{}
	release chan struct{}
	gated   bool
}

func (g *registerGatedVLAN) ApplyQuarantineFlows(ctx context.Context, portID string, mac net.HardwareAddr) error {
	if !g.gated {
		g.gated = true
		close(g.entered)
		<-g.release
	}
	return nil
}

// Register/remove churn must not leak lock entries: the last holder of a
// device's lock deletes it.
func TestService_LockMapEmptyAfterRegisterRemoveChurn(t *testing.T) {
	svc, _ := initializeTestService(t)
	s := svc.(*service)
	ctx := context.Background()

	for i := 0; i < 50; i++ {
		mac := fmt.Sprintf("02:00:00:00:%02x:%02x", i/256, i%256)
		device, err := svc.RegisterDevice(ctx, mac, "port-1")
		require.NoError(t, err)
		require.NoError(t, svc.RemoveDevice(ctx, device.ID))
		// A refused second remove also releases its lock.
		require.Error(t, svc.RemoveDevice(ctx, device.ID))
	}
	require.Zero(t, s.deviceOps.len(), "no lock entry outlives its callers")
}

// A remove issued while the first registration is still applying its
// quarantine flows waits for it and removes the device it published; the
// MAC then registers again.
func TestService_RemoveAndReRegisterWhileRegistrationPending(t *testing.T) {
	vi := &registerGatedVLAN{
		VLANIntegration: NewNoopVLANIntegration(testNetPlan),
		entered:         make(chan struct{}),
		release:         make(chan struct{}),
	}
	s := &service{
		logger:       logging.DefaultLogger(),
		stateManager: NewStateManager(),
		vlanManager:  vi,
		config:       createTestConfig(),
	}
	s.initialized.Store(true)
	ctx := context.Background()
	const macStr = "00:11:22:33:44:77"
	mac, err := net.ParseMAC(macStr)
	require.NoError(t, err)
	id := generateDeviceID(mac)

	regErr := make(chan error, 1)
	go func() {
		_, err := s.RegisterDevice(ctx, macStr, "port-1")
		regErr <- err
	}()
	<-vi.entered

	removeErr := make(chan error, 1)
	go func() { removeErr <- s.RemoveDevice(ctx, id) }()
	select {
	case err := <-removeErr:
		t.Fatalf("remove finished while the registration held the device lock: %v", err)
	case <-time.After(100 * time.Millisecond):
	}

	close(vi.release)
	require.NoError(t, <-regErr)
	require.NoError(t, <-removeErr, "remove waits for the registration and removes its device")

	_, err = s.GetDevice(ctx, id)
	require.Error(t, err)

	again, err := s.RegisterDevice(ctx, macStr, "port-1")
	require.NoError(t, err)
	require.Equal(t, id, again.ID)
	require.Equal(t, StateDiscovered, again.State)
	require.Zero(t, s.deviceOps.len())
}

type editingEventHandler struct {
	got chan *ProvisioningEvent
}

func (h *editingEventHandler) OnEvent(ctx context.Context, event *ProvisioningEvent) {
	event.ToState = StateFailed
	event.Error = "edited by handler"
	if event.Details == nil {
		event.Details = map[string]string{}
	}
	event.Details["edited"] = "yes"
	h.got <- event
}

// A handler edits only its own copy of an event: the device's stored
// history is unchanged.
func TestService_HandlerEditingEventCopyLeavesStoredEvents(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()
	h := &editingEventHandler{got: make(chan *ProvisioningEvent, 4)}
	svc.RegisterEventHandler(h)

	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:88", "port-1")
	require.NoError(t, err)
	require.NoError(t, svc.UpdateDeviceState(ctx, device.ID, StateBooting, "pxe boot"))

	select {
	case <-h.got:
	case <-time.After(5 * time.Second):
		t.Fatal("handler not called")
	}

	events, err := svc.GetEvents(ctx, device.ID)
	require.NoError(t, err)
	require.NotEmpty(t, events)
	last := events[len(events)-1]
	require.Equal(t, StateBooting, last.ToState)
	require.Empty(t, last.Error)
	require.NotContains(t, last.Details, "edited")
}

// Adjacent List pages of an unchanged inventory cover every device once.
func TestService_ListAdjacentPagesCoverEveryDeviceOnce(t *testing.T) {
	svc, _ := initializeTestService(t)
	s := svc.(*service)
	ctx := context.Background()

	const total = 23
	want := map[string]bool{}
	for i := 0; i < total; i++ {
		d, err := svc.RegisterDevice(ctx, fmt.Sprintf("02:00:00:01:00:%02x", i), fmt.Sprintf("port-%d", i))
		require.NoError(t, err)
		want[d.ID] = true
	}

	seen := map[string]int{}
	const pageSize = 5
	for offset := 0; offset < total+pageSize; offset += pageSize {
		page := s.stateManager.List(&DeviceFilter{Offset: offset, Limit: pageSize})
		require.LessOrEqual(t, len(page), pageSize)
		for _, d := range page {
			seen[d.ID]++
		}
	}
	require.Len(t, seen, total)
	for id, n := range seen {
		require.True(t, want[id], id)
		require.Equal(t, 1, n, "device %s on %d pages", id, n)
	}
}
