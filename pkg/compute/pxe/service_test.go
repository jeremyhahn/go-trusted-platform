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

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testEventHandler implements EventHandler for testing
type testEventHandler struct {
	events []*ProvisioningEvent
	mu     sync.Mutex

	// delivered signals each event so a test can wait for the dispatch
	// goroutine instead of sleeping (#262).
	delivered *eventSignal
}

func (h *testEventHandler) OnEvent(ctx context.Context, event *ProvisioningEvent) {
	h.mu.Lock()
	h.events = append(h.events, event)
	sig := h.delivered
	h.mu.Unlock()

	if sig != nil {
		sig.fire()
	}
}

func (h *testEventHandler) getEvents() []*ProvisioningEvent {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.events
}

// createTestConfig creates a valid test configuration
func createTestConfig() *ServiceConfig {
	cfg := testServiceConfig()
	cfg.BridgeName = "br-test"
	// IPXEConfig is set but we won't use the real iPXE server in tests
	return cfg
}

// initializeTestService creates and initializes a test service with
// direct manipulation to avoid network operations
func initializeTestService(t *testing.T) (Service, *ServiceConfig) {
	t.Helper()
	cfg := createTestConfig()

	logger := logging.DefaultLogger()
	stateManager := NewStateManager()

	// Create the service with components injected
	svc := &service{
		logger:       logger,
		stateManager: stateManager,
		vlanManager:  NewNoopVLANIntegration(testNetPlan),
		config:       cfg,
	}
	svc.initialized.Store(true)

	return svc, cfg
}

func TestNewService_DefaultOptions(t *testing.T) {
	svc := NewService()

	assert.NotNil(t, svc)
	assert.False(t, svc.IsRunning())
}

func TestNewService_WithLogger(t *testing.T) {
	logger := logging.DefaultLogger()
	svc := NewService(WithLogger(logger))

	assert.NotNil(t, svc)
}

func TestNewService_WithStateManager(t *testing.T) {
	sm := NewStateManager()
	svc := NewService(WithStateManager(sm))

	assert.NotNil(t, svc)
}

func TestNewService_WithVLANIntegration(t *testing.T) {
	vi := NewNoopVLANIntegration(testNetPlan)
	svc := NewService(WithVLANIntegration(vi))

	assert.NotNil(t, svc)
}

func TestNewService_WithAllOptions(t *testing.T) {
	logger := logging.DefaultLogger()
	sm := NewStateManager()
	vi := NewNoopVLANIntegration(testNetPlan)

	svc := NewService(
		WithLogger(logger),
		WithStateManager(sm),
		WithVLANIntegration(vi),
	)
	assert.NotNil(t, svc)
	assert.False(t, svc.IsRunning())
}

func TestNewService_WithIPXEServer(t *testing.T) {
	// Test the WithIPXEServer option
	svc := NewService(
		WithIPXEServer(nil), // nil is acceptable for the option
	)
	assert.NotNil(t, svc)
}

func TestService_Initialize_NilConfig(t *testing.T) {
	svc := NewService()
	ctx := context.Background()

	err := svc.Initialize(ctx, nil)
	assert.Error(t, err)

	var configErr ErrInvalidConfiguration
	assert.True(t, errors.As(err, &configErr))
}

func TestService_Initialize_InvalidConfig(t *testing.T) {
	svc := NewService()
	ctx := context.Background()

	cfg := testServiceConfig()
	cfg.BridgeName = "" // Invalid - required

	err := svc.Initialize(ctx, cfg)
	assert.Error(t, err)

	var configErr ErrInvalidConfiguration
	assert.True(t, errors.As(err, &configErr))
}

func TestService_Initialize_AlreadyInitialized(t *testing.T) {
	svc, cfg := initializeTestService(t)
	ctx := context.Background()

	err := svc.Initialize(ctx, cfg)
	assert.Error(t, err)

	var runningErr ErrServiceAlreadyRunning
	assert.True(t, errors.As(err, &runningErr))
}

func TestService_Start_NotInitialized(t *testing.T) {
	svc := NewService()
	ctx := context.Background()

	err := svc.Start(ctx)
	assert.Error(t, err)

	var notInitErr ErrServiceNotInitialized
	assert.True(t, errors.As(err, &notInitErr))
}

func TestService_Start_AlreadyRunning(t *testing.T) {
	cfg := createTestConfig()
	logger := logging.DefaultLogger()
	stateManager := NewStateManager()

	svc := &service{
		logger:       logger,
		stateManager: stateManager,
		vlanManager:  NewNoopVLANIntegration(testNetPlan),
		config:       cfg,
	}
	svc.initialized.Store(true)
	svc.running.Store(true)

	ctx := context.Background()
	err := svc.Start(ctx)
	assert.Error(t, err)

	var runningErr ErrServiceAlreadyRunning
	assert.True(t, errors.As(err, &runningErr))
}

func TestService_Stop_NotRunning(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	err := svc.Stop(ctx)
	assert.Error(t, err)

	var notRunningErr ErrServiceNotRunning
	assert.True(t, errors.As(err, &notRunningErr))
}

func TestService_IsRunning(t *testing.T) {
	svc := NewService()

	assert.False(t, svc.IsRunning())
}

func TestService_RegisterDevice_NotInitialized(t *testing.T) {
	svc := NewService()
	ctx := context.Background()

	_, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	assert.Error(t, err)

	var notInitErr ErrServiceNotInitialized
	assert.True(t, errors.As(err, &notInitErr))
}

func TestService_RegisterDevice_Valid(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	assert.NoError(t, err)
	assert.NotNil(t, device)
	assert.Equal(t, StateDiscovered, device.State)
	assert.Equal(t, "port-1", device.PortID)
	assert.NotEmpty(t, device.ID)
}

func TestService_RegisterDevice_InvalidMAC(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	_, err := svc.RegisterDevice(ctx, "invalid-mac", "port-1")
	assert.Error(t, err)

	var macErr ErrInvalidMACAddress
	assert.True(t, errors.As(err, &macErr))
}

func TestService_RegisterDevice_Duplicate(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	_, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)

	_, err = svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-2")
	assert.Error(t, err)

	var existsErr ErrDeviceAlreadyExists
	assert.True(t, errors.As(err, &existsErr))
}

// A registration whose quarantine flows the network never applied is
// refused and not stored: the device must not be reported as isolated.
func TestService_RegisterDevice_QuarantineFailureRefusesRegistration(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	impl, ok := svc.(*service)
	require.True(t, ok)
	vi := NewNoopVLANIntegration(testNetPlan)
	require.NoError(t, vi.Close())
	impl.vlanManager = vi

	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	var vlanErr ErrVLANTransitionFailed
	require.True(t, errors.As(err, &vlanErr), "err = %v, want ErrVLANTransitionFailed", err)
	assert.Nil(t, device)

	_, err = svc.GetDeviceByMAC(ctx, "00:11:22:33:44:55")
	var notFound ErrDeviceNotFound
	assert.True(t, errors.As(err, &notFound), "err = %v, want ErrDeviceNotFound", err)
}

func TestService_GetDevice_NotInitialized(t *testing.T) {
	svc := NewService()
	ctx := context.Background()

	_, err := svc.GetDevice(ctx, "device-123")
	assert.Error(t, err)

	var notInitErr ErrServiceNotInitialized
	assert.True(t, errors.As(err, &notInitErr))
}

func TestService_GetDevice_Valid(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	registered, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)

	retrieved, err := svc.GetDevice(ctx, registered.ID)
	assert.NoError(t, err)
	assert.Equal(t, registered.ID, retrieved.ID)
}

func TestService_GetDevice_NotFound(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	_, err := svc.GetDevice(ctx, "nonexistent")
	assert.Error(t, err)

	var notFoundErr ErrDeviceNotFound
	assert.True(t, errors.As(err, &notFoundErr))
}

func TestService_GetDeviceByMAC_NotInitialized(t *testing.T) {
	svc := NewService()
	ctx := context.Background()

	_, err := svc.GetDeviceByMAC(ctx, "00:11:22:33:44:55")
	assert.Error(t, err)

	var notInitErr ErrServiceNotInitialized
	assert.True(t, errors.As(err, &notInitErr))
}

func TestService_GetDeviceByMAC_Valid(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	_, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)

	retrieved, err := svc.GetDeviceByMAC(ctx, "00:11:22:33:44:55")
	assert.NoError(t, err)
	assert.Equal(t, "00:11:22:33:44:55", retrieved.MACAddress.String())
}

func TestService_GetDeviceByMAC_InvalidMAC(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	_, err := svc.GetDeviceByMAC(ctx, "invalid-mac")
	assert.Error(t, err)

	var macErr ErrInvalidMACAddress
	assert.True(t, errors.As(err, &macErr))
}

func TestService_GetDeviceByMAC_NotFound(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	_, err := svc.GetDeviceByMAC(ctx, "00:11:22:33:44:55")
	assert.Error(t, err)

	var notFoundErr ErrDeviceNotFound
	assert.True(t, errors.As(err, &notFoundErr))
}

func TestService_ListDevices_NotInitialized(t *testing.T) {
	svc := NewService()
	ctx := context.Background()

	_, err := svc.ListDevices(ctx, nil)
	assert.Error(t, err)

	var notInitErr ErrServiceNotInitialized
	assert.True(t, errors.As(err, &notInitErr))
}

func TestService_ListDevices_Valid(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	_, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)
	_, err = svc.RegisterDevice(ctx, "00:11:22:33:44:66", "port-2")
	require.NoError(t, err)

	devices, err := svc.ListDevices(ctx, nil)
	assert.NoError(t, err)
	assert.Len(t, devices, 2)
}

func TestService_ListDevices_WithFilter(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	_, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)

	devices, err := svc.ListDevices(ctx, &DeviceFilter{State: StateDiscovered})
	assert.NoError(t, err)
	assert.Len(t, devices, 1)

	devices, err = svc.ListDevices(ctx, &DeviceFilter{State: StateBooting})
	assert.NoError(t, err)
	assert.Len(t, devices, 0)
}

func TestService_RemoveDevice_NotInitialized(t *testing.T) {
	svc := NewService()
	ctx := context.Background()

	err := svc.RemoveDevice(ctx, "device-123")
	assert.Error(t, err)

	var notInitErr ErrServiceNotInitialized
	assert.True(t, errors.As(err, &notInitErr))
}

func TestService_RemoveDevice_Valid(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)

	err = svc.RemoveDevice(ctx, device.ID)
	assert.NoError(t, err)

	_, err = svc.GetDevice(ctx, device.ID)
	assert.Error(t, err)
}

func TestService_RemoveDevice_NotFound(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	err := svc.RemoveDevice(ctx, "nonexistent")
	assert.Error(t, err)

	var notFoundErr ErrDeviceNotFound
	assert.True(t, errors.As(err, &notFoundErr))
}

func TestService_UpdateDeviceState_NotInitialized(t *testing.T) {
	svc := NewService()
	ctx := context.Background()

	err := svc.UpdateDeviceState(ctx, "device-123", StateBooting, "test")
	assert.Error(t, err)

	var notInitErr ErrServiceNotInitialized
	assert.True(t, errors.As(err, &notInitErr))
}

func TestService_UpdateDeviceState_Valid(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)

	err = svc.UpdateDeviceState(ctx, device.ID, StateBooting, "test transition")
	assert.NoError(t, err)

	retrieved, err := svc.GetDevice(ctx, device.ID)
	assert.NoError(t, err)
	assert.Equal(t, StateBooting, retrieved.State)
}

// A state whose VLAN policy cannot be applied must not be recorded: the
// device keeps its old state and the caller gets ErrVLANTransitionFailed.
func TestService_UpdateDeviceState_VLANFailureRefusesTransition(t *testing.T) {
	iface, _ := initializeTestService(t)
	svc, ok := iface.(*service)
	require.True(t, ok)
	ctx := context.Background()

	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)

	vlans := NewNoopVLANIntegration(testNetPlan)
	require.NoError(t, vlans.Close())
	svc.vlanManager = vlans

	err = svc.UpdateDeviceState(ctx, device.ID, StateQuarantined, "test")
	var vlanErr ErrVLANTransitionFailed
	assert.True(t, errors.As(err, &vlanErr), "err = %v, want ErrVLANTransitionFailed", err)

	retrieved, err := svc.GetDevice(ctx, device.ID)
	require.NoError(t, err)
	assert.Equal(t, StateDiscovered, retrieved.State)
}

// A state change that moves the port into the provisioning or quarantine
// flows must record that VLAN, so get and list --vlan report where the
// device really is.
func TestService_UpdateDeviceState_RecordsCurrentVLAN(t *testing.T) {
	iface, _ := initializeTestService(t)
	svc, ok := iface.(*service)
	require.True(t, ok)
	svc.vlanManager = NewNoopVLANIntegration(testNetPlan)
	ctx := context.Background()

	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)
	require.Equal(t, testQuarantineVLAN, device.CurrentVLAN)

	require.NoError(t, svc.UpdateDeviceState(ctx, device.ID, StateBooting, "test"))
	got, err := svc.GetDevice(ctx, device.ID)
	require.NoError(t, err)
	assert.Equal(t, testProvisioningVLAN, got.CurrentVLAN)

	devices, err := svc.ListDevices(ctx, &DeviceFilter{VLAN: testProvisioningVLAN})
	require.NoError(t, err)
	require.Len(t, devices, 1)
	assert.Equal(t, device.ID, devices[0].ID)

	require.NoError(t, svc.UpdateDeviceState(ctx, device.ID, StateQuarantined, "test"))
	got, err = svc.GetDevice(ctx, device.ID)
	require.NoError(t, err)
	assert.Equal(t, testQuarantineVLAN, got.CurrentVLAN)

	devices, err = svc.ListDevices(ctx, &DeviceFilter{VLAN: testProvisioningVLAN})
	require.NoError(t, err)
	assert.Len(t, devices, 0)
}

func TestService_UpdateDeviceState_InvalidState(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)

	err = svc.UpdateDeviceState(ctx, device.ID, ProvisioningState("invalid"), "test")
	assert.Error(t, err)

	var invalidErr ErrInvalidState
	assert.True(t, errors.As(err, &invalidErr))
}

func TestService_UpdateDeviceState_InvalidTransition(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)

	// Try to skip from discovered to authorized
	err = svc.UpdateDeviceState(ctx, device.ID, StateAuthorized, "test")
	assert.Error(t, err)

	var transitionErr ErrInvalidStateTransition
	assert.True(t, errors.As(err, &transitionErr))
}

// Authorized needs a target VLAN and the authorized flows, which only
// AuthorizeDevice applies: UpdateDeviceState must not record it.
func TestService_UpdateDeviceState_AuthorizedNeedsAuthorizeDevice(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)
	advanceToAuthorizing(t, svc, device.ID)

	err = svc.UpdateDeviceState(ctx, device.ID, StateAuthorized, "test")
	var transitionErr ErrInvalidStateTransition
	require.True(t, errors.As(err, &transitionErr), "err = %v, want ErrInvalidStateTransition", err)

	got, err := svc.GetDevice(ctx, device.ID)
	require.NoError(t, err)
	assert.Equal(t, StateAuthorizing, got.State)
	assert.Equal(t, uint16(0), got.TargetVLAN)

	require.NoError(t, svc.AuthorizeDevice(ctx, device.ID, testControlPlaneVLAN))
	got, err = svc.GetDevice(ctx, device.ID)
	require.NoError(t, err)
	assert.Equal(t, StateAuthorized, got.State)
}

// moveTo takes a device to state through the call that owns it: enrolled is
// reached only through SetDeviceEnrolled, every other forward state through
// UpdateDeviceState.
func moveTo(ctx context.Context, svc Service, deviceID string, state ProvisioningState, reason string) error {
	if state == StateEnrolled {
		return svc.SetDeviceEnrolled(ctx, deviceID, "serial-123")
	}
	return svc.UpdateDeviceState(ctx, deviceID, state, reason)
}

// advanceToAuthorizing walks a discovered device to authorizing.
func advanceToAuthorizing(t *testing.T, svc Service, deviceID string) {
	t.Helper()
	ctx := context.Background()
	for _, s := range []ProvisioningState{
		StateBooting, StateInstalling, StateInstallComplete,
		StateEnrolling, StateEnrolled, StateAuthorizing,
	} {
		require.NoError(t, moveTo(ctx, svc, deviceID, s, "test"), "to %s", s)
	}
}

// Codex r12: enrolled and discovered are reserved for SetDeviceEnrolled and
// RetryDevice; UpdateDeviceState refuses both and leaves the device as it was.
func TestService_UpdateDeviceState_RefusesReservedStates(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)
	for _, s := range []ProvisioningState{StateBooting, StateInstalling, StateInstallComplete, StateEnrolling} {
		require.NoError(t, svc.UpdateDeviceState(ctx, device.ID, s, "test"))
	}

	var transitionErr ErrInvalidStateTransition
	err = svc.UpdateDeviceState(ctx, device.ID, StateEnrolled, "test")
	require.True(t, errors.As(err, &transitionErr), "enrolled: err = %v", err)

	require.NoError(t, svc.UpdateDeviceState(ctx, device.ID, StateFailed, "test"))
	err = svc.UpdateDeviceState(ctx, device.ID, StateDiscovered, "test")
	require.True(t, errors.As(err, &transitionErr), "discovered: err = %v", err)

	got, err := svc.GetDevice(ctx, device.ID)
	require.NoError(t, err)
	assert.Equal(t, StateFailed, got.State)
	assert.Equal(t, 0, got.RetryCount)

	require.NoError(t, svc.RetryDevice(ctx, device.ID))
	got, err = svc.GetDevice(ctx, device.ID)
	require.NoError(t, err)
	assert.Equal(t, StateDiscovered, got.State)
}

func TestService_UpdateDeviceState_NotFound(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	err := svc.UpdateDeviceState(ctx, "nonexistent", StateBooting, "test")
	assert.Error(t, err)

	var notFoundErr ErrDeviceNotFound
	assert.True(t, errors.As(err, &notFoundErr))
}

func TestService_SetDeviceEnrolled_NotInitialized(t *testing.T) {
	svc := NewService()
	ctx := context.Background()

	err := svc.SetDeviceEnrolled(ctx, "device-123", "serial-123")
	assert.Error(t, err)

	var notInitErr ErrServiceNotInitialized
	assert.True(t, errors.As(err, &notInitErr))
}

func TestService_SetDeviceEnrolled_Valid(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)

	// Progress device to enrolling state
	err = svc.UpdateDeviceState(ctx, device.ID, StateBooting, "booting")
	require.NoError(t, err)
	err = svc.UpdateDeviceState(ctx, device.ID, StateInstalling, "installing")
	require.NoError(t, err)
	err = svc.UpdateDeviceState(ctx, device.ID, StateInstallComplete, "complete")
	require.NoError(t, err)
	err = svc.UpdateDeviceState(ctx, device.ID, StateEnrolling, "enrolling")
	require.NoError(t, err)

	err = svc.SetDeviceEnrolled(ctx, device.ID, "serial-123")
	assert.NoError(t, err)

	retrieved, err := svc.GetDevice(ctx, device.ID)
	assert.NoError(t, err)
	assert.Equal(t, StateEnrolled, retrieved.State)
	assert.Equal(t, "serial-123", retrieved.CertificateSerial)
}

func TestService_SetDeviceEnrolled_InvalidTransition(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)

	// Device is in discovered state, cannot go to enrolled
	err = svc.SetDeviceEnrolled(ctx, device.ID, "serial-123")
	assert.Error(t, err)

	var transitionErr ErrInvalidStateTransition
	assert.True(t, errors.As(err, &transitionErr))
}

func TestService_AuthorizeDevice_NotInitialized(t *testing.T) {
	svc := NewService()
	ctx := context.Background()

	err := svc.AuthorizeDevice(ctx, "device-123", 100)
	assert.Error(t, err)

	var notInitErr ErrServiceNotInitialized
	assert.True(t, errors.As(err, &notInitErr))
}

func TestService_AuthorizeDevice_InvalidVLAN(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)

	err = svc.AuthorizeDevice(ctx, device.ID, 0)
	assert.Error(t, err)

	var vlanErr ErrVLANTransitionFailed
	assert.True(t, errors.As(err, &vlanErr))
}

func TestService_AuthorizeDevice_InvalidVLANRange(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)

	err = svc.AuthorizeDevice(ctx, device.ID, 4095)
	assert.Error(t, err)

	var vlanErr ErrVLANTransitionFailed
	assert.True(t, errors.As(err, &vlanErr))
}

func TestService_AuthorizeDevice_InvalidTransition(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)

	// Device is in discovered state, cannot go to authorized
	err = svc.AuthorizeDevice(ctx, device.ID, testControlPlaneVLAN)
	assert.Error(t, err)

	var transitionErr ErrInvalidStateTransition
	assert.True(t, errors.As(err, &transitionErr))
}

func TestService_AuthorizeDevice_Valid(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)

	// Progress device to authorizing state
	err = svc.UpdateDeviceState(ctx, device.ID, StateBooting, "booting")
	require.NoError(t, err)
	err = svc.UpdateDeviceState(ctx, device.ID, StateInstalling, "installing")
	require.NoError(t, err)
	err = svc.UpdateDeviceState(ctx, device.ID, StateInstallComplete, "complete")
	require.NoError(t, err)
	err = svc.UpdateDeviceState(ctx, device.ID, StateEnrolling, "enrolling")
	require.NoError(t, err)
	err = svc.SetDeviceEnrolled(ctx, device.ID, "serial-123")
	require.NoError(t, err)
	err = svc.UpdateDeviceState(ctx, device.ID, StateAuthorizing, "authorizing")
	require.NoError(t, err)

	err = svc.AuthorizeDevice(ctx, device.ID, testControlPlaneVLAN)
	assert.NoError(t, err)

	retrieved, err := svc.GetDevice(ctx, device.ID)
	assert.NoError(t, err)
	assert.Equal(t, StateAuthorized, retrieved.State)
}

func TestService_QuarantineDevice_NotInitialized(t *testing.T) {
	svc := NewService()
	ctx := context.Background()

	err := svc.QuarantineDevice(ctx, "device-123", "security violation")
	assert.Error(t, err)

	var notInitErr ErrServiceNotInitialized
	assert.True(t, errors.As(err, &notInitErr))
}

func TestService_QuarantineDevice_Valid(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)

	err = svc.QuarantineDevice(ctx, device.ID, "security violation")
	assert.NoError(t, err)

	retrieved, err := svc.GetDevice(ctx, device.ID)
	assert.NoError(t, err)
	assert.Equal(t, StateQuarantined, retrieved.State)
}

func TestService_QuarantineDevice_NotFound(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	err := svc.QuarantineDevice(ctx, "nonexistent", "test")
	assert.Error(t, err)

	var notFoundErr ErrDeviceNotFound
	assert.True(t, errors.As(err, &notFoundErr))
}

func TestService_RetryDevice_NotInitialized(t *testing.T) {
	svc := NewService()
	ctx := context.Background()

	err := svc.RetryDevice(ctx, "device-123")
	assert.Error(t, err)

	var notInitErr ErrServiceNotInitialized
	assert.True(t, errors.As(err, &notInitErr))
}

func TestService_RetryDevice_Valid(t *testing.T) {
	svc, cfg := initializeTestService(t)
	ctx := context.Background()

	// Set max retries for this test
	cfg.MaxRetries = DefaultMaxRetries

	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)

	// Put device in failed state
	err = svc.UpdateDeviceState(ctx, device.ID, StateFailed, "test failure")
	require.NoError(t, err)

	err = svc.RetryDevice(ctx, device.ID)
	assert.NoError(t, err)

	retrieved, err := svc.GetDevice(ctx, device.ID)
	assert.NoError(t, err)
	assert.Equal(t, StateDiscovered, retrieved.State)
	assert.Equal(t, 1, retrieved.RetryCount)
}

func TestService_RetryDevice_MaxRetriesExceeded(t *testing.T) {
	cfg := createTestConfig()
	cfg.MaxRetries = 2
	ctx := context.Background()

	logger := logging.DefaultLogger()
	stateManager := NewStateManager()
	svc := &service{
		logger:       logger,
		stateManager: stateManager,
		vlanManager:  NewNoopVLANIntegration(testNetPlan),
		config:       cfg,
	}
	svc.initialized.Store(true)

	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)

	// Put device in failed state and retry multiple times
	for i := 0; i < cfg.MaxRetries; i++ {
		err = svc.UpdateDeviceState(ctx, device.ID, StateFailed, "test failure")
		require.NoError(t, err)
		err = svc.RetryDevice(ctx, device.ID)
		require.NoError(t, err)
	}

	// One more failure
	err = svc.UpdateDeviceState(ctx, device.ID, StateFailed, "test failure")
	require.NoError(t, err)

	// This should fail - max retries exceeded
	err = svc.RetryDevice(ctx, device.ID)
	assert.Error(t, err)

	var maxRetriesErr ErrMaxRetriesExceeded
	assert.True(t, errors.As(err, &maxRetriesErr))
}

func TestService_RetryDevice_InvalidTransition(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)

	// Device is in discovered state, cannot retry
	err = svc.RetryDevice(ctx, device.ID)
	assert.Error(t, err)

	var transitionErr ErrInvalidStateTransition
	assert.True(t, errors.As(err, &transitionErr))
}

func TestService_GetEvents_NotInitialized(t *testing.T) {
	svc := NewService()
	ctx := context.Background()

	_, err := svc.GetEvents(ctx, "device-123")
	assert.Error(t, err)

	var notInitErr ErrServiceNotInitialized
	assert.True(t, errors.As(err, &notInitErr))
}

func TestService_GetEvents_Valid(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)

	events, err := svc.GetEvents(ctx, device.ID)
	assert.NoError(t, err)
	assert.NotEmpty(t, events) // Should have at least the registration event
}

// TestService_GetEvents_AfterQuarantineShowsTheTransition checks that
// quarantine is recorded in the device's events, after the discovery event.
func TestService_GetEvents_AfterQuarantineShowsTheTransition(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)

	require.NoError(t, svc.QuarantineDevice(ctx, device.ID, "security violation"))

	events, err := svc.GetEvents(ctx, device.ID)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(events), 2)
	last := events[len(events)-1]
	require.NotNil(t, last)
	assert.Equal(t, StateQuarantined, last.ToState)
	assert.Equal(t, "security violation", last.Details["reason"])
}

func TestService_GetEvents_NotFound(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	_, err := svc.GetEvents(ctx, "nonexistent")
	assert.Error(t, err)

	var notFoundErr ErrDeviceNotFound
	assert.True(t, errors.As(err, &notFoundErr))
}

func TestService_RegisterEventHandler(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()
	handler := &testEventHandler{delivered: newEventSignal()}

	svc.RegisterEventHandler(handler)

	// Trigger an event by registering a device and transitioning state
	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)

	err = svc.UpdateDeviceState(ctx, device.ID, StateBooting, "test")
	require.NoError(t, err)

	// Wait for the dispatch goroutine, not for 100ms (#262).
	handler.delivered.await(t, 1)

	// Verify handler received the event
	events := handler.getEvents()
	assert.NotEmpty(t, events)
}

func TestService_Status(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	// Check status of initialized but not running service
	status := svc.Status()
	assert.False(t, status.Running)
	assert.Equal(t, testQuarantineVLAN, status.QuarantineVLAN)
	assert.Equal(t, testProvisioningVLAN, status.ProvisioningVLAN)

	// Register some devices
	_, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)
	_, err = svc.RegisterDevice(ctx, "00:11:22:33:44:66", "port-2")
	require.NoError(t, err)

	status = svc.Status()
	assert.Equal(t, 2, status.DeviceCount)
}

func TestService_Status_NotInitialized(t *testing.T) {
	svc := NewService()

	status := svc.Status()
	assert.False(t, status.Running)
	assert.Equal(t, uint16(0), status.QuarantineVLAN)
	assert.Equal(t, uint16(0), status.ProvisioningVLAN)
	assert.Equal(t, 0, status.DeviceCount)
}

func TestService_Status_WithRunningService(t *testing.T) {
	cfg := createTestConfig()
	logger := logging.DefaultLogger()
	stateManager := NewStateManager()

	svc := &service{
		logger:       logger,
		stateManager: stateManager,
		vlanManager:  NewNoopVLANIntegration(testNetPlan),
		config:       cfg,
		startTime:    time.Now(),
	}
	svc.initialized.Store(true)
	svc.running.Store(true)

	status := svc.Status()
	assert.True(t, status.Running)
	assert.False(t, status.StartTime.IsZero())
}

func TestService_Status_WithNilIPXEConfig(t *testing.T) {
	cfg := createTestConfig()
	cfg.IPXEConfig = nil // Test nil IPXEConfig path
	logger := logging.DefaultLogger()
	stateManager := NewStateManager()

	svc := &service{
		logger:       logger,
		stateManager: stateManager,
		vlanManager:  NewNoopVLANIntegration(testNetPlan),
		config:       cfg,
	}
	svc.initialized.Store(true)

	status := svc.Status()
	assert.NotNil(t, status)
	assert.Empty(t, status.IPXEServerAddr)
}

func TestService_Close_NotRunning(t *testing.T) {
	svc, _ := initializeTestService(t)

	err := svc.Close()
	assert.NoError(t, err)
}

func TestGenerateDeviceID(t *testing.T) {
	mac1, _ := net.ParseMAC("00:11:22:33:44:55")
	mac2, _ := net.ParseMAC("00:11:22:33:44:66")

	id1 := generateDeviceID(mac1)
	id2 := generateDeviceID(mac2)

	assert.True(t, len(id1) > 0)
	assert.True(t, len(id2) > 0)
	assert.NotEqual(t, id1, id2)
	assert.True(t, len(id1) > 7)                 // "device-" prefix + hash
	assert.Equal(t, "device-", id1[:7])          // Check prefix
	assert.Equal(t, generateDeviceID(mac1), id1) // Same MAC should produce same ID
}

func TestService_ConcurrentDeviceRegistration(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	var wg sync.WaitGroup
	numDevices := 50

	for i := 0; i < numDevices; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()

			mac := make(net.HardwareAddr, 6)
			mac[0] = 0x00
			mac[1] = 0x11
			mac[2] = 0x22
			mac[3] = 0x33
			mac[4] = byte(idx / 256)
			mac[5] = byte(idx % 256)

			svc.RegisterDevice(ctx, mac.String(), "port-"+string(rune('0'+idx)))
		}(i)
	}

	wg.Wait()

	devices, err := svc.ListDevices(ctx, nil)
	assert.NoError(t, err)
	assert.Equal(t, numDevices, len(devices))
}

func TestService_QuarantineDevice_FromQuarantined(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)

	// First quarantine
	err = svc.QuarantineDevice(ctx, device.ID, "first quarantine")
	require.NoError(t, err)

	// Cannot quarantine an already quarantined device
	err = svc.QuarantineDevice(ctx, device.ID, "second quarantine")
	assert.Error(t, err)

	var transitionErr ErrInvalidStateTransition
	assert.True(t, errors.As(err, &transitionErr))
}

func TestService_AuthorizeDevice_NotFound(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	err := svc.AuthorizeDevice(ctx, "nonexistent", 100)
	assert.Error(t, err)

	var notFoundErr ErrDeviceNotFound
	assert.True(t, errors.As(err, &notFoundErr))
}

func TestService_SetDeviceEnrolled_NotFound(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	err := svc.SetDeviceEnrolled(ctx, "nonexistent", "serial-123")
	assert.Error(t, err)

	var notFoundErr ErrDeviceNotFound
	assert.True(t, errors.As(err, &notFoundErr))
}

func TestService_RetryDevice_NotFound(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	err := svc.RetryDevice(ctx, "nonexistent")
	assert.Error(t, err)

	var notFoundErr ErrDeviceNotFound
	assert.True(t, errors.As(err, &notFoundErr))
}

func TestService_FullProvisioningWorkflow(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	// Register device
	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)
	assert.Equal(t, StateDiscovered, device.State)

	// Progress through full workflow
	transitions := []struct {
		state  ProvisioningState
		reason string
	}{
		{StateBooting, "PXE boot started"},
		{StateInstalling, "OS installation started"},
		{StateInstallComplete, "OS installation completed"},
		{StateEnrolling, "TPM enrollment started"},
	}

	for _, trans := range transitions {
		err = svc.UpdateDeviceState(ctx, device.ID, trans.state, trans.reason)
		require.NoError(t, err)
	}

	// Complete enrollment
	err = svc.SetDeviceEnrolled(ctx, device.ID, "cert-serial-12345")
	require.NoError(t, err)

	device, err = svc.GetDevice(ctx, device.ID)
	require.NoError(t, err)
	assert.Equal(t, StateEnrolled, device.State)
	assert.Equal(t, "cert-serial-12345", device.CertificateSerial)

	// Continue to authorization
	err = svc.UpdateDeviceState(ctx, device.ID, StateAuthorizing, "authorization started")
	require.NoError(t, err)

	err = svc.AuthorizeDevice(ctx, device.ID, testControlPlaneVLAN)
	require.NoError(t, err)

	device, err = svc.GetDevice(ctx, device.ID)
	require.NoError(t, err)
	assert.Equal(t, StateAuthorized, device.State)
	assert.Equal(t, testControlPlaneVLAN, device.TargetVLAN)

	// Verify events were recorded
	events, err := svc.GetEvents(ctx, device.ID)
	require.NoError(t, err)
	assert.True(t, len(events) > 0)
}

func TestService_ListDevices_FilterByMAC(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	_, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)
	_, err = svc.RegisterDevice(ctx, "00:11:22:33:44:66", "port-2")
	require.NoError(t, err)

	devices, err := svc.ListDevices(ctx, &DeviceFilter{MACAddress: "00:11:22:33:44:55"})
	assert.NoError(t, err)
	assert.Len(t, devices, 1)
	assert.Equal(t, "00:11:22:33:44:55", devices[0].MACAddress.String())
}

func TestService_ListDevices_FilterByVLAN(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	// Register devices - they start in quarantine VLAN (testQuarantineVLAN=202)
	_, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)
	_, err = svc.RegisterDevice(ctx, "00:11:22:33:44:66", "port-2")
	require.NoError(t, err)

	devices, err := svc.ListDevices(ctx, &DeviceFilter{VLAN: testQuarantineVLAN})
	assert.NoError(t, err)
	assert.Len(t, devices, 2)

	devices, err = svc.ListDevices(ctx, &DeviceFilter{VLAN: 100})
	assert.NoError(t, err)
	assert.Len(t, devices, 0)
}

// seedUnenforcedDevice publishes a device straight into the state manager of
// a service with no working enforcement (registration itself is refused
// there), so the state-change checks can be exercised.
func seedUnenforcedDevice(t *testing.T, svc *service, state ProvisioningState) *DeviceInfo {
	t.Helper()
	mac, err := net.ParseMAC("00:11:22:33:44:55")
	require.NoError(t, err)
	now := time.Now()
	device := &DeviceInfo{
		ID:             generateDeviceID(mac),
		MACAddress:     mac,
		PortID:         "port-1",
		State:          state,
		CreatedAt:      now,
		UpdatedAt:      now,
		StateChangedAt: now,
		Events:         make([]*ProvisioningEvent, 0),
	}
	require.NoError(t, svc.stateManager.Register(device))
	return device
}

// Codex r17 P1: with no VLAN integration, registration is refused and no
// state of the live workflow (booting included) can be recorded.
func TestService_ApplyVLANForState_NoVLANManager(t *testing.T) {
	cfg := createTestConfig()

	logger := logging.DefaultLogger()
	stateManager := NewStateManager()
	// Note: no vlanManager set
	svc := &service{
		logger:       logger,
		stateManager: stateManager,
		config:       cfg,
	}
	svc.initialized.Store(true)

	ctx := context.Background()

	_, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	var enforceErr ErrNetworkEnforcementRequired
	require.True(t, errors.As(err, &enforceErr), "register: err = %v", err)

	device := seedUnenforcedDevice(t, svc, StateDiscovered)
	err = svc.UpdateDeviceState(ctx, device.ID, StateBooting, "booting")
	require.True(t, errors.As(err, &enforceErr), "booting: err = %v", err)
	got, err := svc.GetDevice(ctx, device.ID)
	require.NoError(t, err)
	assert.Equal(t, StateDiscovered, got.State)
}

func TestService_AuthorizeDevice_NoVLANManager(t *testing.T) {
	cfg := createTestConfig()

	logger := logging.DefaultLogger()
	stateManager := NewStateManager()
	// Note: no vlanManager set
	svc := &service{
		logger:       logger,
		stateManager: stateManager,
		config:       cfg,
	}
	svc.initialized.Store(true)

	ctx := context.Background()

	device := seedUnenforcedDevice(t, svc, StateAuthorizing)

	// Authorized moves the port; with no VLAN integration to enforce it the
	// call is refused and the device stays authorizing.
	err := svc.AuthorizeDevice(ctx, device.ID, testControlPlaneVLAN)
	var enforceErr ErrNetworkEnforcementRequired
	require.True(t, errors.As(err, &enforceErr), "err = %v, want ErrNetworkEnforcementRequired", err)

	got, err := svc.GetDevice(ctx, device.ID)
	require.NoError(t, err)
	assert.Equal(t, StateAuthorizing, got.State)
	assert.Equal(t, uint16(0), got.TargetVLAN)
}

func TestService_QuarantineDevice_NoVLANManager(t *testing.T) {
	cfg := createTestConfig()

	logger := logging.DefaultLogger()
	stateManager := NewStateManager()
	// Note: no vlanManager set
	svc := &service{
		logger:       logger,
		stateManager: stateManager,
		config:       cfg,
	}
	svc.initialized.Store(true)

	ctx := context.Background()

	device := seedUnenforcedDevice(t, svc, StateDiscovered)

	// Codex r12: a quarantine nothing enforces must not report success.
	err := svc.QuarantineDevice(ctx, device.ID, "test quarantine")
	var enforceErr ErrNetworkEnforcementRequired
	require.True(t, errors.As(err, &enforceErr), "err = %v, want ErrNetworkEnforcementRequired", err)

	got, err := svc.GetDevice(ctx, device.ID)
	require.NoError(t, err)
	assert.Equal(t, StateDiscovered, got.State)
}

// Codex r14/r17 P1: neither configuration without a working enforcement
// backend (no VLAN integration, or a wrapper with no flow manager) may
// publish a device, report an isolation the switch never made, or let a
// device progress through booting, installing or enrolling on an
// unrestricted port.
func TestService_NoEnforcementBackend_PublishesNoVLANOrIsolation(t *testing.T) {
	backends := map[string]VLANIntegration{
		"no integration":                 nil,
		"wrapper without a flow manager": NewVLANIntegrationWrapper(),
	}
	for name, vi := range backends {
		t.Run(name, func(t *testing.T) {
			svc := &service{
				logger:       logging.DefaultLogger(),
				stateManager: NewStateManager(),
				config:       createTestConfig(),
				vlanManager:  vi,
			}
			svc.initialized.Store(true)
			ctx := context.Background()

			var enforceErr ErrNetworkEnforcementRequired
			registered, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
			require.True(t, errors.As(err, &enforceErr), "register: err = %v", err)
			assert.Nil(t, registered)
			_, err = svc.GetDeviceByMAC(ctx, "00:11:22:33:44:55")
			require.Error(t, err, "nothing is published")

			device := seedUnenforcedDevice(t, svc, StateDiscovered)
			err = svc.QuarantineDevice(ctx, device.ID, "test quarantine")
			require.True(t, errors.As(err, &enforceErr), "quarantine: err = %v", err)
			for _, state := range []ProvisioningState{StateAuthorized, StateBooting, StateInstalling, StateEnrolling, StateFailed} {
				err = svc.requireEnforcement(device.ID, state)
				require.True(t, errors.As(err, &enforceErr), "%s: err = %v", state, err)
			}

			err = svc.UpdateDeviceState(ctx, device.ID, StateBooting, "pxe boot")
			require.True(t, errors.As(err, &enforceErr), "booting: err = %v", err)
			got, err := svc.GetDevice(ctx, device.ID)
			require.NoError(t, err)
			assert.Equal(t, StateDiscovered, got.State, "the device does not progress")
		})
	}
}

// A wrapper reports enforcement ready only with a flow manager.
func TestVLANIntegrationWrapper_EnforcementReady(t *testing.T) {
	vi := NewVLANIntegrationWrapper()
	checker, ok := vi.(enforcementChecker)
	require.True(t, ok, "the package's wrapper reports its readiness")
	var noFM ErrNoFlowManager
	require.True(t, errors.As(checker.EnforcementReady(), &noFM))
}

// TestVLANIntegrationWrapper_MethodSetUnchanged: an implementation written
// against the exported interface, without the private readiness check,
// still satisfies it, and the service treats it as ready.
func TestVLANIntegrationWrapper_MethodSetUnchanged(t *testing.T) {
	var external VLANIntegrationWrapper = externalVLANIntegration{NewNoopVLANIntegration(testNetPlan)}
	_, hasCheck := external.(enforcementChecker)
	assert.False(t, hasCheck)

	svc, _ := initializeTestService(t)
	impl, ok := svc.(*service)
	require.True(t, ok)
	impl.vlanManager = external
	dev, err := svc.RegisterDevice(context.Background(), "aa:bb:cc:00:00:31", "31")
	require.NoError(t, err)
	assert.NotZero(t, dev.CurrentVLAN, "registered in quarantine")
}

// TestService_RegisterDevice_ClosedVLANControllerRefuses: the production
// wrapper, once closed, reports itself not running; registration is
// refused and nothing is published, rather than a device published with
// no quarantine.
func TestService_RegisterDevice_ClosedVLANControllerRefuses(t *testing.T) {
	svc, _ := initializeTestService(t)
	impl, ok := svc.(*service)
	require.True(t, ok)
	vi := NewVLANIntegrationWrapper()
	require.NoError(t, vi.Close())
	impl.vlanManager = vi

	device, err := svc.RegisterDevice(context.Background(), "00:11:22:33:44:56", "port-2")
	var enfErr ErrNetworkEnforcementRequired
	require.True(t, errors.As(err, &enfErr), "err = %v, want ErrNetworkEnforcementRequired", err)
	var notRunning ErrServiceNotRunning
	assert.True(t, errors.As(err, &notRunning))
	assert.Nil(t, device)
	_, err = svc.GetDeviceByMAC(context.Background(), "00:11:22:33:44:56")
	assert.Error(t, err, "nothing is published")
}

// TestService_RegisterDevice_UnconfiguredWrapperRefuses: a wrapper built
// without a flow manager changes nothing on the switch, so registration is
// refused rather than publishing a device no quarantine restricts (Codex
// r17 P1). The explicit simulated integration registers in quarantine.
func TestService_RegisterDevice_UnconfiguredWrapperRefuses(t *testing.T) {
	svc, _ := initializeTestService(t)
	impl, ok := svc.(*service)
	require.True(t, ok)
	impl.vlanManager = NewVLANIntegrationWrapper()

	device, err := svc.RegisterDevice(context.Background(), "00:11:22:33:44:57", "port-3")
	var enfErr ErrNetworkEnforcementRequired
	require.True(t, errors.As(err, &enfErr), "err = %v, want ErrNetworkEnforcementRequired", err)
	var noFM ErrNoFlowManager
	assert.True(t, errors.As(err, &noFM))
	assert.Nil(t, device)

	impl.vlanManager = NewNoopVLANIntegration(testNetPlan)
	device, err = svc.RegisterDevice(context.Background(), "00:11:22:33:44:57", "port-3")
	require.NoError(t, err)
	assert.NotZero(t, device.CurrentVLAN, "the simulated integration registers in quarantine")
}

// externalVLANIntegration hides every method but the exported interface's.
type externalVLANIntegration struct{ VLANIntegrationWrapper }

// Codex r14 P1: a switch port is owned by one device record. A second
// registration on the port is refused without touching the holder, and
// the port is free again once the holder is removed.
func TestService_RegisterDevice_PortOwnedByOneDevice(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	first, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)

	_, err = svc.RegisterDevice(ctx, "00:11:22:33:44:66", "port-1")
	var inUse ErrPortInUse
	require.True(t, errors.As(err, &inUse), "err = %v, want ErrPortInUse", err)
	assert.Equal(t, first.ID, inUse.DeviceID)

	_, err = svc.GetDeviceByMAC(ctx, "00:11:22:33:44:66")
	require.Error(t, err, "the refused device is not registered")
	got, err := svc.GetDevice(ctx, first.ID)
	require.NoError(t, err)
	assert.Equal(t, StateDiscovered, got.State)

	require.NoError(t, svc.RemoveDevice(ctx, first.ID))
	second, err := svc.RegisterDevice(ctx, "00:11:22:33:44:66", "port-1")
	require.NoError(t, err, "the port is free after its holder is removed")
	assert.Equal(t, "port-1", second.PortID)
}

// Concurrent registrations of different NICs on one port: exactly one
// record holds the port.
func TestService_RegisterDevice_ConcurrentSamePort(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	const n = 16
	var wg sync.WaitGroup
	var ok, inUse atomic.Int32
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := svc.RegisterDevice(ctx, fmt.Sprintf("00:11:22:33:55:%02x", i), "port-shared")
			var e ErrPortInUse
			switch {
			case err == nil:
				ok.Add(1)
			case errors.As(err, &e):
				inUse.Add(1)
			default:
				t.Errorf("unexpected error: %v", err)
			}
		}(i)
	}
	wg.Wait()
	assert.Equal(t, int32(1), ok.Load())
	assert.Equal(t, int32(n-1), inUse.Load())

	devices, err := svc.ListDevices(ctx, nil)
	require.NoError(t, err)
	assert.Len(t, devices, 1)
}

// A retry is recorded as a RETRY event, not as a second discovery.
func TestService_RetryDevice_RecordsRetryEvent(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	device, err := svc.RegisterDevice(ctx, "02:00:00:0a:00:01", "port-retry")
	require.NoError(t, err)
	require.NoError(t, svc.UpdateDeviceState(ctx, device.ID, StateFailed, "boot timeout"))
	require.NoError(t, svc.RetryDevice(ctx, device.ID))

	events, err := svc.GetEvents(ctx, device.ID)
	require.NoError(t, err)
	require.NotEmpty(t, events)
	last := events[len(events)-1]
	require.Equal(t, EventRetry, last.EventType)
	require.Equal(t, StateFailed, last.FromState)
	require.Equal(t, StateDiscovered, last.ToState)

	discovered := 0
	for _, e := range events {
		if e.EventType == EventDeviceDiscovered {
			discovered++
		}
	}
	require.Equal(t, 1, discovered, "only registration records a discovery")
}

func TestService_ApplyVLANForState_AllStates(t *testing.T) {
	// Test all VLAN state transitions
	tests := []struct {
		name       string
		state      ProvisioningState
		prevStates []ProvisioningState
	}{
		{"install_complete", StateInstallComplete, []ProvisioningState{StateBooting, StateInstalling}},
		{"enrolling", StateEnrolling, []ProvisioningState{StateBooting, StateInstalling, StateInstallComplete}},
		{"enrolled", StateEnrolled, []ProvisioningState{StateBooting, StateInstalling, StateInstallComplete, StateEnrolling}},
		{"authorizing", StateAuthorizing, []ProvisioningState{StateBooting, StateInstalling, StateInstallComplete, StateEnrolling, StateEnrolled}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, _ := initializeTestService(t)
			ctx := context.Background()

			device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
			require.NoError(t, err)

			// Progress through prerequisite states
			for _, state := range tt.prevStates {
				require.NoError(t, moveTo(ctx, svc, device.ID, state, "transition"))
			}

			// Apply the target state
			assert.NoError(t, moveTo(ctx, svc, device.ID, tt.state, "test"))

			retrieved, err := svc.GetDevice(ctx, device.ID)
			assert.NoError(t, err)
			assert.Equal(t, tt.state, retrieved.State)
		})
	}
}

func TestService_QuarantineDevice_FromAuthorized(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)

	// Progress to authorized state (terminal state that can still be quarantined)
	err = svc.UpdateDeviceState(ctx, device.ID, StateBooting, "booting")
	require.NoError(t, err)
	err = svc.UpdateDeviceState(ctx, device.ID, StateInstalling, "installing")
	require.NoError(t, err)
	err = svc.UpdateDeviceState(ctx, device.ID, StateInstallComplete, "complete")
	require.NoError(t, err)
	err = svc.UpdateDeviceState(ctx, device.ID, StateEnrolling, "enrolling")
	require.NoError(t, err)
	err = svc.SetDeviceEnrolled(ctx, device.ID, "serial-123")
	require.NoError(t, err)
	err = svc.UpdateDeviceState(ctx, device.ID, StateAuthorizing, "authorizing")
	require.NoError(t, err)
	err = svc.AuthorizeDevice(ctx, device.ID, testControlPlaneVLAN)
	require.NoError(t, err)

	// Quarantine the authorized device (this should work)
	err = svc.QuarantineDevice(ctx, device.ID, "security issue")
	assert.NoError(t, err)

	// Verify state changed
	retrieved, err := svc.GetDevice(ctx, device.ID)
	assert.NoError(t, err)
	assert.Equal(t, StateQuarantined, retrieved.State)
}

func TestService_RetryDevice_FromQuarantined(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)

	// Quarantine the device
	err = svc.QuarantineDevice(ctx, device.ID, "test quarantine")
	require.NoError(t, err)

	// Retry should work from quarantined state
	err = svc.RetryDevice(ctx, device.ID)
	assert.NoError(t, err)

	retrieved, err := svc.GetDevice(ctx, device.ID)
	assert.NoError(t, err)
	assert.Equal(t, StateDiscovered, retrieved.State)
	assert.Equal(t, 1, retrieved.RetryCount)
}

func TestService_Status_NilStateManager(t *testing.T) {
	cfg := createTestConfig()
	logger := logging.DefaultLogger()

	svc := &service{
		logger:      logger,
		vlanManager: NewNoopVLANIntegration(testNetPlan),
		config:      cfg,
		// stateManager is nil
	}
	svc.initialized.Store(true)

	status := svc.Status()
	assert.NotNil(t, status)
	assert.Equal(t, 0, status.DeviceCount)
}
