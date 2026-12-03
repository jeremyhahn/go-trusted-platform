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
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy/zoneflows"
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

// TestService_UpdateDeviceState_RefusesAuthorized checks the generic state
// path cannot authorize a device without a target VLAN.
func TestService_UpdateDeviceState_RefusesAuthorized(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)
	for _, state := range []ProvisioningState{
		StateBooting, StateInstalling, StateInstallComplete,
		StateEnrolling, StateEnrolled, StateAuthorizing,
	} {
		require.NoError(t, svc.UpdateDeviceState(ctx, device.ID, state, "transition"))
	}

	err = svc.UpdateDeviceState(ctx, device.ID, StateAuthorized, "x")
	var transitionErr ErrInvalidStateTransition
	require.True(t, errors.As(err, &transitionErr), "want ErrInvalidStateTransition, got %v", err)
	assert.Contains(t, transitionErr.Reason, "AuthorizeDevice")

	retrieved, err := svc.GetDevice(ctx, device.ID)
	require.NoError(t, err)
	assert.Equal(t, StateAuthorizing, retrieved.State)
	assert.Zero(t, retrieved.TargetVLAN)

	require.NoError(t, svc.AuthorizeDevice(ctx, device.ID, testControlPlaneVLAN))
	retrieved, err = svc.GetDevice(ctx, device.ID)
	require.NoError(t, err)
	assert.Equal(t, StateAuthorized, retrieved.State)
	assert.Equal(t, uint16(testControlPlaneVLAN), retrieved.TargetVLAN)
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

// TestService_RecordIDevIDFingerprint pins ruling 673 (per ruling 70): the
// IDevID fingerprint is stored at enrolment, before install completion, so
// it is accepted while the device boots and installs, leaves the state
// alone, and is refused once the install is complete.
func TestService_RecordIDevIDFingerprint(t *testing.T) {
	const fp = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const otherFP = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	ctx := context.Background()

	// advance moves a fresh device through the given states in order.
	advance := func(t *testing.T, svc Service, id string, states ...ProvisioningState) {
		t.Helper()
		for _, st := range states {
			require.NoError(t, svc.UpdateDeviceState(ctx, id, st, string(st)))
		}
	}

	for name, path := range map[string][]ProvisioningState{
		"discovered": nil,
		"booting":    {StateBooting},
		"installing": {StateBooting, StateInstalling},
	} {
		t.Run("accepted while "+name, func(t *testing.T) {
			svc, _ := initializeTestService(t)
			device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
			require.NoError(t, err)
			advance(t, svc, device.ID, path...)
			before, err := svc.GetDevice(ctx, device.ID)
			require.NoError(t, err)

			require.NoError(t, svc.RecordIDevIDFingerprint(ctx, device.ID, fp))

			got, err := svc.GetDeviceByMAC(ctx, "00:11:22:33:44:55")
			require.NoError(t, err)
			assert.Equal(t, fp, got.IDevIDFingerprint)
			assert.Equal(t, before.State, got.State, "recording the fingerprint changed the state")
		})
	}

	for name, path := range map[string][]ProvisioningState{
		"install_complete": {StateBooting, StateInstalling, StateInstallComplete},
		"enrolling":        {StateBooting, StateInstalling, StateInstallComplete, StateEnrolling},
	} {
		t.Run("refused once "+name, func(t *testing.T) {
			svc, _ := initializeTestService(t)
			device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
			require.NoError(t, err)
			advance(t, svc, device.ID, path...)

			err = svc.RecordIDevIDFingerprint(ctx, device.ID, fp)
			var transitionErr ErrInvalidStateTransition
			assert.True(t, errors.As(err, &transitionErr), "got %v", err)

			got, err := svc.GetDevice(ctx, device.ID)
			require.NoError(t, err)
			assert.Empty(t, got.IDevIDFingerprint)
		})
	}

	t.Run("refuses a value that is not a SHA-256 hex digest", func(t *testing.T) {
		svc, _ := initializeTestService(t)
		device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
		require.NoError(t, err)
		for _, bad := range []string{"", "abc", fp[:63], fp + "0", "0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef", "g123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"} {
			assert.Error(t, svc.RecordIDevIDFingerprint(ctx, device.ID, bad), "accepted %q", bad)
		}
		got, err := svc.GetDevice(ctx, device.ID)
		require.NoError(t, err)
		assert.Empty(t, got.IDevIDFingerprint)
	})

	t.Run("a re-enrolment before install completion replaces the fingerprint", func(t *testing.T) {
		svc, _ := initializeTestService(t)
		device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
		require.NoError(t, err)
		require.NoError(t, svc.RecordIDevIDFingerprint(ctx, device.ID, fp))

		assert.NoError(t, svc.RecordIDevIDFingerprint(ctx, device.ID, fp), "re-recording the same fingerprint is a no-op")
		assert.NoError(t, svc.RecordIDevIDFingerprint(ctx, device.ID, otherFP), "a re-enrolment in discovered is refused")

		got, err := svc.GetDevice(ctx, device.ID)
		require.NoError(t, err)
		assert.Equal(t, otherFP, got.IDevIDFingerprint)
	})

	t.Run("needs an initialized service", func(t *testing.T) {
		err := NewService().RecordIDevIDFingerprint(ctx, "device-123", fp)
		var notInitErr ErrServiceNotInitialized
		assert.True(t, errors.As(err, &notInitErr))
	})

	t.Run("unknown device", func(t *testing.T) {
		svc, _ := initializeTestService(t)
		err := svc.RecordIDevIDFingerprint(ctx, "nonexistent", fp)
		var notFoundErr ErrDeviceNotFound
		assert.True(t, errors.As(err, &notFoundErr))
	})
}

// TestService_RecordIDevIDFingerprint_ReEnrolmentWhileInstallingReplaces:
// the finalize hook records the fingerprint before the CA commits the
// certificate, so a delivery failure is followed by a re-enrolment that
// issues a different IDevID. While the device is still installing (it has
// not reported any certificate in use) the later fingerprint replaces the
// earlier one; once the device is past installing it is fixed.
func TestService_RecordIDevIDFingerprint_ReEnrolmentWhileInstallingReplaces(t *testing.T) {
	const fpA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const fpB = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	paths := map[ProvisioningState][]ProvisioningState{
		StateDiscovered: nil,
		StateBooting:    {StateBooting},
		StateInstalling: {StateBooting, StateInstalling},
	}
	for _, want := range []ProvisioningState{StateDiscovered, StateBooting, StateInstalling} {
		t.Run(string(want), func(t *testing.T) {
			svc, _ := initializeTestService(t)
			ctx := context.Background()

			device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
			require.NoError(t, err)
			for _, st := range paths[want] {
				require.NoError(t, svc.UpdateDeviceState(ctx, device.ID, st, string(st)))
			}

			require.NoError(t, svc.RecordIDevIDFingerprint(ctx, device.ID, fpA))
			require.NoError(t, svc.RecordIDevIDFingerprint(ctx, device.ID, fpB), "a re-enrolment in %s is refused", want)
			got, err := svc.GetDevice(ctx, device.ID)
			require.NoError(t, err)
			assert.Equal(t, fpB, got.IDevIDFingerprint)
			assert.Equal(t, want, got.State)

			if want != StateInstalling {
				for _, st := range []ProvisioningState{StateBooting, StateInstalling} {
					if st == want {
						continue
					}
					require.NoError(t, svc.UpdateDeviceState(ctx, device.ID, st, string(st)))
				}
			}
			require.NoError(t, svc.UpdateDeviceState(ctx, device.ID, StateInstallComplete, "complete"))
			assert.Error(t, svc.RecordIDevIDFingerprint(ctx, device.ID, fpA), "a re-enrolment past install completion is accepted")
			got, err = svc.GetDevice(ctx, device.ID)
			require.NoError(t, err)
			assert.Equal(t, fpB, got.IDevIDFingerprint)
		})
	}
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
	err = svc.UpdateDeviceState(ctx, device.ID, StateEnrolled, "enrolled")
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

func TestService_GetEvents_ListsAQuarantine(t *testing.T) {
	svc, _ := initializeTestService(t)
	ctx := context.Background()

	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)
	require.NoError(t, svc.QuarantineDevice(ctx, device.ID, "security violation"))

	events, err := svc.GetEvents(ctx, device.ID)
	require.NoError(t, err)
	require.Len(t, events, 2)
	assert.Equal(t, EventDeviceDiscovered, events[0].EventType)
	assert.Equal(t, EventQuarantined, events[1].EventType)
	assert.Equal(t, StateQuarantined, events[1].ToState)
	assert.Equal(t, "security violation", events[1].Details["reason"])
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

// TestService_RetryDevice_ReEnrolmentRecordsTheNewIDevID: a retry is a new
// provisioning attempt, so the IDevID the retried install enrols is recorded
// even though the failed attempt recorded a different one.
func TestService_RetryDevice_ReEnrolmentRecordsTheNewIDevID(t *testing.T) {
	const fp = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const otherFP = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	svc, cfg := initializeTestService(t)
	ctx := context.Background()
	cfg.MaxRetries = DefaultMaxRetries

	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)
	for _, st := range []ProvisioningState{StateBooting, StateInstalling} {
		require.NoError(t, svc.UpdateDeviceState(ctx, device.ID, st, string(st)))
	}
	require.NoError(t, svc.RecordIDevIDFingerprint(ctx, device.ID, fp))
	require.NoError(t, svc.UpdateDeviceState(ctx, device.ID, StateFailed, "install failed"))

	require.NoError(t, svc.RetryDevice(ctx, device.ID))
	retried, err := svc.GetDevice(ctx, device.ID)
	require.NoError(t, err)
	assert.Equal(t, StateDiscovered, retried.State)
	assert.Empty(t, retried.IDevIDFingerprint, "a retry keeps the previous attempt's fingerprint")

	for _, st := range []ProvisioningState{StateBooting, StateInstalling} {
		require.NoError(t, svc.UpdateDeviceState(ctx, device.ID, st, string(st)))
	}
	require.NoError(t, svc.RecordIDevIDFingerprint(ctx, device.ID, otherFP))
	got, err := svc.GetDevice(ctx, device.ID)
	require.NoError(t, err)
	assert.Equal(t, otherFP, got.IDevIDFingerprint)

	// Within the same attempt a different fingerprint is refused once the
	// install is complete (a re-enrolment while installing replaces it, see
	// TestService_RecordIDevIDFingerprint_ReEnrolmentWhileInstallingReplaces).
	require.NoError(t, svc.UpdateDeviceState(ctx, device.ID, StateInstallComplete, "complete"))
	assert.Error(t, svc.RecordIDevIDFingerprint(ctx, device.ID, fp))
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

// A failed persisting write leaves the device as it was, so the retry at
// the last allowed attempt can be made again once storage recovers (#2081).
func TestService_RetryDevice_PutFailureIsRetryable(t *testing.T) {
	cfg := createTestConfig()
	cfg.MaxRetries = 2
	ctx := context.Background()

	store := newFakeDeviceStore()
	svc := &service{
		logger:       logging.DefaultLogger(),
		stateManager: NewStateManager(WithDeviceStore(store)),
		vlanManager:  NewNoopVLANIntegration(testNetPlan),
		config:       cfg,
	}
	svc.initialized.Store(true)

	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:56", "port-1")
	require.NoError(t, err)

	// Use up all but the last retry.
	for i := 0; i < cfg.MaxRetries-1; i++ {
		require.NoError(t, svc.UpdateDeviceState(ctx, device.ID, StateFailed, "test failure"))
		require.NoError(t, svc.RetryDevice(ctx, device.ID))
	}
	require.NoError(t, svc.UpdateDeviceState(ctx, device.ID, StateFailed, "test failure"))
	require.NoError(t, svc.stateManager.UpdateDevice(device.ID, func(d *DeviceInfo) error {
		d.IDevIDFingerprint = "fp-before"
		return nil
	}))

	store.mu.Lock()
	store.putErr = errors.New("datastore unavailable")
	store.mu.Unlock()
	require.Error(t, svc.RetryDevice(ctx, device.ID))

	got, err := svc.stateManager.Get(device.ID)
	require.NoError(t, err)
	assert.Equal(t, cfg.MaxRetries-1, got.RetryCount, "retry count restored")
	assert.Equal(t, "fp-before", got.IDevIDFingerprint, "fingerprint restored")
	assert.Equal(t, StateFailed, got.State, "state restored")

	require.NoError(t, svc.RetryDevice(ctx, device.ID))
	got, err = svc.stateManager.Get(device.ID)
	require.NoError(t, err)
	assert.Equal(t, StateDiscovered, got.State)
	assert.Equal(t, cfg.MaxRetries, got.RetryCount)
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

	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)

	// Should succeed even without VLAN manager
	err = svc.UpdateDeviceState(ctx, device.ID, StateBooting, "booting")
	assert.NoError(t, err)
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

	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)

	// Progress to authorizing state
	err = svc.UpdateDeviceState(ctx, device.ID, StateBooting, "booting")
	require.NoError(t, err)
	err = svc.UpdateDeviceState(ctx, device.ID, StateInstalling, "installing")
	require.NoError(t, err)
	err = svc.UpdateDeviceState(ctx, device.ID, StateInstallComplete, "complete")
	require.NoError(t, err)
	err = svc.UpdateDeviceState(ctx, device.ID, StateEnrolling, "enrolling")
	require.NoError(t, err)
	err = svc.UpdateDeviceState(ctx, device.ID, StateEnrolled, "enrolled")
	require.NoError(t, err)
	err = svc.UpdateDeviceState(ctx, device.ID, StateAuthorizing, "authorizing")
	require.NoError(t, err)

	// Should succeed even without VLAN manager
	err = svc.AuthorizeDevice(ctx, device.ID, testControlPlaneVLAN)
	assert.NoError(t, err)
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

	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)

	// Should succeed even without VLAN manager
	err = svc.QuarantineDevice(ctx, device.ID, "test quarantine")
	assert.NoError(t, err)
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
				err = svc.UpdateDeviceState(ctx, device.ID, state, "transition")
				require.NoError(t, err)
			}

			// Apply the target state
			err = svc.UpdateDeviceState(ctx, device.ID, tt.state, "test")
			assert.NoError(t, err)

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
	err = svc.UpdateDeviceState(ctx, device.ID, StateEnrolled, "enrolled")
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

// failingFlowVLAN is a flow manager whose flow moves fail on demand.
type failingFlowVLAN struct {
	VLANIntegration
	fail atomic.Bool
}

var errFlowMove = errors.New("flow manager unavailable")

func (f *failingFlowVLAN) ApplyQuarantineFlows(ctx context.Context, portID string, mac net.HardwareAddr) error {
	if f.fail.Load() {
		return errFlowMove
	}
	return f.VLANIntegration.ApplyQuarantineFlows(ctx, portID, mac)
}

func (f *failingFlowVLAN) ApplyProvisioningFlows(ctx context.Context, portID string, mac net.HardwareAddr) error {
	if f.fail.Load() {
		return errFlowMove
	}
	return f.VLANIntegration.ApplyProvisioningFlows(ctx, portID, mac)
}

// TestService_UpdateDeviceState_VLANFailureFailsClosed checks that a
// failed VLAN move fails the transition: the device keeps its old state
// and the caller sees the error.
func TestService_UpdateDeviceState_VLANFailureFailsClosed(t *testing.T) {
	for _, target := range []ProvisioningState{StateQuarantined, StateFailed, StateBooting} {
		t.Run(string(target), func(t *testing.T) {
			vlan := &failingFlowVLAN{VLANIntegration: NewNoopVLANIntegration(testNetPlan)}
			svc := &service{
				logger:       logging.DefaultLogger(),
				stateManager: NewStateManager(),
				vlanManager:  vlan,
				config:       createTestConfig(),
			}
			svc.initialized.Store(true)
			ctx := context.Background()

			device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
			require.NoError(t, err)

			vlan.fail.Store(true)
			err = svc.UpdateDeviceState(ctx, device.ID, target, "test")
			require.Error(t, err)
			var provErr ErrProvisioningFailed
			require.ErrorAs(t, err, &provErr)
			assert.ErrorIs(t, err, errFlowMove)

			got, err := svc.GetDevice(ctx, device.ID)
			require.NoError(t, err)
			assert.Equal(t, StateDiscovered, got.State)
		})
	}
}

// TestService_RegisterDevice_QuarantineFailureFailsClosed: a registration
// whose quarantine move fails registers nothing, so a retry once the flow
// manager recovers succeeds (#1896 P1).
func TestService_RegisterDevice_QuarantineFailureFailsClosed(t *testing.T) {
	vlan := &failingFlowVLAN{VLANIntegration: NewNoopVLANIntegration(testNetPlan)}
	svc := &service{
		logger:       logging.DefaultLogger(),
		stateManager: NewStateManager(),
		vlanManager:  vlan,
		config:       createTestConfig(),
	}
	svc.initialized.Store(true)
	ctx := context.Background()

	vlan.fail.Store(true)
	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.Error(t, err)
	assert.Nil(t, device)
	assert.ErrorIs(t, err, errFlowMove)

	_, err = svc.GetDeviceByMAC(ctx, "00:11:22:33:44:55")
	require.Error(t, err, "a device whose quarantine move failed is registered")

	vlan.fail.Store(false)
	device, err = svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)
	require.NotNil(t, device)
}

// TestService_UpdateDeviceState_CommitsCurrentVLAN: a state move records the
// VLAN it enforced, so GetDevice and a VLAN filter see the device where its
// port is (#1896 P1).
func TestService_UpdateDeviceState_CommitsCurrentVLAN(t *testing.T) {
	cfg := createTestConfig()
	require.NotEqual(t, cfg.QuarantineVLAN, cfg.ProvisioningVLAN)
	vlan := &failingFlowVLAN{VLANIntegration: NewNoopVLANIntegration(testNetPlan)}
	svc := &service{
		logger:       logging.DefaultLogger(),
		stateManager: NewStateManager(),
		vlanManager:  vlan,
		config:       cfg,
	}
	svc.initialized.Store(true)
	ctx := context.Background()

	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)
	assert.Equal(t, cfg.QuarantineVLAN, device.CurrentVLAN)

	require.NoError(t, svc.UpdateDeviceState(ctx, device.ID, StateBooting, "test"))
	got, err := svc.GetDevice(ctx, device.ID)
	require.NoError(t, err)
	assert.Equal(t, cfg.ProvisioningVLAN, got.CurrentVLAN)

	inProvisioning, err := svc.ListDevices(ctx, &DeviceFilter{VLAN: cfg.ProvisioningVLAN})
	require.NoError(t, err)
	require.Len(t, inProvisioning, 1)
	assert.Equal(t, device.ID, inProvisioning[0].ID)
	inQuarantine, err := svc.ListDevices(ctx, &DeviceFilter{VLAN: cfg.QuarantineVLAN})
	require.NoError(t, err)
	assert.Empty(t, inQuarantine)

	require.NoError(t, svc.UpdateDeviceState(ctx, device.ID, StateFailed, "test"))
	got, err = svc.GetDevice(ctx, device.ID)
	require.NoError(t, err)
	assert.Equal(t, cfg.QuarantineVLAN, got.CurrentVLAN)
}

// deleteFailingPort is a recordingPort whose DeleteFlowsByPort fails on
// demand while flow installation keeps succeeding.
type deleteFailingPort struct {
	recordingPort
	failDelete bool
}

var errFlowDelete = errors.New("flow deletion failed")

func (d *deleteFailingPort) DeleteFlowsByPort(string, string) error {
	if d.failDelete {
		return errFlowDelete
	}
	return nil
}

// TestService_UpdateDeviceState_FlowDeletionFailureFailsClosed: through the
// real VLAN wrapper and zone flow manager, a failure to delete the port's
// provisioning flows leaves the device in its old state, because the
// provisioning allow rules would outrank quarantine's default drop.
func TestService_UpdateDeviceState_FlowDeletionFailureFailsClosed(t *testing.T) {
	port := &deleteFailingPort{}
	zfm, err := policy.NewZoneFlowManager(policy.ZoneFlowManagerConfig{
		BridgeName: "br-fabric", FlowController: port, PortController: port, Plan: testNetPlan,
	})
	require.NoError(t, err)
	svc := &service{
		logger:       logging.DefaultLogger(),
		stateManager: NewStateManager(),
		vlanManager:  NewVLANIntegrationWrapper(WithFlowManager(zfm)),
		config:       createTestConfig(),
	}
	svc.initialized.Store(true)
	ctx := context.Background()

	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	require.NoError(t, err)
	require.NoError(t, svc.UpdateDeviceState(ctx, device.ID, StateBooting, "test"))
	require.NoError(t, svc.UpdateDeviceState(ctx, device.ID, StateInstalling, "test"))

	port.failDelete = true
	err = svc.UpdateDeviceState(ctx, device.ID, StateQuarantined, "test")
	require.Error(t, err)
	assert.ErrorIs(t, err, errFlowDelete)

	got, err := svc.GetDevice(ctx, device.ID)
	require.NoError(t, err)
	assert.Equal(t, StateInstalling, got.State)
}

// blockingFlowVLAN blocks ApplyQuarantineFlows until release is closed.
type blockingFlowVLAN struct {
	VLANIntegration
	entered chan struct{}
	release chan struct{}
}

func (b *blockingFlowVLAN) ApplyQuarantineFlows(ctx context.Context, portID string, mac net.HardwareAddr) error {
	close(b.entered)
	<-b.release
	return nil
}

// TestService_Close_WaitsForInFlightOperations checks that Close waits
// for a RegisterDevice in flight before it clears the config, so the
// call returns cleanly, and later calls see ErrServiceNotInitialized.
func TestService_Close_WaitsForInFlightOperations(t *testing.T) {
	vlan := &blockingFlowVLAN{
		VLANIntegration: NewNoopVLANIntegration(testNetPlan),
		entered:         make(chan struct{}),
		release:         make(chan struct{}),
	}
	svc := &service{
		logger:       logging.DefaultLogger(),
		stateManager: NewStateManager(),
		vlanManager:  vlan,
		config:       createTestConfig(),
	}
	svc.initialized.Store(true)
	ctx := context.Background()

	type result struct {
		device *DeviceInfo
		err    error
	}
	registered := make(chan result, 1)
	go func() {
		d, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
		registered <- result{d, err}
	}()
	<-vlan.entered

	closed := make(chan error, 1)
	go func() { closed <- svc.Close() }()

	select {
	case <-closed:
		t.Fatal("Close returned while RegisterDevice was in flight")
	case <-time.After(100 * time.Millisecond):
	}

	close(vlan.release)
	r := <-registered
	require.NoError(t, r.err)
	require.NotNil(t, r.device)
	require.NoError(t, <-closed)

	_, err := svc.RegisterDevice(ctx, "00:11:22:33:44:66", "port-2")
	var notInit ErrServiceNotInitialized
	assert.ErrorAs(t, err, &notInit)
}

// gatedQuarantineVLAN blocks ApplyQuarantineFlows while armed, and
// records the last flow set it installed, so a test can see which
// flows a device's port is left with.
type gatedQuarantineVLAN struct {
	VLANIntegration
	armed   atomic.Bool
	entered chan struct{}
	release chan struct{}

	mu        sync.Mutex
	lastFlows string
}

func (g *gatedQuarantineVLAN) ApplyQuarantineFlows(ctx context.Context, portID string, mac net.HardwareAddr) error {
	// The flows are installed first; the block stands for the time the
	// call takes to return to the service.
	g.mu.Lock()
	g.lastFlows = "quarantine"
	g.mu.Unlock()
	if g.armed.CompareAndSwap(true, false) {
		close(g.entered)
		<-g.release
	}
	return nil
}

func (g *gatedQuarantineVLAN) ApplyAuthorizedFlows(ctx context.Context, portID string, mac net.HardwareAddr, vlanID uint16) error {
	g.mu.Lock()
	g.lastFlows = "authorized"
	g.mu.Unlock()
	return nil
}

func (g *gatedQuarantineVLAN) flows() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.lastFlows
}

// TestService_QuarantineAuthorize_Serialized checks that an
// AuthorizeDevice started while a QuarantineDevice of the same device is
// inside its flow change waits for it, so the device never ends
// quarantined with production flows on its port.
func TestService_QuarantineAuthorize_Serialized(t *testing.T) {
	vlan := &gatedQuarantineVLAN{
		VLANIntegration: NewNoopVLANIntegration(testNetPlan),
		entered:         make(chan struct{}),
		release:         make(chan struct{}),
	}
	svc := &service{
		logger:       logging.DefaultLogger(),
		stateManager: NewStateManager(),
		vlanManager:  vlan,
		config:       createTestConfig(),
	}
	svc.initialized.Store(true)
	ctx := context.Background()

	device, err := svc.RegisterDevice(ctx, "00:11:22:33:44:77", "port-7")
	require.NoError(t, err)
	require.NoError(t, svc.stateManager.UpdateDevice(device.ID, func(d *DeviceInfo) error {
		d.State = StateAuthorizing
		return nil
	}))

	vlan.armed.Store(true)
	quarantined := make(chan error, 1)
	go func() { quarantined <- svc.QuarantineDevice(ctx, device.ID, "test") }()
	<-vlan.entered

	authorized := make(chan error, 1)
	go func() { authorized <- svc.AuthorizeDevice(ctx, device.ID, 200) }()

	authReturned := false
	select {
	case <-authorized:
		// The old code lets authorize run to the end here; the
		// release below still lets the quarantine commit.
		authReturned = true
	case <-time.After(200 * time.Millisecond):
	}
	close(vlan.release)
	require.NoError(t, <-quarantined)

	if !authReturned {
		select {
		case <-authorized:
		case <-time.After(5 * time.Second):
			t.Fatal("AuthorizeDevice did not return after the quarantine finished")
		}
	}

	got, err := svc.GetDevice(ctx, device.ID)
	require.NoError(t, err)
	assert.Equal(t, StateQuarantined, got.State)
	assert.Equal(t, svc.config.QuarantineVLAN, got.CurrentVLAN)
	assert.Equal(t, "quarantine", vlan.flows(),
		"a quarantined device must not be left with production flows")
}

// recordingFlowsVLAN records the last flow set applied to the device.
type recordingFlowsVLAN struct {
	VLANIntegration
	mu   sync.Mutex
	last string
}

func (r *recordingFlowsVLAN) set(flows string) {
	r.mu.Lock()
	r.last = flows
	r.mu.Unlock()
}

func (r *recordingFlowsVLAN) flows() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.last
}

func (r *recordingFlowsVLAN) ApplyQuarantineFlows(ctx context.Context, portID string, mac net.HardwareAddr) error {
	r.set("quarantine")
	return nil
}

func (r *recordingFlowsVLAN) ApplyProvisioningFlows(ctx context.Context, portID string, mac net.HardwareAddr) error {
	r.set("provisioning")
	return nil
}

func (r *recordingFlowsVLAN) ApplyAuthorizedFlows(ctx context.Context, portID string, mac net.HardwareAddr, vlanID uint16) error {
	r.set("authorized")
	return nil
}

// newStoreBackedService returns a service over a failing store with an
// authorizing device whose state writes fail when failState is written.
func newStoreBackedService(t *testing.T, failState ProvisioningState) (*service, *recordingFlowsVLAN, *failingDeviceStore, string) {
	t.Helper()
	store := newFailingDeviceStore()
	vlan := &recordingFlowsVLAN{VLANIntegration: NewNoopVLANIntegration(testNetPlan)}
	svc := &service{
		logger:       logging.DefaultLogger(),
		stateManager: NewStateManager(WithDeviceStore(store)),
		vlanManager:  vlan,
		config:       createTestConfig(),
	}
	svc.initialized.Store(true)
	device, err := svc.RegisterDevice(context.Background(), "00:11:22:33:44:81", "port-81")
	require.NoError(t, err)
	require.NoError(t, svc.stateManager.UpdateDevice(device.ID, func(d *DeviceInfo) error {
		d.State = StateAuthorizing
		return nil
	}))
	store.mu.Lock()
	store.failPut = func(d *DeviceInfo) bool { return d.State == failState }
	store.mu.Unlock()
	return svc, vlan, store, device.ID
}

func TestService_AuthorizeDevice_FailedStateWriteUndoesFlows(t *testing.T) {
	svc, vlan, store, id := newStoreBackedService(t, StateAuthorized)
	before, err := svc.stateManager.Get(id)
	require.NoError(t, err)

	require.Error(t, svc.AuthorizeDevice(context.Background(), id, 200))

	got, err := svc.stateManager.Get(id)
	require.NoError(t, err)
	assert.Equal(t, StateAuthorizing, got.State)
	assert.Equal(t, before.CurrentVLAN, got.CurrentVLAN)
	assert.Equal(t, "provisioning", vlan.flows(), "the production flows must be undone")

	reloaded, err := reloadFrom(t, store).Get(id)
	require.NoError(t, err)
	assert.NotEqual(t, StateAuthorized, reloaded.State)
	assert.Equal(t, before.CurrentVLAN, reloaded.CurrentVLAN)
}

func TestService_QuarantineDevice_FailedStateWriteKeepsQuarantineFlows(t *testing.T) {
	svc, vlan, store, id := newStoreBackedService(t, StateQuarantined)
	before, err := svc.stateManager.Get(id)
	require.NoError(t, err)

	require.Error(t, svc.QuarantineDevice(context.Background(), id, "posture failed"))

	got, err := svc.stateManager.Get(id)
	require.NoError(t, err)
	assert.Equal(t, StateAuthorizing, got.State)
	assert.Equal(t, before.CurrentVLAN, got.CurrentVLAN)
	assert.Equal(t, "quarantine", vlan.flows(), "a failed write must keep the restrictive quarantine flows")

	reloaded, err := reloadFrom(t, store).Get(id)
	require.NoError(t, err)
	assert.NotEqual(t, StateQuarantined, reloaded.State)
	assert.Equal(t, before.CurrentVLAN, reloaded.CurrentVLAN)

	// After the outage the quarantine goes through and is stored.
	store.mu.Lock()
	store.failPut = nil
	store.mu.Unlock()
	require.NoError(t, svc.QuarantineDevice(context.Background(), id, "posture failed"))
	reloaded, err = reloadFrom(t, store).Get(id)
	require.NoError(t, err)
	assert.Equal(t, StateQuarantined, reloaded.State)
	assert.Equal(t, svc.config.QuarantineVLAN, reloaded.CurrentVLAN)
}

// setStoredDevice stores the device in state with currentVLAN, then makes
// every later write that matches failPut fail.
func setStoredDevice(t *testing.T, svc *service, store *failingDeviceStore, id string, state ProvisioningState, currentVLAN uint16, failPut func(*DeviceInfo) bool) {
	t.Helper()
	store.mu.Lock()
	store.failPut = nil
	store.mu.Unlock()
	require.NoError(t, svc.stateManager.UpdateDevice(id, func(d *DeviceInfo) error {
		d.State = state
		d.CurrentVLAN = currentVLAN
		return nil
	}))
	store.mu.Lock()
	store.failPut = failPut
	store.mu.Unlock()
}

// Quarantining an authorized device whose state write fails must not
// restore production access (#2081 Codex P1).
func TestService_QuarantineDevice_FromAuthorizedFailedWriteStaysIsolated(t *testing.T) {
	const productionVLAN uint16 = 300
	svc, vlan, store, id := newStoreBackedService(t, StateQuarantined)
	setStoredDevice(t, svc, store, id, StateAuthorized, productionVLAN,
		func(d *DeviceInfo) bool { return d.State == StateQuarantined })

	require.Error(t, svc.QuarantineDevice(context.Background(), id, "posture failed"))
	assert.Equal(t, "quarantine", vlan.flows(), "a datastore outage must not reconnect the device")

	got, err := svc.stateManager.Get(id)
	require.NoError(t, err)
	assert.Equal(t, StateAuthorized, got.State, "state is only changed by a committed write")

	store.mu.Lock()
	store.failPut = nil
	store.mu.Unlock()
	require.NoError(t, svc.QuarantineDevice(context.Background(), id, "posture failed"))
	reloaded, err := reloadFrom(t, store).Get(id)
	require.NoError(t, err)
	assert.Equal(t, StateQuarantined, reloaded.State)
	assert.Equal(t, svc.config.QuarantineVLAN, reloaded.CurrentVLAN)
	assert.Equal(t, "quarantine", vlan.flows())
}

// enforcedPlacementVLAN reports the VLAN its last flows enforce, as the zone
// flow manager's port map does.
type enforcedPlacementVLAN struct {
	*recordingFlowsVLAN
	quarantine, provisioning uint16
}

func (v *enforcedPlacementVLAN) GetCurrentVLAN(_ context.Context, portID string) (uint16, error) {
	switch v.flows() {
	case "quarantine":
		return v.quarantine, nil
	case "provisioning":
		return v.provisioning, nil
	default:
		return 0, ErrDeviceNotFound{DeviceID: portID}
	}
}

// A quarantine whose write failed is enforced but not stored. A recreated
// service has an empty pendingQuarantine map, so it must learn the enforced
// quarantine from the port's placement and refuse the widening report until
// the quarantine is stored (#2081 Codex round 6).
func TestService_QuarantinePendingSurvivesServiceRecreation(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name  string
		state ProvisioningState
		widen func(s *service, id string) error
	}{
		{"install_complete report", StateInstalling, func(s *service, id string) error {
			return s.UpdateDeviceState(ctx, id, StateInstallComplete, "install complete")
		}},
		{"authorize", StateAuthorizing, func(s *service, id string) error {
			return s.AuthorizeDevice(ctx, id, 200)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, rec, store, id := newStoreBackedService(t, StateQuarantined)
			vlan := &enforcedPlacementVLAN{recordingFlowsVLAN: rec, quarantine: svc.config.QuarantineVLAN, provisioning: svc.config.ProvisioningVLAN}
			svc.vlanManager = vlan
			setStoredDevice(t, svc, store, id, tc.state, svc.config.ProvisioningVLAN,
				func(d *DeviceInfo) bool { return d.State == StateQuarantined })
			rec.set("provisioning")

			require.Error(t, svc.QuarantineDevice(ctx, id, "posture failed"))
			require.Equal(t, "quarantine", rec.flows())

			store.mu.Lock()
			store.failPut = nil
			store.mu.Unlock()

			restarted := &service{
				logger:       logging.DefaultLogger(),
				stateManager: reloadFrom(t, store),
				vlanManager:  vlan,
				config:       svc.config,
			}
			restarted.initialized.Store(true)

			err := tc.widen(restarted, id)
			var refused ErrInvalidStateTransition
			require.ErrorAs(t, err, &refused)
			assert.Equal(t, "quarantine", rec.flows(), "the widening move must not reconnect the device")
			stored, err := reloadFrom(t, store).Get(id)
			require.NoError(t, err)
			assert.Equal(t, tc.state, stored.State)

			require.NoError(t, restarted.QuarantineDevice(ctx, id, "posture failed"))
			reloaded, err := reloadFrom(t, store).Get(id)
			require.NoError(t, err)
			assert.Equal(t, StateQuarantined, reloaded.State)
			assert.Equal(t, svc.config.QuarantineVLAN, reloaded.CurrentVLAN)
		})
	}
}

// fakeSwitch is the OVSDB port state that survives a daemon restart.
type fakeSwitch struct {
	mu      sync.Mutex
	tags    map[string]int64
	readErr error
}

func (s *fakeSwitch) tag(port string) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tags[port]
}

// switchPort is a recordingPort over a fakeSwitch: it records the access
// tag it sets and reads it back as OVSDB does.
type switchPort struct {
	recordingPort
	sw *fakeSwitch
}

func (p *switchPort) SetPortVLAN(_ context.Context, port string, v int64) error {
	p.sw.mu.Lock()
	defer p.sw.mu.Unlock()
	p.sw.tags[port] = v
	return nil
}

func (p *switchPort) PortAccessVLAN(_ context.Context, _, port string) (uint16, bool, error) {
	p.sw.mu.Lock()
	defer p.sw.mu.Unlock()
	if p.sw.readErr != nil {
		return 0, false, p.sw.readErr
	}
	v, ok := p.sw.tags[port]
	return uint16(v), ok && v > 0, nil
}

// newSwitchVLAN builds the real VLAN wrapper over a fresh zone flow manager
// on sw, as a daemon start does.
func newSwitchVLAN(t *testing.T, sw *fakeSwitch) VLANIntegration {
	t.Helper()
	port := &switchPort{sw: sw}
	zfm, err := policy.NewZoneFlowManager(policy.ZoneFlowManagerConfig{
		BridgeName: "br-fabric", FlowController: port, PortController: port, Plan: testNetPlan,
	})
	require.NoError(t, err)
	return NewVLANIntegrationWrapper(WithFlowManager(zfm))
}

// A daemon restart builds a new flow manager with an empty port map. The
// quarantine whose write failed is still enforced on the switch, so the
// restarted service must read it there and refuse a widening move
// (#2081 Codex P1); a placement it cannot read refuses the move too.
func TestService_QuarantinePendingSurvivesDaemonRestart(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name  string
		state ProvisioningState
		widen func(s *service, id string) error
	}{
		{"install_complete report", StateInstalling, func(s *service, id string) error {
			return s.UpdateDeviceState(ctx, id, StateInstallComplete, "install complete")
		}},
		{"authorize", StateAuthorizing, func(s *service, id string) error {
			return s.AuthorizeDevice(ctx, id, 200)
		}},
	}
	for _, tc := range cases {
		for _, readFails := range []bool{false, true} {
			name := tc.name
			if readFails {
				name += " placement read error"
			}
			t.Run(name, func(t *testing.T) {
				sw := &fakeSwitch{tags: map[string]int64{}}
				svc, _, store, id := newStoreBackedService(t, StateQuarantined)
				svc.vlanManager = newSwitchVLAN(t, sw)
				setStoredDevice(t, svc, store, id, tc.state, svc.config.ProvisioningVLAN,
					func(d *DeviceInfo) bool { return d.State == StateQuarantined })
				device, err := svc.stateManager.Get(id)
				require.NoError(t, err)
				port := device.PortID

				require.Error(t, svc.QuarantineDevice(ctx, id, "posture failed"))
				require.Equal(t, int64(svc.config.QuarantineVLAN), sw.tag(port))

				store.mu.Lock()
				store.failPut = nil
				store.mu.Unlock()
				sw.mu.Lock()
				if readFails {
					sw.readErr = errors.New("ovsdb down")
				}
				sw.mu.Unlock()

				restarted := &service{
					logger:       logging.DefaultLogger(),
					stateManager: reloadFrom(t, store),
					vlanManager:  newSwitchVLAN(t, sw),
					config:       svc.config,
				}
				restarted.initialized.Store(true)

				err = tc.widen(restarted, id)
				var refused ErrInvalidStateTransition
				require.ErrorAs(t, err, &refused)
				assert.Equal(t, int64(svc.config.QuarantineVLAN), sw.tag(port),
					"the widening move must not reconnect the device")
				stored, err := reloadFrom(t, store).Get(id)
				require.NoError(t, err)
				assert.Equal(t, tc.state, stored.State)
			})
		}
	}
}

// A discovered device already sits on the quarantine VLAN, so after a failed
// quarantine write only a durable intent marker tells it apart from a fresh
// registration. A restarted daemon must still refuse the widening moves
// (#2081 Codex round 8).
func TestService_QuarantineIntentSurvivesRestartOnQuarantineVLAN(t *testing.T) {
	ctx := context.Background()
	restart := func(t *testing.T, svc *service, store *failingDeviceStore, sw *fakeSwitch) *service {
		t.Helper()
		store.mu.Lock()
		store.failPut = nil
		store.mu.Unlock()
		restarted := &service{
			logger:       logging.DefaultLogger(),
			stateManager: reloadFrom(t, store),
			vlanManager:  newSwitchVLAN(t, sw),
			config:       svc.config,
		}
		restarted.initialized.Store(true)
		return restarted
	}
	cases := []struct {
		name  string
		widen func(s *service, id string) error
	}{
		{"boot", func(s *service, id string) error {
			return s.UpdateDeviceState(ctx, id, StateBooting, "pxe boot")
		}},
		{"authorize", func(s *service, id string) error {
			return s.AuthorizeDevice(ctx, id, 200)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sw := &fakeSwitch{tags: map[string]int64{}}
			svc, _, store, id := newStoreBackedService(t, StateQuarantined)
			svc.vlanManager = newSwitchVLAN(t, sw)
			setStoredDevice(t, svc, store, id, StateDiscovered, svc.config.QuarantineVLAN,
				func(d *DeviceInfo) bool { return d.State == StateQuarantined })
			device, err := svc.stateManager.Get(id)
			require.NoError(t, err)
			port := device.PortID

			require.Error(t, svc.QuarantineDevice(ctx, id, "posture failed"))
			require.Equal(t, int64(svc.config.QuarantineVLAN), sw.tag(port))

			restarted := restart(t, svc, store, sw)
			err = tc.widen(restarted, id)
			var refused ErrInvalidStateTransition
			require.ErrorAs(t, err, &refused)
			assert.Equal(t, int64(svc.config.QuarantineVLAN), sw.tag(port),
				"the widening move must not reconnect the device")
			stored, err := reloadFrom(t, store).Get(id)
			require.NoError(t, err)
			assert.Equal(t, StateDiscovered, stored.State)
		})
	}

	t.Run("unmarked registration still boots", func(t *testing.T) {
		sw := &fakeSwitch{tags: map[string]int64{}}
		svc, _, store, id := newStoreBackedService(t, StateQuarantined)
		svc.vlanManager = newSwitchVLAN(t, sw)
		setStoredDevice(t, svc, store, id, StateDiscovered, svc.config.QuarantineVLAN, nil)
		device, err := svc.stateManager.Get(id)
		require.NoError(t, err)
		sw.mu.Lock()
		sw.tags[device.PortID] = int64(svc.config.QuarantineVLAN)
		sw.mu.Unlock()

		restarted := restart(t, svc, store, sw)
		require.NoError(t, restarted.UpdateDeviceState(ctx, id, StateBooting, "pxe boot"))
	})
}

// A restrictive UpdateDeviceState on a fresh registration (already on the
// quarantine VLAN) whose state write fails must leave a durable intent, so
// a restarted service still refuses a boot until the restrictive state is
// stored (#2081 Codex round 9).
func TestService_UpdateDeviceState_FailedRestrictiveWriteKeepsQuarantineAcrossRestart(t *testing.T) {
	ctx := context.Background()
	restart := func(t *testing.T, svc *service, store *failingDeviceStore, sw *fakeSwitch) *service {
		t.Helper()
		store.mu.Lock()
		store.failPut = nil
		store.mu.Unlock()
		restarted := &service{
			logger:       logging.DefaultLogger(),
			stateManager: reloadFrom(t, store),
			vlanManager:  newSwitchVLAN(t, sw),
			config:       svc.config,
		}
		restarted.initialized.Store(true)
		return restarted
	}
	cases := []struct {
		name  string
		state ProvisioningState
	}{
		{"quarantined", StateQuarantined},
		{"failed", StateFailed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sw := &fakeSwitch{tags: map[string]int64{}}
			svc, _, store, id := newStoreBackedService(t, tc.state)
			svc.vlanManager = newSwitchVLAN(t, sw)
			setStoredDevice(t, svc, store, id, StateDiscovered, svc.config.QuarantineVLAN,
				func(d *DeviceInfo) bool { return d.State == tc.state })
			device, err := svc.stateManager.Get(id)
			require.NoError(t, err)
			port := device.PortID

			require.Error(t, svc.UpdateDeviceState(ctx, id, tc.state, "posture failed"))
			require.Equal(t, int64(svc.config.QuarantineVLAN), sw.tag(port))

			restarted := restart(t, svc, store, sw)
			err = restarted.UpdateDeviceState(ctx, id, StateBooting, "pxe boot")
			var refused ErrInvalidStateTransition
			require.ErrorAs(t, err, &refused)
			assert.Equal(t, int64(svc.config.QuarantineVLAN), sw.tag(port),
				"the boot must not reconnect the device")
			stored, err := reloadFrom(t, store).Get(id)
			require.NoError(t, err)
			assert.Equal(t, StateDiscovered, stored.State)

			require.NoError(t, restarted.UpdateDeviceState(ctx, id, tc.state, "posture failed"))
			stored, err = reloadFrom(t, store).Get(id)
			require.NoError(t, err)
			assert.Equal(t, tc.state, stored.State)
			assert.Equal(t, svc.config.QuarantineVLAN, stored.CurrentVLAN)
		})
	}
}

// A failed transition write must not consume the retry (#2081 Codex P1).
func TestService_RetryDevice_FailedTransitionWriteKeepsRetry(t *testing.T) {
	svc, _, store, id := newStoreBackedService(t, StateQuarantined)
	svc.config.MaxRetries = 1
	setStoredDevice(t, svc, store, id, StateFailed, svc.config.QuarantineVLAN,
		func(d *DeviceInfo) bool { return d.State == StateDiscovered })

	require.Error(t, svc.RetryDevice(context.Background(), id))

	got, err := svc.stateManager.Get(id)
	require.NoError(t, err)
	assert.Equal(t, StateFailed, got.State)
	assert.Equal(t, 0, got.RetryCount, "retry count unchanged in memory")
	reloaded, err := reloadFrom(t, store).Get(id)
	require.NoError(t, err)
	assert.Equal(t, StateFailed, reloaded.State)
	assert.Equal(t, 0, reloaded.RetryCount, "retry count unchanged in storage")

	store.mu.Lock()
	store.failPut = nil
	store.mu.Unlock()
	require.NoError(t, svc.RetryDevice(context.Background(), id))
	reloaded, err = reloadFrom(t, store).Get(id)
	require.NoError(t, err)
	assert.Equal(t, StateDiscovered, reloaded.State)
	assert.Equal(t, 1, reloaded.RetryCount)
}

// A quarantine whose flows were enforced but whose StateQuarantined write
// failed leaves the quarantine pending. A retry must be refused before it
// commits: otherwise it spends the last attempt on a discovered device the
// pending quarantine then stops from booting.
func TestService_RetryDevice_PendingQuarantineKeepsRetry(t *testing.T) {
	svc, vlan, store, id := newStoreBackedService(t, StateQuarantined)
	svc.config.MaxRetries = 1
	setStoredDevice(t, svc, store, id, StateFailed, svc.config.QuarantineVLAN,
		func(d *DeviceInfo) bool { return d.State == StateQuarantined })

	require.Error(t, svc.QuarantineDevice(context.Background(), id, "posture failed"))
	assert.Equal(t, "quarantine", vlan.flows())

	// The datastore is back; the quarantine is still not stored.
	store.mu.Lock()
	store.failPut = nil
	store.mu.Unlock()

	err := svc.RetryDevice(context.Background(), id)
	var refused ErrInvalidStateTransition
	require.ErrorAs(t, err, &refused, "a pending quarantine refuses the retry")

	got, err := svc.stateManager.Get(id)
	require.NoError(t, err)
	assert.Equal(t, StateFailed, got.State)
	assert.Equal(t, 0, got.RetryCount, "the refused retry spends no attempt in memory")
	reloaded, err := reloadFrom(t, store).Get(id)
	require.NoError(t, err)
	assert.Equal(t, 0, reloaded.RetryCount, "the refused retry spends no attempt in storage")

	// Quarantine again, then the one retry starts provisioning.
	require.NoError(t, svc.QuarantineDevice(context.Background(), id, "posture failed"))
	require.NoError(t, svc.RetryDevice(context.Background(), id))
	require.NoError(t, svc.UpdateDeviceState(context.Background(), id, StateBooting, "boot"))
	reloaded, err = reloadFrom(t, store).Get(id)
	require.NoError(t, err)
	assert.Equal(t, StateBooting, reloaded.State)
	assert.Equal(t, 1, reloaded.RetryCount)
}

// TestService_RetryDevice_PendingQuarantineKeepsRetry_AfterRestart covers
// #2081 Codex round 24: the in-memory pending map is empty after a restart,
// so a failed device whose quarantine intent is stored but whose quarantine
// write failed must still refuse the retry from its durable record.
func TestService_RetryDevice_PendingQuarantineKeepsRetry_AfterRestart(t *testing.T) {
	svc, vlan, store, id := newStoreBackedService(t, StateQuarantined)
	svc.config.MaxRetries = 1
	setStoredDevice(t, svc, store, id, StateFailed, svc.config.QuarantineVLAN,
		func(d *DeviceInfo) bool { return d.State == StateQuarantined })

	require.Error(t, svc.QuarantineDevice(context.Background(), id, "posture failed"))
	assert.Equal(t, "quarantine", vlan.flows())

	store.mu.Lock()
	store.failPut = nil
	store.mu.Unlock()

	// A newly constructed service over the same store: no pending map.
	restarted := &service{
		logger:       logging.DefaultLogger(),
		stateManager: reloadFrom(t, store),
		vlanManager:  vlan,
		config:       svc.config,
	}
	restarted.initialized.Store(true)

	err := restarted.RetryDevice(context.Background(), id)
	var refused ErrInvalidStateTransition
	require.ErrorAs(t, err, &refused, "the stored quarantine intent refuses the retry after a restart")
	reloaded, err := reloadFrom(t, store).Get(id)
	require.NoError(t, err)
	assert.Equal(t, StateFailed, reloaded.State)
	assert.Equal(t, 0, reloaded.RetryCount, "the refused retry spends no attempt")

	// Quarantining again stores the quarantine; then the one retry starts.
	require.NoError(t, restarted.QuarantineDevice(context.Background(), id, "posture failed"))
	require.NoError(t, restarted.RetryDevice(context.Background(), id))
	reloaded, err = reloadFrom(t, store).Get(id)
	require.NoError(t, err)
	assert.Equal(t, StateDiscovered, reloaded.State)
	assert.Equal(t, 1, reloaded.RetryCount)
}

// TestService_SetDeviceEnrolled_FailedWriteStoresNoSerial covers #2081 Codex
// round 24: the certificate serial and the enrolled state share one record
// write, so a failed write leaves neither in memory nor in the store.
func TestService_SetDeviceEnrolled_FailedWriteStoresNoSerial(t *testing.T) {
	svc, _, store, id := newStoreBackedService(t, StateEnrolled)
	setStoredDevice(t, svc, store, id, StateEnrolling, svc.config.ProvisioningVLAN,
		func(d *DeviceInfo) bool { return d.State == StateEnrolled })

	require.Error(t, svc.SetDeviceEnrolled(context.Background(), id, "serial-1"))

	got, err := svc.stateManager.Get(id)
	require.NoError(t, err)
	assert.Equal(t, StateEnrolling, got.State)
	assert.Empty(t, got.CertificateSerial, "a failed enrollment write keeps no serial in memory")
	reloaded, err := reloadFrom(t, store).Get(id)
	require.NoError(t, err)
	assert.Equal(t, StateEnrolling, reloaded.State)
	assert.Empty(t, reloaded.CertificateSerial, "a failed enrollment write stores no serial")

	// The datastore is back: one write commits both.
	store.mu.Lock()
	store.failPut = nil
	store.mu.Unlock()
	require.NoError(t, svc.SetDeviceEnrolled(context.Background(), id, "serial-1"))
	reloaded, err = reloadFrom(t, store).Get(id)
	require.NoError(t, err)
	assert.Equal(t, StateEnrolled, reloaded.State)
	assert.Equal(t, "serial-1", reloaded.CertificateSerial)
}

// TestService_ReconcilePendingAuthorizations_RestoresFlows covers #2081
// Codex round 24: a daemon that exits after ApplyAuthorizedFlows and before
// the authorized write leaves production flows on a device stored as
// authorizing. A restarted service restores the stored flows at Start.
func TestService_ReconcilePendingAuthorizations_RestoresFlows(t *testing.T) {
	svc, vlan, store, id := newStoreBackedService(t, StateAuthorized)
	// The authorized write fails and so does the marker clean-up after
	// the rollback: the process "stops" with the marker stored.
	setStoredDevice(t, svc, store, id, StateAuthorizing, svc.config.ProvisioningVLAN,
		func(d *DeviceInfo) bool {
			return d.State == StateAuthorized || d.PendingOperation == PendingNone
		})

	require.Error(t, svc.AuthorizeDevice(context.Background(), id, 100))
	stored, err := reloadFrom(t, store).Get(id)
	require.NoError(t, err)
	assert.Equal(t, StateAuthorizing, stored.State)
	assert.Equal(t, PendingAuthorize, stored.PendingOperation,
		"the authorization marker is stored before the production flows open")

	// The crash: the rollback never ran, so the switch kept production flows.
	vlan.set("authorized")
	store.mu.Lock()
	store.failPut = nil
	store.mu.Unlock()

	// Initialize alone recovers it, before any request and without Start.
	restarted := restartService(t, store, vlan, svc.config)
	assert.Equal(t, "quarantine", vlan.flows(), "the uncommitted authorization loses its access")
	recovered, err := reloadFrom(t, store).Get(id)
	require.NoError(t, err)
	assert.Equal(t, svc.config.QuarantineVLAN, recovered.CurrentVLAN, "the recovered placement is stored")
	assert.Equal(t, PendingNone, recovered.PendingOperation)

	// A committed authorization is left alone by a later recovery.
	require.NoError(t, restarted.AuthorizeDevice(context.Background(), id, 100))
	assert.Equal(t, "authorized", vlan.flows())
	restartService(t, store, vlan, svc.config)
	assert.Equal(t, "authorized", vlan.flows())
}

// restartService builds a new service over store, as a daemon restart does,
// and initializes it without starting iPXE.
func restartService(t *testing.T, store DeviceStore, vlan VLANIntegration, config *ServiceConfig) *service {
	t.Helper()
	restarted := &service{
		logger:       logging.DefaultLogger(),
		stateManager: reloadFrom(t, store),
		vlanManager:  vlan,
	}
	require.NoError(t, restarted.Initialize(context.Background(), config))
	return restarted
}

// A process exit between the provisioning flows of discovered -> booting and
// the booting record leaves the stored marker, and Initialize puts the port
// back on quarantine flows (#2081 Codex round 25).
func TestService_PendingVLANMove_RecoveredAtInitialize(t *testing.T) {
	svc, vlan, store, id := newStoreBackedService(t, StateBooting)
	setStoredDevice(t, svc, store, id, StateDiscovered, svc.config.QuarantineVLAN,
		func(d *DeviceInfo) bool {
			return d.State == StateBooting || (d.State == StateDiscovered && d.PendingOperation == PendingNone)
		})

	require.Error(t, svc.UpdateDeviceState(context.Background(), id, StateBooting, "pxe boot"))
	stored, err := reloadFrom(t, store).Get(id)
	require.NoError(t, err)
	assert.Equal(t, StateDiscovered, stored.State)
	assert.Equal(t, PendingVLANMove, stored.PendingOperation, "the widening move is recorded before the flows")

	vlan.set("provisioning") // the crash: no rollback ran
	store.mu.Lock()
	store.failPut = nil
	store.mu.Unlock()

	restartService(t, store, vlan, svc.config)
	assert.Equal(t, "quarantine", vlan.flows())

	// A committed move clears the marker.
	restarted := restartService(t, store, vlan, svc.config)
	require.NoError(t, restarted.UpdateDeviceState(context.Background(), id, StateBooting, "pxe boot"))
	stored, err = reloadFrom(t, store).Get(id)
	require.NoError(t, err)
	assert.Equal(t, PendingNone, stored.PendingOperation)
	assert.Equal(t, svc.config.ProvisioningVLAN, stored.CurrentVLAN)
}

// A stale authorization marker never undoes a later quarantine whose own
// writes all failed: recovery restores quarantine, not the stored
// provisioning placement (#2081 Codex round 25).
func TestService_StaleAuthorizeMarkerKeepsLaterQuarantine(t *testing.T) {
	svc, vlan, store, id := newStoreBackedService(t, StateAuthorized)
	setStoredDevice(t, svc, store, id, StateAuthorizing, svc.config.ProvisioningVLAN, nil)
	require.NoError(t, svc.stateManager.UpdateDevice(id, func(d *DeviceInfo) error {
		d.PendingOperation = PendingAuthorize
		return nil
	}))

	store.mu.Lock()
	store.failPut = func(*DeviceInfo) bool { return true } // datastore down
	store.mu.Unlock()
	require.Error(t, svc.QuarantineDevice(context.Background(), id, "posture failed"))
	assert.Equal(t, "quarantine", vlan.flows())

	store.mu.Lock()
	store.failPut = nil
	store.mu.Unlock()
	restartService(t, store, vlan, svc.config)
	assert.Equal(t, "quarantine", vlan.flows(), "recovery keeps the newer restrictive placement")
}

// Operator text that looks like a recovery marker is only text: a failed
// device whose reason starts "quarantine requested: " still retries, before
// and after a restart (#2081 Codex round 25).
func TestService_StateReasonIsNotARecoveryMarker(t *testing.T) {
	svc, vlan, store, id := newStoreBackedService(t, StateUnknown)
	setStoredDevice(t, svc, store, id, StateBooting, svc.config.ProvisioningVLAN, nil)
	require.NoError(t, svc.UpdateDeviceState(context.Background(), id, StateFailed, "quarantine requested: operator note"))

	stored, err := reloadFrom(t, store).Get(id)
	require.NoError(t, err)
	assert.Equal(t, PendingNone, stored.PendingOperation)

	restarted := restartService(t, store, vlan, svc.config)
	require.NoError(t, restarted.RetryDevice(context.Background(), id))
}

// State and the VLAN it enforces are committed together (#2081 Codex P1).
func TestService_UpdateDeviceState_FailedVLANWriteKeepsState(t *testing.T) {
	svc, _, store, id := newStoreBackedService(t, StateQuarantined)
	provisioningVLAN := svc.config.ProvisioningVLAN
	setStoredDevice(t, svc, store, id, StateDiscovered, svc.config.QuarantineVLAN,
		func(d *DeviceInfo) bool { return d.State == StateBooting && d.CurrentVLAN == provisioningVLAN })

	require.Error(t, svc.UpdateDeviceState(context.Background(), id, StateBooting, "pxe boot"))

	got, err := svc.stateManager.Get(id)
	require.NoError(t, err)
	assert.Equal(t, StateDiscovered, got.State)
	assert.Equal(t, svc.config.QuarantineVLAN, got.CurrentVLAN)
	reloaded, err := reloadFrom(t, store).Get(id)
	require.NoError(t, err)
	assert.Equal(t, StateDiscovered, reloaded.State)
	assert.Equal(t, svc.config.QuarantineVLAN, reloaded.CurrentVLAN)

	store.mu.Lock()
	store.failPut = nil
	store.mu.Unlock()
	require.NoError(t, svc.UpdateDeviceState(context.Background(), id, StateBooting, "pxe boot"))
	reloaded, err = reloadFrom(t, store).Get(id)
	require.NoError(t, err)
	assert.Equal(t, StateBooting, reloaded.State)
	assert.Equal(t, provisioningVLAN, reloaded.CurrentVLAN)
}

// restoreFailingPort is a recordingPort that tracks the live flows. Once
// fail is set, installs of anything but a port drop-all fail; with
// failDrop set the drop-all fails too. Deletes keep succeeding and remove
// the port's in_port rules, as ovs-ofctl del-flows in_port=N does. It
// records each flow operation in order.
type restoreFailingPort struct {
	recordingPort
	mu       sync.Mutex
	fail     bool
	failDrop bool
	ops      []string
	live     []zoneflows.FlowRule
}

var errFlowInstall = errors.New("flow install failed")

// isPortDropAll reports whether rules is a single highest-priority drop of
// all of a port's traffic.
func isPortDropAll(rules []zoneflows.FlowRule) bool {
	return len(rules) == 1 && rules[0].Priority == 65535 && rules[0].Actions == "drop" &&
		strings.HasPrefix(rules[0].Match, "in_port=") && !strings.Contains(rules[0].Match, ",")
}

func (p *restoreFailingPort) InstallFlows(_ string, rules []zoneflows.FlowRule) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	drop := isPortDropAll(rules)
	if p.fail && (!drop || p.failDrop) {
		p.ops = append(p.ops, "install-failed")
		return errFlowInstall
	}
	if drop {
		p.ops = append(p.ops, "install-drop")
	} else {
		p.ops = append(p.ops, "install")
	}
	p.live = append(p.live, rules...)
	return nil
}

func (p *restoreFailingPort) DeleteFlowsByPort(_ string, ofPort string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.ops = append(p.ops, "delete")
	kept := p.live[:0]
	for _, r := range p.live {
		onPort := false
		for _, f := range strings.Split(r.Match, ",") {
			if f == "in_port="+ofPort {
				onPort = true
			}
		}
		if !onPort {
			kept = append(kept, r)
		}
	}
	p.live = kept
	return nil
}

// TestService_UpdateDeviceState_QuarantineRestoreFailureDropsAll: a
// discovered-to-booting move installs provisioning flows, then the state
// write fails and every quarantine restore fails too. Through the real
// zone flow manager, on a bridge whose base pipeline forwards unmatched
// traffic to NORMAL, the service must end with a highest-priority in_port
// drop rule on the port (a flow delete alone would leave the device the
// base pipeline's access) and return the error (#2081 Codex rounds 11, 14).
// When the drop rule cannot be installed either, the error says so.
func TestService_UpdateDeviceState_QuarantineRestoreFailureDropsAll(t *testing.T) {
	for _, failDrop := range []bool{false, true} {
		name := "drop installed"
		if failDrop {
			name = "drop fails"
		}
		t.Run(name, func(t *testing.T) {
			svc, _, store, id := newStoreBackedService(t, StateQuarantined)
			port := &restoreFailingPort{}
			base, err := gateway.BasePipelineRules(gateway.TerminalNormal)
			require.NoError(t, err)
			require.NotEmpty(t, base)
			require.NoError(t, port.InstallFlows("br-fabric", base))
			zfm, err := policy.NewZoneFlowManager(policy.ZoneFlowManagerConfig{
				BridgeName: "br-fabric", FlowController: port, PortController: port, Plan: testNetPlan,
			})
			require.NoError(t, err)
			svc.vlanManager = NewVLANIntegrationWrapper(WithFlowManager(zfm))
			// The booting write fails, and from then on every flow install
			// but the drop-all fails: the provisioning move succeeds, every
			// quarantine restore does not.
			setStoredDevice(t, svc, store, id, StateDiscovered, svc.config.QuarantineVLAN,
				func(d *DeviceInfo) bool {
					if d.State != StateBooting {
						return false
					}
					port.mu.Lock()
					port.fail = true
					port.failDrop = failDrop
					port.mu.Unlock()
					return true
				})

			port.mu.Lock()
			port.ops = nil
			port.mu.Unlock()

			err = svc.UpdateDeviceState(context.Background(), id, StateBooting, "pxe boot")
			require.Error(t, err)
			assert.ErrorIs(t, err, errFlowInstall, "the failed restore is returned")

			port.mu.Lock()
			ops := append([]string(nil), port.ops...)
			live := append([]zoneflows.FlowRule(nil), port.live...)
			port.mu.Unlock()
			require.NotEmpty(t, ops)
			assert.Contains(t, ops, "install", "the provisioning flows are installed")
			assert.GreaterOrEqual(t, countOps(ops, "install-failed"), 2,
				"the quarantine restore is tried again after it fails")
			for _, r := range base {
				assert.Contains(t, live, r, "the base pipeline stays on the bridge")
			}

			got, gErr := svc.stateManager.Get(id)
			require.NoError(t, gErr)
			assert.Equal(t, StateDiscovered, got.State)
			assert.Equal(t, svc.config.QuarantineVLAN, got.CurrentVLAN)

			drop := zoneflows.FlowRule{Priority: 65535, Match: "in_port=1", Actions: "drop", Cookie: zoneflows.QuarantineCookie}
			if failDrop {
				assert.ErrorContains(t, err, "failed to block port", "the failed drop install is reported")
				assert.Equal(t, "install-failed", ops[len(ops)-1], "%v", ops)
				return
			}
			assert.Equal(t, "install-drop", ops[len(ops)-1],
				"a port whose quarantine cannot be restored ends with a drop-all installed, not a delete: %v", ops)
			assert.Contains(t, live, drop, "the highest-priority in_port drop rule is live")
			for _, r := range live {
				if r != drop && strings.Contains(r.Match, "in_port=1") {
					assert.Less(t, r.Priority, drop.Priority, "the drop-all outranks rule %v", r)
				}
			}
		})
	}
}

func countOps(ops []string, op string) int {
	n := 0
	for _, o := range ops {
		if o == op {
			n++
		}
	}
	return n
}
