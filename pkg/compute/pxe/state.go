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
	"maps"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
)

// ValidTransitions defines the allowed state transitions in the provisioning workflow.
// Each state maps to a slice of valid target states that can be transitioned to.
var ValidTransitions = map[ProvisioningState][]ProvisioningState{
	StateUnknown:         {StateDiscovered, StateFailed},
	StateDiscovered:      {StateBooting, StateQuarantined, StateFailed},
	StateBooting:         {StateInstalling, StateQuarantined, StateFailed},
	StateInstalling:      {StateInstallComplete, StateQuarantined, StateFailed},
	StateInstallComplete: {StateEnrolling, StateQuarantined, StateFailed},
	StateEnrolling:       {StateEnrolled, StateQuarantined, StateFailed},
	StateEnrolled:        {StateAuthorizing, StateQuarantined, StateFailed},
	StateAuthorizing:     {StateAuthorized, StateQuarantined, StateFailed},
	StateAuthorized:      {StateQuarantined, StateFailed},
	StateFailed:          {StateDiscovered, StateQuarantined},
	StateQuarantined:     {StateDiscovered, StateFailed},
}

// deviceEntry wraps DeviceInfo with a version field for CAS operations.
type deviceEntry struct {
	device  *DeviceInfo
	version uint64
}

// StateManager manages device provisioning state with thread-safe operations.
// It provides validated state transitions, event generation, and CAS-based updates.
type StateManager struct {
	devices    sync.Map       // map[string]*deviceEntry (by device ID)
	byMAC      sync.Map       // map[string]string (MAC address string -> device ID)
	handlers   []EventHandler // Registered event handlers
	handlersMu sync.RWMutex   // Protects handlers slice

	// now is the time source for every timestamp the state machine stamps.
	// time.Now in production; tests inject a clock they step by hand (#284).
	now func() time.Time

	// store, when set, receives every device change before the in-memory
	// update, so devices survive a restart (#2028) and a failed write
	// leaves memory unchanged (#2081 Codex). storeMu orders the writes.
	store   DeviceStore
	storeMu sync.Mutex
}

// DeviceStore persists PXE devices in the deployment datastore
// (docs/SPEC.md:23, #2028). Put stores the whole device record (state,
// retry count, events and identity binding) under its ID; Delete removes
// it; List returns every stored device for Load.
// ErrMalformedStoredDevice is returned when a stored device record lacks
// its ID or MAC address: Load fails rather than skip it.
var ErrMalformedStoredDevice = errors.New("pxe: stored device record is missing its ID or MAC address")

type DeviceStore interface {
	Put(ctx context.Context, device *DeviceInfo) error
	Delete(ctx context.Context, deviceID string) error
	List(ctx context.Context) ([]*DeviceInfo, error)
}

// StateManagerOption configures a StateManager.
type StateManagerOption func(*StateManager)

// WithDeviceStore writes every device change through to store; call Load
// to refill the manager from it when the backend starts.
func WithDeviceStore(store DeviceStore) StateManagerOption {
	return func(sm *StateManager) {
		sm.store = store
	}
}

// Load refills the manager from its DeviceStore: every stored device is
// registered by ID and MAC address in the state it was stored in. Without a
// store Load does nothing.
func (sm *StateManager) Load(ctx context.Context) error {
	if sm.store == nil {
		return nil
	}
	devices, err := sm.store.List(ctx)
	if err != nil {
		return fmt.Errorf("pxe: load devices from store: %w", err)
	}
	// Every record is validated before either index is filled: a record
	// skipped here would leave its MAC free for a fresh registration that
	// replaces it at the same key (#2081 Codex round 25).
	for i, device := range devices {
		switch {
		case device == nil:
			return fmt.Errorf("pxe: load devices from store: record %d is empty: %w", i, ErrMalformedStoredDevice)
		case device.ID == "":
			return fmt.Errorf("pxe: load devices from store: record %d (MAC %s) has no ID: %w", i, device.MACAddress, ErrMalformedStoredDevice)
		case len(device.MACAddress) == 0:
			return fmt.Errorf("pxe: load devices from store: device %s has no MAC address: %w", device.ID, ErrMalformedStoredDevice)
		}
	}
	for _, device := range devices {
		sm.devices.Store(device.ID, &deviceEntry{device: device, version: 1})
		sm.byMAC.Store(device.MACAddress.String(), device.ID)
	}
	return nil
}

// persistLocked writes the device's current entry, or deletes its record
// when the device is gone. The caller holds storeMu.
func (sm *StateManager) persistLocked(deviceID string) error {
	ctx := context.Background()
	if entryVal, ok := sm.devices.Load(deviceID); ok {
		if err := sm.store.Put(ctx, entryVal.(*deviceEntry).device); err != nil {
			return fmt.Errorf("pxe: store device %s: %w", deviceID, err)
		}
		return nil
	}
	if err := sm.store.Delete(ctx, deviceID); err != nil {
		return fmt.Errorf("pxe: delete stored device %s: %w", deviceID, err)
	}
	return nil
}

// commit replaces the device's entry old with next, writing next to the
// store first (#2081 Codex): a failed write leaves memory unchanged, so the
// caller can retry the whole operation. It reports false with no error when
// another writer replaced old first; the caller reloads and retries.
func (sm *StateManager) commit(deviceID string, old, next *deviceEntry) (bool, error) {
	if sm.store == nil {
		return sm.devices.CompareAndSwap(deviceID, old, next), nil
	}
	sm.storeMu.Lock()
	defer sm.storeMu.Unlock()
	if cur, ok := sm.devices.Load(deviceID); !ok || cur.(*deviceEntry) != old {
		return false, nil
	}
	ctx := context.Background()
	// A failed write may still have committed (the datastore reports an
	// unknown outcome as an error), so the old record is written back
	// before the error is returned: a restart then never restores a
	// transition reported as failed (#2081 Codex round 4).
	if err := sm.store.Put(ctx, next.device); err != nil {
		err = fmt.Errorf("pxe: store device %s: %w", deviceID, err)
		if cerr := sm.store.Put(ctx, old.device); cerr != nil {
			return false, errors.Join(err, fmt.Errorf("pxe: restore stored device %s: %w", deviceID, cerr))
		}
		return false, err
	}
	if sm.devices.CompareAndSwap(deviceID, old, next) {
		return true, nil
	}
	// A writer that does not hold storeMu won the swap after the Put:
	// put the record back in step with memory before the caller retries.
	if err := sm.persistLocked(deviceID); err != nil {
		return false, err
	}
	return false, nil
}

// NewStateManager creates a new StateManager instance.
func NewStateManager(opts ...StateManagerOption) *StateManager {
	sm := newStateManager(time.Now)
	for _, opt := range opts {
		opt(sm)
	}
	return sm
}

// newStateManager creates a state manager that stamps devices and events with
// the time from now, so tests can drive the clock.
func newStateManager(now func() time.Time) *StateManager {
	return &StateManager{
		handlers: make([]EventHandler, 0),
		now:      now,
	}
}

// IsValidTransition checks if a state transition from one state to another is valid.
func IsValidTransition(from, to ProvisioningState) bool {
	allowed, exists := ValidTransitions[from]
	if !exists {
		return false
	}
	for _, state := range allowed {
		if state == to {
			return true
		}
	}
	return false
}

// Register adds a device to the state manager.
// Returns an error if the device has an invalid MAC address or already exists.
func (sm *StateManager) Register(device *DeviceInfo) error {
	if device == nil {
		return ErrInvalidMACAddress{Reason: "device is nil"}
	}

	if len(device.MACAddress) == 0 {
		return ErrInvalidMACAddress{Reason: "MAC address is empty"}
	}

	if device.ID == "" {
		return ErrInvalidMACAddress{Reason: "device ID is empty"}
	}

	macKey := device.MACAddress.String()

	// With a store, registrations hold storeMu from the duplicate checks
	// to the indexing, so the record is written before the device becomes
	// visible: a failed write leaves both indexes empty and a retry
	// registers the device again (#2081 Codex).
	if sm.store != nil {
		sm.storeMu.Lock()
		defer sm.storeMu.Unlock()
	}

	// Check for existing device by MAC address
	if existingID, loaded := sm.byMAC.Load(macKey); loaded {
		return ErrDeviceAlreadyExists{
			DeviceID:   existingID.(string),
			MACAddress: macKey,
		}
	}

	// Check for existing device by ID
	if _, loaded := sm.devices.Load(device.ID); loaded {
		return ErrDeviceAlreadyExists{DeviceID: device.ID}
	}

	// Set timestamps if not already set
	now := sm.now()
	if device.CreatedAt.IsZero() {
		device.CreatedAt = now
	}
	if device.UpdatedAt.IsZero() {
		device.UpdatedAt = now
	}
	if device.StateChangedAt.IsZero() {
		device.StateChangedAt = now
	}

	// The manager keeps its own copy: the caller's pointer (and what
	// RegisterDevice returns) can be changed without a store write or an
	// event, and must not reach the managed record (#2081 Codex round 25).
	device = copyDeviceInfo(device)

	// Create entry with initial version
	entry := &deviceEntry{
		device:  device,
		version: 1,
	}

	if sm.store != nil {
		if err := sm.store.Put(context.Background(), device); err != nil {
			err = fmt.Errorf("pxe: store device %s: %w", device.ID, err)
			// A failed write may still have committed, so the record is
			// deleted again: a restart never restores a registration
			// reported as failed (#2081 Codex round 4).
			if cerr := sm.store.Delete(context.Background(), device.ID); cerr != nil {
				return errors.Join(err, fmt.Errorf("pxe: remove stored device %s: %w", device.ID, cerr))
			}
			return err
		}
	}

	// Store device in both maps
	// Use LoadOrStore to handle potential race conditions
	if _, loaded := sm.devices.LoadOrStore(device.ID, entry); loaded {
		if sm.store != nil {
			_ = sm.persistLocked(device.ID)
		}
		return ErrDeviceAlreadyExists{DeviceID: device.ID}
	}

	if existingID, loaded := sm.byMAC.LoadOrStore(macKey, device.ID); loaded {
		// Clean up the device entry since MAC was already registered
		sm.devices.Delete(device.ID)
		if sm.store != nil {
			_ = sm.persistLocked(device.ID)
		}
		return ErrDeviceAlreadyExists{
			DeviceID:   existingID.(string),
			MACAddress: macKey,
		}
	}

	return nil
}

// Unregister removes a device from the state manager.
// Returns an error if the device is not found.
func (sm *StateManager) Unregister(deviceID string) error {
	if deviceID == "" {
		return ErrDeviceNotFound{DeviceID: deviceID}
	}

	// With a datastore, storeMu is taken before the device is looked up
	// and stays held until the device is out of both maps: a concurrent
	// Unregister that loaded the entry earlier would otherwise, after the
	// first call removed it, write the stale record back when its own
	// Delete fails (#2081 Codex round 19). A concurrent persist likewise
	// cannot Put the device back after the delete.
	if sm.store != nil {
		sm.storeMu.Lock()
		defer sm.storeMu.Unlock()
	}

	entryVal, loaded := sm.devices.Load(deviceID)
	if !loaded {
		return ErrDeviceNotFound{DeviceID: deviceID}
	}

	entry := entryVal.(*deviceEntry)
	macKey := entry.device.MACAddress.String()

	// Delete the stored record first: if the datastore delete fails the
	// device stays registered, so a later Unregister retries it instead of
	// leaving a stale record that would restore the device on restart.
	// A failed delete may still have committed (the datastore reports an
	// unknown outcome as an error), so the record is written back before
	// the error is returned and the store matches memory again (#2081
	// Codex round 4). The device is still registered here: the store lock
	// has been held since the lookup.
	if sm.store != nil {
		if err := sm.store.Delete(context.Background(), deviceID); err != nil {
			err = fmt.Errorf("pxe: delete stored device %s: %w", deviceID, err)
			cur, ok := sm.devices.Load(deviceID)
			if !ok {
				return err
			}
			if cerr := sm.store.Put(context.Background(), cur.(*deviceEntry).device); cerr != nil {
				return errors.Join(err, fmt.Errorf("pxe: restore stored device %s: %w", deviceID, cerr))
			}
			return err
		}
	}

	// Remove from both maps
	sm.devices.Delete(deviceID)
	sm.byMAC.Delete(macKey)

	return nil
}

// Get retrieves a device by its ID.
// Returns a copy of the device to prevent external modification.
func (sm *StateManager) Get(deviceID string) (*DeviceInfo, error) {
	if deviceID == "" {
		return nil, ErrDeviceNotFound{DeviceID: deviceID}
	}

	entryVal, loaded := sm.devices.Load(deviceID)
	if !loaded {
		return nil, ErrDeviceNotFound{DeviceID: deviceID}
	}

	entry := entryVal.(*deviceEntry)
	return copyDeviceInfo(entry.device), nil
}

// GetByMAC retrieves a device by its MAC address.
// Returns a copy of the device to prevent external modification.
func (sm *StateManager) GetByMAC(mac net.HardwareAddr) (*DeviceInfo, error) {
	if len(mac) == 0 {
		return nil, ErrInvalidMACAddress{Reason: "MAC address is empty"}
	}

	macKey := mac.String()
	deviceIDVal, loaded := sm.byMAC.Load(macKey)
	if !loaded {
		return nil, ErrDeviceNotFound{MACAddress: macKey}
	}

	deviceID := deviceIDVal.(string)
	return sm.Get(deviceID)
}

// List returns devices matching the provided filter.
// If filter is nil, all devices are returned.
func (sm *StateManager) List(filter *DeviceFilter) []*DeviceInfo {
	var results []*DeviceInfo
	offset := 0
	count := 0

	sm.devices.Range(func(key, value interface{}) bool {
		entry := value.(*deviceEntry)
		device := entry.device

		// Apply filter if provided
		if filter != nil {
			if !filter.Matches(device) {
				return true // Continue iteration
			}

			// Handle offset
			if filter.Offset > 0 && offset < filter.Offset {
				offset++
				return true
			}

			// Handle limit
			if filter.Limit > 0 && count >= filter.Limit {
				return false // Stop iteration
			}
		}

		results = append(results, copyDeviceInfo(device))
		count++
		return true
	})

	return results
}

// Transition changes a device's state and emits an event.
// Returns an error if the device is not found or the transition is invalid.
func (sm *StateManager) Transition(deviceID string, newState ProvisioningState, reason string) error {
	return sm.transition(deviceID, newState, reason, nil)
}

// TransitionWithUpdate moves the device to newState and applies update to
// the same record, so the lifecycle state and the fields that go with it
// (the enforced VLAN) reach the store in one write (#2081 Codex). When the
// write fails neither change is made and the error is returned.
func (sm *StateManager) TransitionWithUpdate(deviceID string, newState ProvisioningState, reason string, update func(*DeviceInfo)) error {
	return sm.transition(deviceID, newState, reason, update)
}

func (sm *StateManager) transition(deviceID string, newState ProvisioningState, reason string, update func(*DeviceInfo)) error {
	if deviceID == "" {
		return ErrDeviceNotFound{DeviceID: deviceID}
	}

	if !newState.IsValid() {
		return ErrInvalidState{
			DeviceID: deviceID,
			State:    string(newState),
			Reason:   "unknown state",
		}
	}

	entryVal, loaded := sm.devices.Load(deviceID)
	if !loaded {
		return ErrDeviceNotFound{DeviceID: deviceID}
	}

	entry := entryVal.(*deviceEntry)
	currentState := entry.device.State

	// Validate the transition
	if !IsValidTransition(currentState, newState) {
		return ErrInvalidStateTransition{
			DeviceID:  deviceID,
			FromState: string(currentState),
			ToState:   string(newState),
			Reason:    "transition not allowed",
		}
	}

	// Update state atomically using CAS pattern
	for {
		currentEntry := entry
		currentVersion := currentEntry.version

		// Create updated device
		now := sm.now()
		updatedDevice := copyDeviceInfo(currentEntry.device)
		// A committed transition completes whatever switch change was
		// pending; update may set a new marker (#2081 Codex round 25).
		updatedDevice.PendingOperation = PendingNone
		if update != nil {
			update(updatedDevice)
		}
		updatedDevice.State = newState
		updatedDevice.StateReason = reason
		updatedDevice.UpdatedAt = now
		updatedDevice.StateChangedAt = now

		// The transition event is stored on the device with the swap, so
		// GetEvents lists it (#1694); it is emitted only once the swap wins.
		event := sm.createTransitionEvent(deviceID, currentState, newState, reason)
		updatedDevice.Events = append(updatedDevice.Events, event)

		// Create new entry with incremented version
		newEntry := &deviceEntry{
			device:  updatedDevice,
			version: currentVersion + 1,
		}

		// Write the record, then swap it in: a failed write leaves memory
		// as it was, so a retry repeats the whole transition (#2081 Codex).
		swapped, err := sm.commit(deviceID, currentEntry, newEntry)
		if err != nil {
			return err
		}
		if swapped {
			// Handlers get their own copy: they run concurrently with
			// readers of the stored event.
			emitted := *event
			emitted.Details = maps.Clone(event.Details)
			sm.emitEvent(&emitted)
			return nil
		}

		// Reload and retry if CAS failed
		entryVal, loaded = sm.devices.Load(deviceID)
		if !loaded {
			return ErrDeviceNotFound{DeviceID: deviceID}
		}
		entry = entryVal.(*deviceEntry)

		// Re-validate transition with new state
		if entry.device.State != currentState {
			if !IsValidTransition(entry.device.State, newState) {
				return ErrInvalidStateTransition{
					DeviceID:  deviceID,
					FromState: string(entry.device.State),
					ToState:   string(newState),
					Reason:    "transition not allowed after concurrent modification",
				}
			}
			currentState = entry.device.State
		}
	}
}

// UpdateDevice applies an update function to a device using CAS-style semantics.
// The function is called with a copy of the device, and changes are persisted
// only if no concurrent modification occurred.
func (sm *StateManager) UpdateDevice(deviceID string, fn func(*DeviceInfo) error) error {
	if deviceID == "" {
		return ErrDeviceNotFound{DeviceID: deviceID}
	}

	if fn == nil {
		return ErrInvalidConfiguration{Field: "update function", Reason: "function is nil"}
	}

	const maxRetries = 10

	for attempt := 0; attempt < maxRetries; attempt++ {
		entryVal, loaded := sm.devices.Load(deviceID)
		if !loaded {
			return ErrDeviceNotFound{DeviceID: deviceID}
		}

		entry := entryVal.(*deviceEntry)
		currentVersion := entry.version

		// Create a copy for the update function
		updatedDevice := copyDeviceInfo(entry.device)

		// Apply the update function
		if err := fn(updatedDevice); err != nil {
			return err
		}

		// Update timestamp
		updatedDevice.UpdatedAt = sm.now()

		// Create new entry with incremented version
		newEntry := &deviceEntry{
			device:  updatedDevice,
			version: currentVersion + 1,
		}

		// Attempt atomic swap
		// Write the record first: a failed write leaves memory unchanged,
		// so the caller can retry (#2081).
		swapped, err := sm.commit(deviceID, entry, newEntry)
		if err != nil {
			return err
		}
		if swapped {
			return nil
		}
		// CAS failed, retry
	}

	return ErrMaxRetriesExceeded{
		Operation:  "UpdateDevice",
		MaxRetries: maxRetries,
		Reason:     "concurrent modification prevented update",
	}
}

// RegisterEventHandler adds an event handler to receive provisioning events.
func (sm *StateManager) RegisterEventHandler(handler EventHandler) {
	if handler == nil {
		return
	}

	sm.handlersMu.Lock()
	sm.handlers = append(sm.handlers, handler)
	sm.handlersMu.Unlock()
}

// emitEvent notifies all registered handlers of an event.
// Each handler is invoked in its own goroutine to prevent blocking.
func (sm *StateManager) emitEvent(event *ProvisioningEvent) {
	if event == nil {
		return
	}

	sm.handlersMu.RLock()
	handlers := make([]EventHandler, len(sm.handlers))
	copy(handlers, sm.handlers)
	sm.handlersMu.RUnlock()

	ctx := context.Background()
	for _, handler := range handlers {
		go handler.OnEvent(ctx, event)
	}
}

// Count returns the total number of devices being tracked.
func (sm *StateManager) Count() int {
	var count int64
	sm.devices.Range(func(key, value interface{}) bool {
		atomic.AddInt64(&count, 1)
		return true
	})
	return int(atomic.LoadInt64(&count))
}

// CountByState returns the number of devices in a specific provisioning state.
func (sm *StateManager) CountByState(state ProvisioningState) int {
	var count int64
	sm.devices.Range(func(key, value interface{}) bool {
		entry := value.(*deviceEntry)
		if entry.device.State == state {
			atomic.AddInt64(&count, 1)
		}
		return true
	})
	return int(atomic.LoadInt64(&count))
}

// createTransitionEvent creates a ProvisioningEvent for a state transition.
func (sm *StateManager) createTransitionEvent(deviceID string, fromState, toState ProvisioningState, reason string) *ProvisioningEvent {
	eventType := stateToEventType(toState)

	event := &ProvisioningEvent{
		ID:        uuid.New().String(),
		DeviceID:  deviceID,
		Timestamp: sm.now(),
		EventType: eventType,
		FromState: fromState,
		ToState:   toState,
		Details:   make(map[string]string),
	}

	if reason != "" {
		event.Details["reason"] = reason
	}

	// Set error field for failure states
	if toState == StateFailed || toState == StateQuarantined {
		event.Error = reason
	}

	return event
}

// stateToEventType maps a provisioning state to the corresponding event type.
func stateToEventType(state ProvisioningState) ProvisioningEventType {
	switch state {
	case StateDiscovered:
		return EventDeviceDiscovered
	case StateBooting:
		return EventPXEBootStarted
	case StateInstalling:
		return EventInstallStarted
	case StateInstallComplete:
		return EventInstallCompleted
	case StateEnrolling:
		return EventEnrollmentStarted
	case StateEnrolled:
		return EventEnrollmentCompleted
	case StateAuthorizing:
		return EventAuthorizationStarted
	case StateAuthorized:
		return EventAuthorizationCompleted
	case StateQuarantined:
		return EventQuarantined
	case StateFailed:
		return EventFailed
	default:
		return EventDeviceDiscovered
	}
}

// copyDeviceInfo creates a deep copy of a DeviceInfo struct.
func copyDeviceInfo(src *DeviceInfo) *DeviceInfo {
	if src == nil {
		return nil
	}

	dst := &DeviceInfo{
		ID:                src.ID,
		PortID:            src.PortID,
		State:             src.State,
		StateReason:       src.StateReason,
		Profile:           src.Profile, // Shallow copy - profiles should be immutable
		CertificateSerial: src.CertificateSerial,
		IDevIDFingerprint: src.IDevIDFingerprint,
		CurrentVLAN:       src.CurrentVLAN,
		TargetVLAN:        src.TargetVLAN,
		PendingOperation:  src.PendingOperation,
		CreatedAt:         src.CreatedAt,
		UpdatedAt:         src.UpdatedAt,
		StateChangedAt:    src.StateChangedAt,
		RetryCount:        src.RetryCount,
	}

	// Copy MAC address
	if len(src.MACAddress) > 0 {
		dst.MACAddress = make(net.HardwareAddr, len(src.MACAddress))
		copy(dst.MACAddress, src.MACAddress)
	}

	// Copy events slice
	if len(src.Events) > 0 {
		dst.Events = make([]*ProvisioningEvent, len(src.Events))
		for i, event := range src.Events {
			if event != nil {
				eventCopy := *event
				if event.Details != nil {
					eventCopy.Details = make(map[string]string, len(event.Details))
					for k, v := range event.Details {
						eventCopy.Details[k] = v
					}
				}
				dst.Events[i] = &eventCopy
			}
		}
	}

	return dst
}
