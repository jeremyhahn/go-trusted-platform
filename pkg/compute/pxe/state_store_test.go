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
	"reflect"
	"runtime"
	"sync"
	"testing"
)

// fakeDeviceStore is an in-memory DeviceStore standing in for the
// deployment datastore (#2028): it outlives the StateManagers built over it.
type fakeDeviceStore struct {
	mu      sync.Mutex
	devices map[string]*DeviceInfo
	// putErr, when set, fails the next Put once (a transient outage).
	putErr error
	// putStoredErr, when set, makes the next Put store the device and then
	// return this error once (a write whose outcome is unknown: it
	// committed, the caller saw an error).
	putStoredErr error
	// deleteErr, when set, fails every Delete (a datastore outage).
	deleteErr error
	// deleteStoredErr, when set, makes the next Delete remove the record and
	// then return this error once.
	deleteStoredErr error
	// deleteStarted and deleteGate, when set, make Delete signal its start
	// and wait for the gate before it removes the record.
	deleteStarted chan struct{}
	deleteGate    chan struct{}
}

func newFakeDeviceStore() *fakeDeviceStore {
	return &fakeDeviceStore{devices: make(map[string]*DeviceInfo)}
}

func (f *fakeDeviceStore) Put(_ context.Context, device *DeviceInfo) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.putErr; err != nil {
		f.putErr = nil
		return err
	}
	if err := f.putStoredErr; err != nil {
		f.putStoredErr = nil
		f.devices[device.ID] = copyDeviceInfo(device)
		return err
	}
	f.devices[device.ID] = copyDeviceInfo(device)
	return nil
}

func (f *fakeDeviceStore) Delete(_ context.Context, deviceID string) error {
	f.mu.Lock()
	started, gate := f.deleteStarted, f.deleteGate
	f.deleteStarted, f.deleteGate = nil, nil
	f.mu.Unlock()
	if started != nil {
		close(started)
	}
	if gate != nil {
		<-gate
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.deleteErr != nil {
		return f.deleteErr
	}
	if err := f.deleteStoredErr; err != nil {
		f.deleteStoredErr = nil
		delete(f.devices, deviceID)
		return err
	}
	delete(f.devices, deviceID)
	return nil
}

func (f *fakeDeviceStore) List(_ context.Context) ([]*DeviceInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]*DeviceInfo, 0, len(f.devices))
	for _, d := range f.devices {
		out = append(out, copyDeviceInfo(d))
	}
	return out, nil
}

// TestStateManager_RestartOverDeviceStore registers a device, moves it
// through a transition, bumps its retry count and binds its identity, then
// builds a new StateManager over the same store: after Load the device is in
// the same state, with the same retry count, events and binding (#2028).
func TestStateManager_RestartOverDeviceStore(t *testing.T) {
	ctx := context.Background()
	store := newFakeDeviceStore()

	sm := NewStateManager(WithDeviceStore(store))
	mac, _ := net.ParseMAC("02:00:00:00:20:28")
	device := &DeviceInfo{ID: "dev-2028", MACAddress: mac, State: StateDiscovered}
	if err := sm.Register(device); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := sm.Transition("dev-2028", StateBooting, "pxe boot"); err != nil {
		t.Fatalf("Transition: %v", err)
	}
	if err := sm.UpdateDevice("dev-2028", func(d *DeviceInfo) error {
		d.RetryCount = 2
		d.IDevIDFingerprint = "0f2028"
		return nil
	}); err != nil {
		t.Fatalf("UpdateDevice: %v", err)
	}
	before, err := sm.Get("dev-2028")
	if err != nil {
		t.Fatalf("Get before restart: %v", err)
	}

	restarted := NewStateManager(WithDeviceStore(store))
	if err := restarted.Load(ctx); err != nil {
		t.Fatalf("Load: %v", err)
	}
	after, err := restarted.Get("dev-2028")
	if err != nil {
		t.Fatalf("Get after restart: %v", err)
	}
	if after.State != StateBooting || after.RetryCount != 2 || after.IDevIDFingerprint != "0f2028" {
		t.Fatalf("after restart: state %q retries %d ek %q", after.State, after.RetryCount, after.IDevIDFingerprint)
	}
	if len(after.Events) == 0 || !reflect.DeepEqual(before.Events, after.Events) {
		t.Fatalf("events not restored: before %d after %d", len(before.Events), len(after.Events))
	}
	byMAC, err := restarted.GetByMAC(mac)
	if err != nil || byMAC.ID != "dev-2028" {
		t.Fatalf("GetByMAC after restart: %v %v", byMAC, err)
	}

	// Unregister writes through too: a further restart finds no device.
	if err := restarted.Unregister("dev-2028"); err != nil {
		t.Fatalf("Unregister: %v", err)
	}
	again := NewStateManager(WithDeviceStore(store))
	if err := again.Load(ctx); err != nil {
		t.Fatalf("Load after Unregister: %v", err)
	}
	if again.Count() != 0 {
		t.Fatalf("device survived Unregister: count %d", again.Count())
	}
}

// A stored record without its ID or MAC fails Load and fills neither index,
// so a fresh registration cannot replace it (#2081 Codex round 25).
func TestStateManager_LoadMalformedRecordFails(t *testing.T) {
	mac, _ := net.ParseMAC("02:00:00:00:20:29")
	cases := map[string]*DeviceInfo{
		"missing MAC": {ID: "dev-no-mac", State: StateDiscovered},
		"missing ID":  {MACAddress: mac, State: StateDiscovered},
	}
	for name, bad := range cases {
		t.Run(name, func(t *testing.T) {
			store := newFakeDeviceStore()
			goodMAC, _ := net.ParseMAC("02:00:00:00:20:30")
			store.devices["dev-good"] = &DeviceInfo{ID: "dev-good", MACAddress: goodMAC, State: StateDiscovered}
			store.devices["bad"] = bad

			sm := NewStateManager(WithDeviceStore(store))
			err := sm.Load(context.Background())
			if !errors.Is(err, ErrMalformedStoredDevice) {
				t.Fatalf("Load: got %v, want ErrMalformedStoredDevice", err)
			}
			if sm.Count() != 0 {
				t.Fatalf("Load published %d devices before failing", sm.Count())
			}
		})
	}
}

// Register keeps its own copy: changing the caller's DeviceInfo changes
// neither a later lookup nor what a restart reloads (#2081 Codex round 25).
func TestStateManager_RegisterStoresOwnedCopy(t *testing.T) {
	store := newFakeDeviceStore()
	sm := NewStateManager(WithDeviceStore(store))
	mac, _ := net.ParseMAC("02:00:00:00:20:31")
	device := &DeviceInfo{ID: "dev-copy", MACAddress: mac, State: StateDiscovered}
	if err := sm.Register(device); err != nil {
		t.Fatalf("Register: %v", err)
	}

	device.State = StateAuthorized
	device.IDevIDFingerprint = "forged"
	device.MACAddress[5] = 0xff

	got, err := sm.Get("dev-copy")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.State != StateDiscovered || got.IDevIDFingerprint != "" || got.MACAddress.String() != "02:00:00:00:20:31" {
		t.Fatalf("lookup sees caller mutation: state %q ek %q mac %s", got.State, got.IDevIDFingerprint, got.MACAddress)
	}

	restarted := NewStateManager(WithDeviceStore(store))
	if err := restarted.Load(context.Background()); err != nil {
		t.Fatalf("Load: %v", err)
	}
	reloaded, err := restarted.Get("dev-copy")
	if err != nil {
		t.Fatalf("Get after restart: %v", err)
	}
	if reloaded.State != StateDiscovered || reloaded.IDevIDFingerprint != "" {
		t.Fatalf("reload differs: state %q ek %q", reloaded.State, reloaded.IDevIDFingerprint)
	}
}

// A datastore Delete that fails must leave the device registered, so a later
// Unregister retries the delete instead of returning ErrDeviceNotFound while
// the stale record would restore the device on the next restart.
func TestStateManager_UnregisterDeleteFailureIsRetryable(t *testing.T) {
	store := newFakeDeviceStore()
	sm := NewStateManager(WithDeviceStore(store))
	mac, _ := net.ParseMAC("02:00:00:00:20:81")
	if err := sm.Register(&DeviceInfo{ID: "dev-2081", MACAddress: mac, State: StateDiscovered}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	store.mu.Lock()
	store.deleteErr = errors.New("datastore unavailable")
	store.mu.Unlock()
	if err := sm.Unregister("dev-2081"); err == nil {
		t.Fatal("Unregister with a failing datastore Delete returned nil")
	}
	if _, err := sm.Get("dev-2081"); err != nil {
		t.Fatalf("Get after failed Unregister: %v", err)
	}
	if d, err := sm.GetByMAC(mac); err != nil || d.ID != "dev-2081" {
		t.Fatalf("GetByMAC after failed Unregister: %v %v", d, err)
	}

	store.mu.Lock()
	store.deleteErr = nil
	store.mu.Unlock()
	if err := sm.Unregister("dev-2081"); err != nil {
		t.Fatalf("Unregister retry: %v", err)
	}
	store.mu.Lock()
	_, stored := store.devices["dev-2081"]
	store.mu.Unlock()
	if stored {
		t.Fatal("datastore still holds the device after the retried Unregister")
	}
	var notFound ErrDeviceNotFound
	if _, err := sm.Get("dev-2081"); !errors.As(err, &notFound) {
		t.Fatalf("Get after Unregister: want ErrDeviceNotFound, got %v", err)
	}
}

// TestStateManager_AmbiguousTransitionPutLeavesOldRecord checks that a
// transition whose store write committed but reported an error leaves the
// store at the old record, so a restart never restores a transition that was
// reported as failed (#2081 Codex round 4 P1).
func TestStateManager_AmbiguousTransitionPutLeavesOldRecord(t *testing.T) {
	store := newFakeDeviceStore()
	sm := NewStateManager(WithDeviceStore(store))
	mac, _ := net.ParseMAC("02:00:00:00:20:82")
	if err := sm.Register(&DeviceInfo{ID: "dev-2081a", MACAddress: mac, State: StateDiscovered}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	store.mu.Lock()
	store.putStoredErr = errors.New("write outcome unknown")
	store.mu.Unlock()
	if err := sm.Transition("dev-2081a", StateBooting, "pxe boot"); err == nil {
		t.Fatal("Transition with an ambiguous datastore Put returned nil")
	}
	if d, err := sm.Get("dev-2081a"); err != nil || d.State != StateDiscovered {
		t.Fatalf("Get after failed Transition: %v %v", d, err)
	}
	if d, err := reloadFrom(t, store).Get("dev-2081a"); err != nil || d.State != StateDiscovered {
		t.Fatalf("a restart must not restore a transition reported as failed: %v %v", d, err)
	}

	if err := sm.Transition("dev-2081a", StateBooting, "pxe boot"); err != nil {
		t.Fatalf("Transition retry: %v", err)
	}
	if d, err := reloadFrom(t, store).Get("dev-2081a"); err != nil || d.State != StateBooting {
		t.Fatalf("reload after the retried Transition: %v %v", d, err)
	}
}

// TestStateManager_AmbiguousRegisterPutLeavesNoRecord checks that a
// registration whose store write committed but reported an error leaves no
// stored record.
func TestStateManager_AmbiguousRegisterPutLeavesNoRecord(t *testing.T) {
	store := newFakeDeviceStore()
	sm := NewStateManager(WithDeviceStore(store))
	mac, _ := net.ParseMAC("02:00:00:00:20:83")

	store.mu.Lock()
	store.putStoredErr = errors.New("write outcome unknown")
	store.mu.Unlock()
	if err := sm.Register(&DeviceInfo{ID: "dev-2081b", MACAddress: mac, State: StateDiscovered}); err == nil {
		t.Fatal("Register with an ambiguous datastore Put returned nil")
	}
	if n := reloadFrom(t, store).Count(); n != 0 {
		t.Fatalf("a restart must not restore a registration reported as failed: %d stored", n)
	}

	if err := sm.Register(&DeviceInfo{ID: "dev-2081b", MACAddress: mac, State: StateDiscovered}); err != nil {
		t.Fatalf("Register retry: %v", err)
	}
	if n := reloadFrom(t, store).Count(); n != 1 {
		t.Fatalf("reload after the retried Register: %d stored, want 1", n)
	}
}

// TestStateManager_AmbiguousUnregisterDeleteKeepsRecord checks that an
// unregistration whose store delete committed but reported an error puts the
// record back, so memory and store agree.
func TestStateManager_AmbiguousUnregisterDeleteKeepsRecord(t *testing.T) {
	store := newFakeDeviceStore()
	sm := NewStateManager(WithDeviceStore(store))
	mac, _ := net.ParseMAC("02:00:00:00:20:84")
	if err := sm.Register(&DeviceInfo{ID: "dev-2081c", MACAddress: mac, State: StateDiscovered}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	store.mu.Lock()
	store.deleteStoredErr = errors.New("write outcome unknown")
	store.mu.Unlock()
	if err := sm.Unregister("dev-2081c"); err == nil {
		t.Fatal("Unregister with an ambiguous datastore Delete returned nil")
	}
	if _, err := sm.Get("dev-2081c"); err != nil {
		t.Fatalf("Get after failed Unregister: %v", err)
	}
	if _, err := reloadFrom(t, store).Get("dev-2081c"); err != nil {
		t.Fatalf("the device stays registered and stored, so a retried Unregister deletes it: %v", err)
	}

	if err := sm.Unregister("dev-2081c"); err != nil {
		t.Fatalf("Unregister retry: %v", err)
	}
	if n := reloadFrom(t, store).Count(); n != 0 {
		t.Fatalf("reload after the retried Unregister: %d stored, want 0", n)
	}
}

// TestStateManager_UnregisterRacingPersist: an UpdateDevice that lands while
// Unregister's datastore delete is in flight must not write the device back
// once Unregister has removed it (#2081 Codex r1).
func TestStateManager_UnregisterRacingPersist(t *testing.T) {
	for i := 0; i < 200; i++ {
		store := newFakeDeviceStore()
		sm := NewStateManager(WithDeviceStore(store))
		mac, _ := net.ParseMAC("02:00:00:00:20:82")
		if err := sm.Register(&DeviceInfo{ID: "dev-race", MACAddress: mac, State: StateDiscovered}); err != nil {
			t.Fatalf("Register: %v", err)
		}

		started, gate := make(chan struct{}), make(chan struct{})
		store.mu.Lock()
		store.deleteStarted, store.deleteGate = started, gate
		store.mu.Unlock()

		unregistered := make(chan error, 1)
		go func() { unregistered <- sm.Unregister("dev-race") }()
		<-started

		updated := make(chan error, 1)
		go func() {
			updated <- sm.UpdateDevice("dev-race", func(d *DeviceInfo) error {
				d.StateReason = "racing update"
				return nil
			})
		}()
		// Let UpdateDevice reach the store lock Unregister holds: it
		// writes before it swaps (#2081 Codex), so it blocks there and,
		// once the delete lands, finds the device gone.
		for j := 0; j < 10; j++ {
			runtime.Gosched()
		}
		close(gate)

		if err := <-unregistered; err != nil {
			t.Fatalf("Unregister: %v", err)
		}
		if err := <-updated; err != nil {
			var notFound ErrDeviceNotFound
			if !errors.As(err, &notFound) {
				t.Fatalf("UpdateDevice: %v", err)
			}
		}

		store.mu.Lock()
		_, stored := store.devices["dev-race"]
		store.mu.Unlock()
		if stored {
			t.Fatalf("iteration %d: datastore holds the device after Unregister", i)
		}
		if _, err := sm.Get("dev-race"); err == nil {
			t.Fatalf("iteration %d: device still registered after Unregister", i)
		}
	}
}

// TestStateManager_ConcurrentUnregisterDoesNotRestoreRemovedDevice runs two
// Unregister calls on one device: the first blocks inside the store Delete
// while the second starts. The second must find the device gone under the
// store lock and never write the removed record back (#2081 Codex round 19).
func TestStateManager_ConcurrentUnregisterDoesNotRestoreRemovedDevice(t *testing.T) {
	for i := 0; i < 100; i++ {
		store := newFakeDeviceStore()
		sm := NewStateManager(WithDeviceStore(store))
		mac, _ := net.ParseMAC("02:00:00:00:20:83")
		if err := sm.Register(&DeviceInfo{ID: "dev-twice", MACAddress: mac, State: StateDiscovered}); err != nil {
			t.Fatalf("Register: %v", err)
		}

		started, gate := make(chan struct{}), make(chan struct{})
		store.mu.Lock()
		store.deleteStarted, store.deleteGate = started, gate
		store.mu.Unlock()

		first := make(chan error, 1)
		go func() { first <- sm.Unregister("dev-twice") }()
		<-started

		second := make(chan error, 1)
		go func() { second <- sm.Unregister("dev-twice") }()
		// Let the second call reach the store lock the first holds.
		for j := 0; j < 10; j++ {
			runtime.Gosched()
		}
		close(gate)

		if err := <-first; err != nil {
			t.Fatalf("iteration %d: first Unregister: %v", i, err)
		}
		// Any Delete the second call makes from here on fails, so a
		// second call that reaches the store would restore the record.
		store.mu.Lock()
		store.deleteErr = errors.New("datastore unavailable")
		store.mu.Unlock()

		err := <-second
		var notFound ErrDeviceNotFound
		if !errors.As(err, &notFound) {
			t.Fatalf("iteration %d: second Unregister = %v, want ErrDeviceNotFound", i, err)
		}

		store.mu.Lock()
		_, stored := store.devices["dev-twice"]
		store.mu.Unlock()
		if stored {
			t.Fatalf("iteration %d: datastore holds the device after Unregister", i)
		}
		if _, err := sm.Get("dev-twice"); err == nil {
			t.Fatalf("iteration %d: device registered again after Unregister", i)
		}
	}
}
