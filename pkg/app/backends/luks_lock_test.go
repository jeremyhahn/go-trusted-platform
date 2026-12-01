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

package backends

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/jeremyhahn/go-luks2/pkg/luks2"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/daemon"
)

// go-luks2 holds its header lock for one call only, so the backend's
// snapshot, AddKey and detectNewSlot sequence must be serialized per volume:
// concurrent enrolments on one volume each get their own keyslot.
func TestLUKSBackend_ConcurrentEnrollmentGetsDistinctSlots(t *testing.T) {
	const n = 4
	device := newLUKSImage(t)
	b := newTestLUKSBackend()

	passphrases := make([]string, n)
	slots := make([]int32, n)
	errs := make([]error, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		passphrases[i] = fmt.Sprintf("concurrent-pass-%d", i)
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			res, err := b.EnrollPassphrase(context.Background(), &daemon.LUKSEnrollPassphraseRequest{
				Device:             device,
				ExistingPassphrase: testLUKSPassphrase,
				NewPassphrase:      passphrases[i],
			})
			errs[i] = err
			if res != nil {
				slots[i] = res.Slot
			}
		}(i)
	}
	close(start)
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("EnrollPassphrase %d: %v", i, err)
		}
	}
	ids := keyslotIDs(t, device)
	seen := make(map[int32]int, n)
	for i, slot := range slots {
		if j, dup := seen[slot]; dup {
			t.Fatalf("enrolments %d and %d both reported slot %d (slots %v)", j, i, slot, slots)
		}
		seen[slot] = i
		if !ids[int(slot)] {
			t.Fatalf("enrolment %d reported slot %d, not on the volume (%v)", i, slot, ids)
		}
	}
	for i, p := range passphrases {
		if err := luks2.TestKey(device, []byte(p)); err != nil {
			t.Fatalf("passphrase %d does not open the volume: %v", i, err)
		}
	}
}

func TestLUKSVolumeKey_AliasesShareOneKey(t *testing.T) {
	device := newLUKSImage(t)
	alias := filepath.Join(t.TempDir(), "by-uuid-alias")
	if err := os.Symlink(device, alias); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if got, want := luksVolumeKey(alias), luksVolumeKey(device); got != want {
		t.Fatalf("luksVolumeKey(alias) = %q, luksVolumeKey(device) = %q, want equal", got, want)
	}
}

func TestLUKSBackend_LockDeviceCancelWhileHeld(t *testing.T) {
	device := newLUKSImage(t)
	b := newTestLUKSBackend()

	unlock, err := b.lockDevice(context.Background(), device)
	if err != nil {
		t.Fatalf("first lockDevice: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	timer := time.AfterFunc(50*time.Millisecond, cancel)
	defer timer.Stop()
	waiter, err := b.lockDevice(ctx, device)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("waiting lockDevice error = %v, want context.Canceled", err)
	}
	if waiter != nil {
		t.Fatal("waiting lockDevice returned a release after its context ended")
	}

	unlock()
	again, err := b.lockDevice(context.Background(), device)
	if err != nil {
		t.Fatalf("lockDevice after release: %v", err)
	}
	again()
}

// TestLUKSBackend_LockDeviceAcrossBackends stands two backends sharing one
// lock directory in for two processes: the second backend must wait for the
// first one's per-volume lock file, not only for its own in-process lock.
func TestLUKSBackend_LockDeviceAcrossBackends(t *testing.T) {
	device := newLUKSImage(t)
	dir := t.TempDir()
	a := newTestLUKSBackend(WithLUKSLockDir(dir))
	b := newTestLUKSBackend(WithLUKSLockDir(dir))

	unlock, err := a.lockDevice(context.Background(), device)
	if err != nil {
		t.Fatalf("backend a lockDevice: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	timer := time.AfterFunc(50*time.Millisecond, cancel)
	defer timer.Stop()
	waiter, err := b.lockDevice(ctx, device)
	if !errors.Is(err, context.Canceled) {
		if waiter != nil {
			waiter()
		}
		unlock()
		t.Fatalf("backend b lockDevice while a holds it: error = %v, want context.Canceled", err)
	}
	if waiter != nil {
		t.Fatal("backend b lockDevice returned a release after its context ended")
	}

	unlock()
	again, err := b.lockDevice(context.Background(), device)
	if err != nil {
		t.Fatalf("backend b lockDevice after a released: %v", err)
	}
	again()
}

// TestLUKSBackend_LockFileIsNotTheDevice checks the lock file is separate
// from the device: go-luks2 flocks the device itself (LOCK_NB) on every call,
// so holding our lock must leave luks2 calls on the device working.
func TestLUKSBackend_LockFileIsNotTheDevice(t *testing.T) {
	device := newLUKSImage(t)
	a := newTestLUKSBackend(WithLUKSLockDir(t.TempDir()))

	unlock, err := a.lockDevice(context.Background(), device)
	if err != nil {
		t.Fatalf("lockDevice: %v", err)
	}
	defer unlock()

	if _, err := luks2.ListKeyslots(device); err != nil {
		t.Fatalf("luks2.ListKeyslots with the volume lock held: %v", err)
	}
}
