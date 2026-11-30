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
	"fmt"
	"sync"
	"testing"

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
