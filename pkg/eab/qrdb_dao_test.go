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

package eab

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

// newQRDBTestStore starts a real embedded QuicBaaS factory and returns its
// qrdb data store.
func newQRDBTestStore(t *testing.T) quicbaassdk.QRDBKVStore {
	t.Helper()
	ctx := context.Background()
	f, err := quicbaas.NewFactory(quicbaas.TestConfig(t), logging.DefaultLogger(), nil)
	if err != nil {
		t.Fatalf("new factory: %v", err)
	}
	if err := f.Start(ctx); err != nil {
		t.Fatalf("start factory: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = f.Stop(stopCtx)
	})
	store, _ := f.QRDBStore()
	if store == nil {
		t.Fatal("factory returned no qrdb store after Start")
	}
	return store
}

// pinnedNoIndexService is the error the pinned go-quicbaas embedded store
// returns from RegisterEntityIndexes: its qrdb transport is built without an
// IndexService, so no entity with index tags can get a DAO on it.
const pinnedNoIndexService = "IndexServicer must not be nil"

// newQRDBTestDAO builds the DAO on store and skips the test, naming the
// blocker, while the pinned store cannot serve qrdb indexes.
// TestQRDBDAO_PinnedStoreHasNoIndexService fails once it can, and these skips
// must then go.
func newQRDBTestDAO(t *testing.T, store quicbaassdk.QRDBKVStore) *QRDBDAO {
	t.Helper()
	dao, err := NewQRDBDAO(store, logging.DefaultLogger())
	if err != nil && strings.Contains(err.Error(), pinnedNoIndexService) {
		t.Skipf("blocked (#2416): the pinned go-quicbaas embedded store has no qrdb IndexService: %v", err)
	}
	if err != nil {
		t.Fatalf("NewQRDBDAO: %v", err)
	}
	return dao
}

// TestQRDBDAO_PinnedStoreHasNoIndexService records the blocker: at the pinned
// go-quicbaas the real embedded store refuses index registration, so the
// qrdb EAB DAO cannot be built and registry.go keeps the raw-key DAO. When
// a go-quicbaas bump wires the IndexService this test fails: delete it and
// the skips in newQRDBTestDAO, and the tests below run for real.
func TestQRDBDAO_PinnedStoreHasNoIndexService(t *testing.T) {
	_, err := NewQRDBDAO(newQRDBTestStore(t), logging.DefaultLogger())
	if err == nil || !strings.Contains(err.Error(), pinnedNoIndexService) {
		t.Fatalf("NewQRDBDAO on the pinned store: got %v, want the %q blocker; the store now serves indexes, remove this test and the skips", err, pinnedNoIndexService)
	}
}

// eabCountingStore records the key of every Get and the prefix of every Scan
// and List. Embedding passes RegisterEntityIndexes and the index reads through.
type eabCountingStore struct {
	quicbaassdk.QRDBKVStore
	mu   sync.Mutex
	keys []string
}

func (s *eabCountingStore) record(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys = append(s.keys, key)
}

func (s *eabCountingStore) Get(ctx context.Context, key string) ([]byte, error) {
	s.record(key)
	return s.QRDBKVStore.Get(ctx, key)
}

func (s *eabCountingStore) Scan(ctx context.Context, prefix string, fn func(string, []byte) error) error {
	s.record("scan:" + prefix)
	return s.QRDBKVStore.Scan(ctx, prefix, func(key string, value []byte) error {
		s.record(key)
		return fn(key, value)
	})
}

func (s *eabCountingStore) List(ctx context.Context, prefix string) ([]string, error) {
	s.record("list:" + prefix)
	return s.QRDBKVStore.List(ctx, prefix)
}

func (s *eabCountingStore) recorded() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.keys...)
}

// TestQRDBDAO_FindByKeyID_RowPutBeforeDAO proves the KeyID index is built
// for a row that existed before the DAO registered its indexes (backfill),
// and that the HMAC key reads back unchanged.
func TestQRDBDAO_FindByKeyID_RowPutBeforeDAO(t *testing.T) {
	ctx := context.Background()
	store := newQRDBTestStore(t)

	cred := &EABCredential{
		ID: 4242, KeyID: "kid-before", HMACKey: []byte{0x00, 0x01, 0xfe, 0xff, 0x10},
		TenantID: "tenant-a", ExpiresAt: time.Now().Add(time.Hour).Unix(), Status: 1,
	}
	data, err := json.Marshal(cred)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Put(ctx, entityTypeEABCredential+"/"+strconv.FormatUint(cred.ID, 10), data); err != nil {
		t.Fatalf("put raw row: %v", err)
	}

	dao := newQRDBTestDAO(t, store)
	got, err := dao.FindByKeyID(ctx, "kid-before")
	if err != nil {
		t.Fatalf("FindByKeyID of a row Put before the DAO (qrdb index backfill): %v", err)
	}
	if got.ID != cred.ID || !bytes.Equal(got.HMACKey, cred.HMACKey) {
		t.Fatalf("read back %+v, want ID %d and HMACKey %x", got, cred.ID, cred.HMACKey)
	}

	_, err = dao.FindByKeyID(ctx, "kid-missing")
	var nf quicbaas.ErrNotFoundByIndex
	if !errors.As(err, &nf) {
		t.Fatalf("missing KeyID: got %v, want ErrNotFoundByIndex", err)
	}
}

// TestQRDBDAO_FindByTenantID_ReadsNoOtherTenant proves the tenant listing
// walks the TenantID index and never reads a tenant B record.
func TestQRDBDAO_FindByTenantID_ReadsNoOtherTenant(t *testing.T) {
	ctx := context.Background()
	counting := &eabCountingStore{QRDBKVStore: newQRDBTestStore(t)}
	dao := newQRDBTestDAO(t, counting)

	bKeys := map[string]bool{}
	for i := 0; i < 3; i++ {
		a := &EABCredential{KeyID: "kid-a-" + strconv.Itoa(i), TenantID: "tenant-a"}
		b := &EABCredential{KeyID: "kid-b-" + strconv.Itoa(i), TenantID: "tenant-b"}
		if err := dao.Save(ctx, a); err != nil {
			t.Fatalf("save a: %v", err)
		}
		if err := dao.Save(ctx, b); err != nil {
			t.Fatalf("save b: %v", err)
		}
		bKeys[entityTypeEABCredential+"/"+strconv.FormatUint(b.ID, 10)] = true
	}

	counting.mu.Lock()
	counting.keys = nil
	counting.mu.Unlock()

	got, err := dao.FindByTenantID(ctx, "tenant-a")
	if err != nil {
		t.Fatalf("FindByTenantID: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("FindByTenantID(tenant-a) = %d rows, want 3", len(got))
	}
	for _, c := range got {
		if c.TenantID != "tenant-a" {
			t.Fatalf("tenant-a listing returned %q row %d", c.TenantID, c.ID)
		}
	}
	for _, key := range counting.recorded() {
		if bKeys[key] || strings.HasPrefix(key, "scan:"+entityTypeEABCredential) || strings.HasPrefix(key, "list:"+entityTypeEABCredential) {
			t.Fatalf("tenant-a listing read %q (tenant B key or a type-wide scan)", key)
		}
	}
}

// TestQRDBDAO_SameKeyIDConcurrentSaves proves the unique KeyID index lets
// exactly one of two concurrent new credentials with one KeyID be stored.
// SaveIfAbsent cannot be used: it keys on the entity ID, and the pinned
// store has no PutIfAbsent (ErrAtomicWriteUnsupported).
func TestQRDBDAO_SameKeyIDConcurrentSaves(t *testing.T) {
	ctx := context.Background()
	dao := newQRDBTestDAO(t, newQRDBTestStore(t))

	var wg sync.WaitGroup
	errs := make([]error, 2)
	start := make(chan struct{})
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			errs[i] = dao.Save(ctx, &EABCredential{KeyID: "kid-race", TenantID: "tenant-" + strconv.Itoa(i)})
		}(i)
	}
	close(start)
	wg.Wait()

	ok := 0
	for _, err := range errs {
		if err == nil {
			ok++
		}
	}
	if ok != 1 {
		t.Fatalf("concurrent same-KeyID saves: %d succeeded (errors %v), want exactly 1", ok, errs)
	}
	if _, err := dao.FindByKeyID(ctx, "kid-race"); err != nil {
		t.Fatalf("FindByKeyID after the race: %v", err)
	}
}

// TestQRDBDAO_ExpirySweep proves FindExpired and DeleteExpired act only on
// expired rows and never on ExpiresAt 0 ("never").
//
// The ExpiresAt index compares values as strings: Unix seconds order
// correctly only while every value has 10 digits (2001-09-09 to 2286-11-20),
// which every value below has.
func TestQRDBDAO_ExpirySweep(t *testing.T) {
	ctx := context.Background()
	dao := newQRDBTestDAO(t, newQRDBTestStore(t))
	now := time.Unix(1_800_000_000, 0)
	rows := map[string]int64{
		"kid-never":   0,
		"kid-expired": now.Add(-time.Hour).Unix(),
		"kid-old":     now.Add(-24 * time.Hour).Unix(),
		"kid-live":    now.Add(time.Hour).Unix(),
		"kid-now":     now.Unix(),
	}
	for kid, exp := range rows {
		if exp != 0 && len(strconv.FormatInt(exp, 10)) != 10 {
			t.Fatalf("test value %d is not 10 digits", exp)
		}
		if err := dao.Save(ctx, &EABCredential{KeyID: kid, TenantID: "tenant-a", ExpiresAt: exp}); err != nil {
			t.Fatalf("save %s: %v", kid, err)
		}
	}

	expired, err := dao.FindExpired(ctx, now)
	if err != nil {
		t.Fatalf("FindExpired: %v", err)
	}
	gotKIDs := map[string]bool{}
	for _, c := range expired {
		gotKIDs[c.KeyID] = true
	}
	if len(gotKIDs) != 2 || !gotKIDs["kid-expired"] || !gotKIDs["kid-old"] {
		t.Fatalf("FindExpired = %v, want kid-expired and kid-old", gotKIDs)
	}

	n, err := dao.DeleteExpired(ctx, now)
	if err != nil || n != 2 {
		t.Fatalf("DeleteExpired = %d, %v; want 2", n, err)
	}
	for _, kid := range []string{"kid-never", "kid-live", "kid-now"} {
		if _, err := dao.FindByKeyID(ctx, kid); err != nil {
			t.Fatalf("%s gone after DeleteExpired: %v", kid, err)
		}
	}
	for _, kid := range []string{"kid-expired", "kid-old"} {
		if _, err := dao.FindByKeyID(ctx, kid); err == nil {
			t.Fatalf("%s still present after DeleteExpired", kid)
		}
	}
}
