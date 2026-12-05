//go:build codec_json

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

package quicbaas

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	qbservice "github.com/jeremyhahn/go-quicbaas/pkg/service"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
)

// putRawKV stores json.Marshal(e) at key, as the raw-KV adapter path does.
func putRawKV(t *testing.T, store *countingKVStore, key string, e *qrdbTestEntity) {
	t.Helper()
	data, err := json.Marshal(e)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	store.data[key] = data
}

func rawKVKey(t *testing.T, entityType string, id uint64) string {
	t.Helper()
	key, err := qbservice.NewKeyspaceResolver().BuildKey(context.Background(), entityType, id)
	if err != nil {
		t.Fatalf("BuildKey: %v", err)
	}
	return string(key)
}

func TestRewriteRawKVKeys_SingleTenantReadBack(t *testing.T) {
	ctx := context.Background()
	store := newGuardedKVStore()
	want := map[uint64]string{101: "one", 102: "two", 103: "three"}
	for id, name := range want {
		putRawKV(t, store.countingKVStore, rawKVKey(t, "widgets", id), &qrdbTestEntity{ID: id, Name: name})
	}

	moved, err := RewriteRawKVKeys(ctx, store, "widgets")
	if err != nil || moved != 3 {
		t.Fatalf("RewriteRawKVKeys = %d, %v; want 3, nil", moved, err)
	}
	if keys := store.sortedKeys("widgets:"); len(keys) != 0 {
		t.Fatalf("raw keys left after rewrite: %q", keys)
	}

	dao, err := NewQRDBGenericDAO(store, "widgets", newQRDBTestEntity)
	if err != nil {
		t.Fatalf("NewQRDBGenericDAO: %v", err)
	}
	for id, name := range want {
		got, err := dao.Get(ctx, id)
		if err != nil || got.ID != id || got.Name != name {
			t.Fatalf("Get(%d) = %+v, %v; want {%d %s}", id, got, err, id, name)
		}
	}
	if n, err := dao.Count(ctx); err != nil || n != 3 {
		t.Fatalf("Count = %d, %v; want 3", n, err)
	}
	res, err := dao.Page(ctx, datastore.PageQuery{Page: 1, PageSize: 10})
	if err != nil || len(res.Entities) != 3 {
		t.Fatalf("Page = %+v, %v; want 3 entities", res.Entities, err)
	}
	for _, e := range res.Entities {
		if want[e.ID] != e.Name {
			t.Fatalf("Page entity %+v, want name %q", e, want[e.ID])
		}
	}

	moved, err = RewriteRawKVKeys(ctx, store, "widgets")
	if err != nil || moved != 0 {
		t.Fatalf("second RewriteRawKVKeys = %d, %v; want 0, nil", moved, err)
	}
}

func TestRewriteRawKVKeys_IdenticalFacadeKeyDeletesRaw(t *testing.T) {
	ctx := context.Background()
	store := newCountingKVStore()
	e := &qrdbTestEntity{ID: 5, Name: "same"}
	putRawKV(t, store, "widgets:5", e)
	putRawKV(t, store, "widgets/5", e)

	moved, err := RewriteRawKVKeys(ctx, store, "widgets")
	if err != nil || moved != 1 {
		t.Fatalf("RewriteRawKVKeys = %d, %v; want 1, nil", moved, err)
	}
	if _, ok := store.data["widgets:5"]; ok {
		t.Fatal("raw key kept although the facade key holds the same bytes")
	}
}

func TestRewriteRawKVKeys_ConflictFailsClosed(t *testing.T) {
	ctx := context.Background()
	store := newCountingKVStore()
	putRawKV(t, store, "widgets:5", &qrdbTestEntity{ID: 5, Name: "raw"})
	putRawKV(t, store, "widgets/5", &qrdbTestEntity{ID: 5, Name: "facade"})

	_, err := RewriteRawKVKeys(ctx, store, "widgets")
	if err == nil {
		t.Fatal("conflicting facade key accepted, want error")
	}
	for _, s := range []string{"widgets", "widgets:5", "widgets/5"} {
		if !strings.Contains(err.Error(), s) {
			t.Fatalf("error %q does not name %q", err, s)
		}
	}
	if _, ok := store.data["widgets:5"]; !ok {
		t.Fatal("raw key deleted on conflict")
	}
	var got qrdbTestEntity
	if err := json.Unmarshal(store.data["widgets/5"], &got); err != nil || got.Name != "facade" {
		t.Fatalf("facade record changed on conflict: %+v, %v", got, err)
	}
}

// racingAtomicKVStore is a countingKVStore with a guarded create, whose
// first Exists call for raceKey reports the key absent and then writes
// raceValue to it, as a writer in another process would between the
// rewrite's existence check and its create.
type racingAtomicKVStore struct {
	*countingKVStore
	raceKey   string
	raceValue []byte
	raced     bool
}

func (s *racingAtomicKVStore) Exists(ctx context.Context, key string) (bool, error) {
	if key == s.raceKey && !s.raced {
		s.raced = true
		if err := s.countingKVStore.Put(ctx, key, s.raceValue); err != nil {
			return false, err
		}
		return false, nil
	}
	return s.countingKVStore.Exists(ctx, key)
}

func (s *racingAtomicKVStore) PutIfAbsent(_ context.Context, key string, value []byte) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.data[key]; ok {
		return false, nil
	}
	s.data[key] = append([]byte(nil), value...)
	return true, nil
}

func TestRewriteRawKVKeys_ConcurrentFacadeWriteFailsClosed(t *testing.T) {
	ctx := context.Background()
	other, err := json.Marshal(&qrdbTestEntity{ID: 6, Name: "other writer"})
	if err != nil {
		t.Fatal(err)
	}
	store := &racingAtomicKVStore{countingKVStore: newCountingKVStore(), raceKey: "widgets/6", raceValue: other}
	putRawKV(t, store.countingKVStore, "widgets:6", &qrdbTestEntity{ID: 6, Name: "raw"})

	if _, err := RewriteRawKVKeys(ctx, store, "widgets"); err == nil {
		t.Fatal("concurrent facade write overwritten, want error")
	}
	if !store.raced {
		t.Fatal("race hook never ran")
	}
	if _, ok := store.data["widgets:6"]; !ok {
		t.Fatal("raw key deleted after concurrent facade write")
	}
	var got qrdbTestEntity
	if err := json.Unmarshal(store.data["widgets/6"], &got); err != nil || got.Name != "other writer" {
		t.Fatalf("facade record overwritten: %+v, %v", got, err)
	}
}

func TestRewriteRawKVKeys_AtomicStoreIdenticalConcurrentWrite(t *testing.T) {
	ctx := context.Background()
	raw := &qrdbTestEntity{ID: 7, Name: "same"}
	same, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	store := &racingAtomicKVStore{countingKVStore: newCountingKVStore(), raceKey: "widgets/7", raceValue: same}
	putRawKV(t, store.countingKVStore, "widgets:7", raw)

	if _, err := RewriteRawKVKeys(ctx, store, "widgets"); err != nil {
		t.Fatalf("identical concurrent facade write: %v", err)
	}
	if !store.raced {
		t.Fatal("race hook never ran")
	}
	if _, ok := store.data["widgets:7"]; ok {
		t.Fatal("raw key kept after identical concurrent facade write")
	}
	var got qrdbTestEntity
	if err := json.Unmarshal(store.data["widgets/7"], &got); err != nil || got.Name != "same" {
		t.Fatalf("facade record: %+v, %v", got, err)
	}
}

func TestRewriteRawKVKeys_UnrelatedKeysUntouched(t *testing.T) {
	ctx := context.Background()
	store := newCountingKVStore()
	untouched := []string{
		"gadgets:1",
		"widgets:idx:name:foo",
		"widgets:abc",
		"widgets/9",
		"__t:acme:gadgets:1",
		"__t:acme:widgets:idx:name:foo",
	}
	for _, k := range untouched {
		putRawKV(t, store, k, &qrdbTestEntity{ID: 1, Name: k})
	}

	moved, err := RewriteRawKVKeys(ctx, store, "widgets")
	if err != nil || moved != 0 {
		t.Fatalf("RewriteRawKVKeys = %d, %v; want 0, nil", moved, err)
	}
	if keys := store.sortedKeys(""); len(keys) != len(untouched) {
		t.Fatalf("keys after rewrite = %q, want %q", keys, untouched)
	}
	for _, k := range untouched {
		if _, ok := store.data[k]; !ok {
			t.Fatalf("key %q was touched", k)
		}
	}
}

// TestRewriteRawKVKeys_TenantScopedRawKeyFailsClosed: the facade serves only
// the system tenant's keyspace, so a tenant-scoped raw key of a requested
// entity type has nowhere to move; the rewrite refuses it and changes nothing.
func TestRewriteRawKVKeys_TenantScopedRawKeyLeftInPlace(t *testing.T) {
	ctx := context.Background()
	store := newCountingKVStore()
	putRawKV(t, store, "widgets:7", &qrdbTestEntity{ID: 7, Name: "system"})
	putRawKV(t, store, "widgets/7", &qrdbTestEntity{ID: 7, Name: "system"})
	putRawKV(t, store, "__t:acme:widgets:42", &qrdbTestEntity{ID: 42, Name: "tenant"})
	tenantBefore := string(store.data["__t:acme:widgets:42"])

	moved, err := RewriteRawKVKeys(ctx, store, "widgets")
	if err != nil {
		t.Fatalf("tenant-scoped raw key refused the entity type: %v", err)
	}
	if moved != 1 {
		t.Fatalf("moved = %d, want 1 (the system-keyspace record)", moved)
	}
	if _, ok := store.data["widgets:7"]; ok {
		t.Fatal("system-keyspace raw key widgets:7 not moved")
	}
	if got, ok := store.data["__t:acme:widgets:42"]; !ok || string(got) != tenantBefore {
		t.Fatal("tenant-scoped raw key __t:acme:widgets:42 not left in place")
	}
}

// TestMigratingKVStore_ReadsThroughWithoutGuardedCreate runs on a store with
// no PutIfAbsent: no rescan ever runs, raw records read through their facade
// keys (Get, Exists, Scan, List), a write to a raw record's id that was not
// read through first is refused, and an update after a read moves the record.
func TestMigratingKVStore_ReadsThroughWithoutGuardedCreate(t *testing.T) {
	ctx := context.Background()
	store := newCountingKVStore()
	store.data[entityTypeUser+":7401"] = []byte(`{"id":7401}`)
	store.data[entityTypeUser+":7402"] = []byte(`{"id":7402}`)
	store.data[entityTypeUser+"/7403"] = []byte(`{"id":7403}`)

	m := newMigratingKVStore(store, logging.DefaultLogger(), entityTypeUser)
	m.retryInterval = 0

	got, err := m.Get(ctx, entityTypeUser+"/7401")
	require.NoError(t, err)
	assert.Equal(t, `{"id":7401}`, string(got))
	ok, err := m.Exists(ctx, entityTypeUser+"/7402")
	require.NoError(t, err)
	assert.True(t, ok, "Exists misses the raw record")

	scanned := map[string]string{}
	require.NoError(t, m.Scan(ctx, entityTypeUser+"/", func(k string, v []byte) error {
		scanned[k] = string(v)
		return nil
	}))
	assert.Equal(t, map[string]string{
		entityTypeUser + "/7401": `{"id":7401}`,
		entityTypeUser + "/7402": `{"id":7402}`,
		entityTypeUser + "/7403": `{"id":7403}`,
	}, scanned)
	keys, err := m.List(ctx, entityTypeUser+"/")
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{entityTypeUser + "/7401", entityTypeUser + "/7402", entityTypeUser + "/7403"}, keys)

	store.mu.Lock()
	scansBefore := store.scans
	store.mu.Unlock()
	for i := 0; i < 3; i++ {
		_, err := m.Get(ctx, entityTypeUser+"/7403")
		require.NoError(t, err)
	}
	store.mu.Lock()
	assert.Equal(t, scansBefore, store.scans, "a store without a guarded create was rescanned")
	store.mu.Unlock()

	// Scan and List read 7402 through, so a create is refused only over a raw
	// record no read has served under its facade key.
	store.mu.Lock()
	store.data[entityTypeUser+":7404"] = []byte(`{"id":7404}`)
	store.mu.Unlock()
	err = m.Put(ctx, entityTypeUser+"/7404", []byte(`{"id":7404,"taken":true}`))
	assert.ErrorIs(t, err, errFacadeConflict)
	assert.Equal(t, `{"id":7404}`, string(store.data[entityTypeUser+":7404"]))
	_, ok = store.data[entityTypeUser+"/7404"]
	assert.False(t, ok, "a refused create wrote the facade key")

	require.NoError(t, m.Put(ctx, entityTypeUser+"/7401", []byte(`{"id":7401,"v":2}`)))
	assert.Equal(t, `{"id":7401,"v":2}`, string(store.data[entityTypeUser+"/7401"]))
	_, ok = store.data[entityTypeUser+":7401"]
	assert.False(t, ok, "the raw key stayed after the update")
}
