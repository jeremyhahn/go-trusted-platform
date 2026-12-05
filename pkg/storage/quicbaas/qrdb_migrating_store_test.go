package quicbaas

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"time"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// startRealQRDBStore returns the store the production factory adopts: the
// embedded QuicBaaS client's DataStore(), not a test store.
func startRealQRDBStore(t *testing.T) quicbaassdk.QRDBKVStore {
	t.Helper()
	ctx := context.Background()
	f, err := NewFactory(TestConfig(t), logging.DefaultLogger(), nil)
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
	store, err := f.sdkClient.Client().DataStore()
	if err != nil {
		t.Fatalf("data store: %v", err)
	}
	return store
}

func mustPut(t *testing.T, store quicbaassdk.QRDBKVStore, key, value string) {
	t.Helper()
	if err := store.Put(context.Background(), key, []byte(value)); err != nil {
		t.Fatalf("put %q: %v", key, err)
	}
}

func mustGet(t *testing.T, store quicbaassdk.QRDBKVStore, key string) []byte {
	t.Helper()
	v, err := store.Get(context.Background(), key)
	if err != nil {
		t.Fatalf("get %q: %v", key, err)
	}
	return v
}

func mustExist(t *testing.T, store quicbaassdk.QRDBKVStore, key string, want bool) {
	t.Helper()
	got, err := store.Exists(context.Background(), key)
	if err != nil {
		t.Fatalf("exists %q: %v", key, err)
	}
	if got != want {
		t.Fatalf("exists %q = %v, want %v", key, got, want)
	}
}

// racingRealKVStore forwards every call to the real store and, the first time
// the rewrite asks whether the facade key exists, lets another writer create
// that key right after the answer: the window between Exists and the create.
type racingRealKVStore struct {
	quicbaassdk.QRDBKVStore
	facadeKey string
	value     []byte
	once      sync.Once
}

func (s *racingRealKVStore) Exists(ctx context.Context, key string) (bool, error) {
	exists, err := s.QRDBKVStore.Exists(ctx, key)
	if err == nil && key == s.facadeKey {
		s.once.Do(func() { err = s.Put(ctx, key, s.value) })
	}
	return exists, err
}

func TestRewriteRawKVKeys_RealStoreNeverOverwritesConcurrentFacadeCreate(t *testing.T) {
	real := startRealQRDBStore(t)
	if _, ok := real.(putIfAbsentKVStore); ok {
		t.Fatalf("real store %T offers PutIfAbsent; this test covers the store without a guarded create", real)
	}
	rawKey := entityTypeUser + ":7101"
	facadeKey := entityTypeUser + "/7101"
	mustPut(t, real, rawKey, `{"id":7101,"name":"raw"}`)
	other := `{"id":7101,"name":"other writer"}`
	store := &racingRealKVStore{QRDBKVStore: real, facadeKey: facadeKey, value: []byte(other)}

	_, err := RewriteRawKVKeys(context.Background(), store, entityTypeUser)
	if err == nil {
		t.Fatal("rewrite raced by another writer returned nil, want a fail-closed error")
	}
	if got := string(mustGet(t, real, facadeKey)); got != other {
		t.Fatalf("facade key %q = %q, the other writer's record %q was overwritten", facadeKey, got, other)
	}
	mustExist(t, real, rawKey, true)
}

func TestRewriteRawKVKeys_RealStoreFailsClosedWithoutGuardedCreate(t *testing.T) {
	real := startRealQRDBStore(t)
	rawKey := entityTypeUser + ":7102"
	mustPut(t, real, rawKey, `{"id":7102}`)

	_, err := RewriteRawKVKeys(context.Background(), real, entityTypeUser)
	var guarded *GuardedCreateUnavailableError
	if !errors.As(err, &guarded) {
		t.Fatalf("err = %v, want *GuardedCreateUnavailableError", err)
	}
	if guarded.FacadeKey != entityTypeUser+"/7102" || guarded.RawKey != rawKey {
		t.Fatalf("error names %q/%q, want %q/%q", guarded.FacadeKey, guarded.RawKey, entityTypeUser+"/7102", rawKey)
	}
	mustExist(t, real, entityTypeUser+"/7102", false)
	mustExist(t, real, rawKey, true)
}

// exerciseMigrating runs a Get, a Put and a Scan through the migrating store
// and fails the test when any of them returns an error.
func exerciseMigrating(t *testing.T, m *migratingKVStore, key string) {
	t.Helper()
	ctx := context.Background()
	if _, err := m.Get(ctx, key); err != nil {
		t.Fatalf("Get through the migrating store: %v", err)
	}
	if err := m.Put(ctx, key, []byte(`{"id":1}`)); err != nil {
		t.Fatalf("Put through the migrating store: %v", err)
	}
	if err := m.Scan(ctx, entityTypeUser+"/", func(string, []byte) error { return nil }); err != nil {
		t.Fatalf("Scan through the migrating store: %v", err)
	}
}

func TestMigratingKVStore_TenantScopedRecordLeftInPlace(t *testing.T) {
	real := startRealQRDBStore(t)
	const value = `{"id":7201}`
	rawKey := entityTypeUser + ":7201"
	facadeKey := entityTypeUser + "/7201"
	tenantKey := rawKVTenantPrefix + "tenant-a:" + entityTypeUser + ":7202"
	mustPut(t, real, rawKey, value)
	mustPut(t, real, facadeKey, value)
	mustPut(t, real, tenantKey, `{"id":7202}`)

	m := newMigratingKVStore(real, logging.DefaultLogger(), entityTypeUser)
	exerciseMigrating(t, m, entityTypeUser+"/7203")

	// The real store has no guarded create, so the rewrite never runs: the
	// raw duplicate stays, shadowed by its facade record.
	mustExist(t, real, rawKey, true)
	mustExist(t, real, tenantKey, true)
	got, err := m.Get(context.Background(), facadeKey)
	require.NoError(t, err)
	assert.Equal(t, value, string(got))
}

func TestMigratingKVStore_ServesWhenRewriteFailsClosed(t *testing.T) {
	real := startRealQRDBStore(t)
	rawKey := entityTypeUser + ":7301"
	mustPut(t, real, rawKey, `{"id":7301}`)

	m := newMigratingKVStore(real, logging.DefaultLogger(), entityTypeUser)
	exerciseMigrating(t, m, entityTypeUser+"/7302")
	exerciseMigrating(t, m, entityTypeUser+"/7303")

	mustExist(t, real, rawKey, true)
	mustExist(t, real, entityTypeUser+"/7301", false)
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

	err = m.Put(ctx, entityTypeUser+"/7402", []byte(`{"id":7402,"taken":true}`))
	assert.ErrorIs(t, err, errFacadeConflict)
	assert.Equal(t, `{"id":7402}`, string(store.data[entityTypeUser+":7402"]))
	_, ok = store.data[entityTypeUser+"/7402"]
	assert.False(t, ok, "a refused create wrote the facade key")

	require.NoError(t, m.Put(ctx, entityTypeUser+"/7401", []byte(`{"id":7401,"v":2}`)))
	assert.Equal(t, `{"id":7401,"v":2}`, string(store.data[entityTypeUser+"/7401"]))
	_, ok = store.data[entityTypeUser+":7401"]
	assert.False(t, ok, "the raw key stayed after the update")
}
