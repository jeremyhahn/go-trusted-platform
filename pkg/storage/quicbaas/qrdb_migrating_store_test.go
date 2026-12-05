package quicbaas

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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

// A store with no guarded create never migrates, and its facade serves the
// facade key only: the raw record is neither read nor moved.
func TestMigratingKVStore_MigrateFailsClosedWithoutGuardedCreate(t *testing.T) {
	real := startRealQRDBStore(t)
	ctx := context.Background()
	rawKey := entityTypeUser + ":7301"
	facadeKey := entityTypeUser + "/7301"
	mustPut(t, real, rawKey, `{"id":7301}`)

	m := newMigratingKVStore(real, logging.DefaultLogger(), entityTypeUser)
	assert.False(t, m.migrate(ctx), "a store with no guarded create reported the migration done")
	assert.False(t, m.migrate(ctx))
	exerciseMigrating(t, m, entityTypeUser+"/7302")

	exists, err := m.Exists(ctx, facadeKey)
	require.NoError(t, err)
	assert.False(t, exists, "a facade Exists answered from the raw key")
	mustExist(t, real, rawKey, true)
	mustExist(t, real, facadeKey, false)
}

// A facade Delete removes the facade key only; a raw record under the same id
// is not the facade's to touch.
func TestMigratingKVStore_DeleteTouchesFacadeKeyOnly(t *testing.T) {
	real := startRealQRDBStore(t)
	rawKey := entityTypeUser + ":7401"
	facadeKey := entityTypeUser + "/7401"
	mustPut(t, real, rawKey, `{"id":7401}`)
	mustPut(t, real, facadeKey, `{"id":7401,"v":2}`)

	m := newMigratingKVStore(real, logging.DefaultLogger(), entityTypeUser)
	require.NoError(t, m.Delete(context.Background(), facadeKey))

	mustExist(t, real, facadeKey, false)
	mustExist(t, real, rawKey, true)
}

// Scan and List of a facade prefix return facade keys only, and a facade Put
// writes the facade key without checking or deleting a raw key.
func TestMigratingKVStore_ScanAndListServeFacadeKeysOnly(t *testing.T) {
	real := startRealQRDBStore(t)
	ctx := context.Background()
	rawKey := entityTypeUser + ":7402"
	facadeKey := entityTypeUser + "/7403"
	mustPut(t, real, rawKey, `{"id":7402}`)
	mustPut(t, real, facadeKey, `{"id":7403}`)

	m := newMigratingKVStore(real, logging.DefaultLogger(), entityTypeUser)
	var scanned []string
	require.NoError(t, m.Scan(ctx, entityTypeUser+"/", func(k string, _ []byte) error {
		scanned = append(scanned, k)
		return nil
	}))
	assert.Equal(t, []string{facadeKey}, scanned)
	keys, err := m.List(ctx, entityTypeUser+"/")
	require.NoError(t, err)
	assert.Equal(t, []string{facadeKey}, keys)

	require.NoError(t, m.Put(ctx, entityTypeUser+"/7402", []byte(`{"id":7402,"v":2}`)))
	mustExist(t, real, entityTypeUser+"/7402", true)
	mustExist(t, real, rawKey, true)
}

// A facade Get reads the facade key and nothing else: a record under its raw
// key is never served.
func TestMigratingKVStore_GetNeverReadsRawKey(t *testing.T) {
	real := startRealQRDBStore(t)
	ctx := context.Background()
	rawKey := entityTypeUser + ":7501"
	facadeKey := entityTypeUser + "/7501"
	mustPut(t, real, rawKey, `{"id":7501}`)

	recording := &getRecordingKVStore{QRDBKVStore: real}
	m := newMigratingKVStore(recording, logging.DefaultLogger(), entityTypeUser)
	got, _ := m.Get(ctx, facadeKey)
	assert.Nil(t, got, "a facade Get served the raw record")

	recording.mu.Lock()
	defer recording.mu.Unlock()
	assert.Equal(t, []string{facadeKey}, recording.keys, "a facade Get read a second key")
}

// getRecordingKVStore forwards every call to the real store and records the
// keys Get was asked for.
type getRecordingKVStore struct {
	quicbaassdk.QRDBKVStore
	mu   sync.Mutex
	keys []string
}

func (s *getRecordingKVStore) Get(ctx context.Context, key string) ([]byte, error) {
	s.mu.Lock()
	s.keys = append(s.keys, key)
	s.mu.Unlock()
	return s.QRDBKVStore.Get(ctx, key)
}
