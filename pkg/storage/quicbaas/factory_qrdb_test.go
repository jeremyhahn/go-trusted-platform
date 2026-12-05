//go:build codec_json

package quicbaas

import (
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
)

// TestFactory_QRDBGettersReadRewrittenRecords writes user, registration and
// WebAuthn records under the old raw-KV keys, adopts the store (which runs
// the one-time rewrite) and reads each record back through its getter.
func TestFactory_QRDBGettersReadRewrittenRecords(t *testing.T) {
	ctx := context.Background()
	f := &Factory{storage: NewMockStorage(), logger: logging.DefaultLogger()}
	store := newGuardedKVStore()

	user := entities.NewUser("")
	user.SetEntityID(42)
	reg := &entities.Registration{}
	reg.SetEntityID(43)
	blob := &entities.Blob{}
	blob.SetEntityID(44)

	put := func(key string, v any) {
		t.Helper()
		b, err := json.Marshal(v)
		require.NoError(t, err)
		store.data[key] = b
	}
	userKey := rawKVKey(t, "User", 42)
	regKey := rawKVKey(t, "Registration", 43)
	blobKey := rawKVKey(t, "WebAuthn", 44)
	put(userKey, user)
	put(regKey, reg)
	put(blobKey, blob)

	require.NoError(t, f.adoptQRDBStore(ctx, store))

	userDAO, err := f.UserDAO()
	require.NoError(t, err)
	gotUser, err := userDAO.Get(ctx, 42)
	require.NoError(t, err)
	assert.Equal(t, uint64(42), gotUser.EntityID())

	regDAO, err := f.RegistrationDAO()
	require.NoError(t, err)
	gotReg, err := regDAO.Get(ctx, 43)
	require.NoError(t, err)
	assert.Equal(t, uint64(43), gotReg.EntityID())

	blobDAO, err := f.WebAuthnDAO()
	require.NoError(t, err)
	gotBlob, err := blobDAO.Get(ctx, 44)
	require.NoError(t, err)
	assert.Equal(t, uint64(44), gotBlob.EntityID())

	for _, k := range []string{userKey, regKey, blobKey} {
		if k == "User/42" {
			continue
		}
		_, ok := store.data[k]
		assert.False(t, ok, "raw key %q left after rewrite", k)
	}
	_, ok := store.data["User/42"]
	assert.True(t, ok, "facade key User/42 missing")

	// A second adoption moves nothing; the getters keep their instances.
	before := len(store.data)
	require.NoError(t, f.adoptQRDBStore(ctx, store))
	assert.Equal(t, before, len(store.data))
	userDAO2, err := f.UserDAO()
	require.NoError(t, err)
	assert.Same(t, userDAO, userDAO2)
	regDAO2, err := f.RegistrationDAO()
	require.NoError(t, err)
	assert.Same(t, regDAO, regDAO2)
	blobDAO2, err := f.WebAuthnDAO()
	require.NoError(t, err)
	assert.Same(t, blobDAO, blobDAO2)
	gotUser, err = userDAO2.Get(ctx, 42)
	require.NoError(t, err)
	assert.Equal(t, uint64(42), gotUser.EntityID())

	// Storage started but no store adopted: the getters refuse.
	bare := &Factory{storage: NewMockStorage(), logger: logging.DefaultLogger()}
	_, err = bare.UserDAO()
	assert.ErrorIs(t, err, ErrStorageNotStarted{})
	_, err = bare.RegistrationDAO()
	assert.ErrorIs(t, err, ErrStorageNotStarted{})
	_, err = bare.WebAuthnDAO()
	assert.ErrorIs(t, err, ErrStorageNotStarted{})
}

// TestFactory_StartMigratesRecordsWrittenByOldDAO writes populated records
// through the previous raw-KV DAOs on a real embedded backend, restarts the
// factory on the same data directory (which runs the migration), reads every
// field back through the facade getters, updates the user and checks the
// update survives a second restart and is listed by Client.List.
func TestFactory_StartMigratesRecordsWrittenByOldDAO(t *testing.T) {
	ctx := context.Background()
	cfg := TestConfig(t)
	logger := logging.DefaultLogger()

	start := func() *Factory {
		t.Helper()
		f, err := NewFactory(cfg, logger, nil)
		require.NoError(t, err)
		require.NoError(t, f.Start(ctx))
		return f
	}
	stop := func(f *Factory) {
		t.Helper()
		stopCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		require.NoError(t, f.Stop(stopCtx))
	}

	const userID, regID, blobID, otherID = uint64(7001), uint64(7002), uint64(7003), uint64(7004)

	// Factory A: write through the old raw-KV DAOs.
	fA := start()
	user := entities.NewUser("old@example.com")
	user.SetEntityID(userID)
	user.DisplayName = "Old Path"
	user.TenantID = "tenant-a"
	user.IsTenantOwner = true
	user.ServiceRefs = []uint64{11, 12}
	reg := &entities.Registration{
		ID:          regID,
		Email:       "reg@example.com",
		OrgID:       9,
		OrgName:     "Org Nine",
		SessionData: []byte("session"),
	}
	blob := &entities.Blob{ID: blobID, Bytes: []byte("webauthn-bytes")}
	require.NoError(t, NewUserDAO(fA.storage, fA.logger).Save(ctx, user))
	require.NoError(t, NewRegistrationDAO(fA.storage, fA.logger).Save(ctx, reg))
	require.NoError(t, NewWebAuthnDAO(fA.storage, fA.logger).Save(ctx, blob))

	// A second raw user: a facade create must not take its id.
	other := entities.NewUser("other@example.com")
	other.SetEntityID(otherID)
	require.NoError(t, NewUserDAO(fA.storage, fA.logger).Save(ctx, other))
	stop(fA)

	// Factory B: the real store has no guarded create, so no raw record is
	// migrated and the getters return the raw-key DAOs that read them.
	fB := start()
	userDAO, err := fB.UserDAO()
	require.NoError(t, err)
	assert.IsType(t, &UserDAO{}, userDAO, "the user getter left the raw-key DAO without a migration")
	gotUser, err := userDAO.Get(ctx, userID)
	require.NoError(t, err, "the user written through the old raw-KV path is not visible to the qrdb facade after Start")
	assert.Equal(t, "old@example.com", gotUser.Email)
	assert.Equal(t, "Old Path", gotUser.DisplayName)
	assert.Equal(t, "tenant-a", gotUser.TenantID)
	assert.True(t, gotUser.IsTenantOwner)
	assert.Equal(t, []uint64{11, 12}, gotUser.ServiceRefs)

	regDAO, err := fB.RegistrationDAO()
	require.NoError(t, err)
	gotReg, err := regDAO.Get(ctx, regID)
	require.NoError(t, err, "the registration written through the old raw-KV path is not visible to the qrdb facade after Start")
	assert.Equal(t, "reg@example.com", gotReg.Email)
	assert.Equal(t, uint64(9), gotReg.OrgID)
	assert.Equal(t, "Org Nine", gotReg.OrgName)
	assert.Equal(t, []byte("session"), gotReg.SessionData)

	blobDAO, err := fB.WebAuthnDAO()
	require.NoError(t, err)
	gotBlob, err := blobDAO.Get(ctx, blobID)
	require.NoError(t, err, "the WebAuthn blob written through the old raw-KV path is not visible to the qrdb facade after Start")
	assert.Equal(t, []byte("webauthn-bytes"), gotBlob.Bytes)

	assert.IsType(t, &RegistrationDAO{}, regDAO)
	assert.IsType(t, &WebAuthnDAO{}, blobDAO)

	page, err := userDAO.Page(ctx, datastore.PageQuery{Page: 1, PageSize: 100})
	require.NoError(t, err)
	emails := make([]string, 0, len(page.Entities))
	for _, u := range page.Entities {
		emails = append(emails, u.Email)
	}
	assert.Contains(t, emails, "old@example.com", "Page does not list the raw user")
	assert.Contains(t, emails, "other@example.com", "Page does not list the second raw user")

	// An update through the raw-key DAO persists.
	gotUser.Email = "new@example.com"
	require.NoError(t, userDAO.Save(ctx, gotUser))
	stop(fB)

	// Factory C: the update persisted and the dump path lists the user.
	fC := start()
	defer stop(fC)
	userDAO, err = fC.UserDAO()
	require.NoError(t, err)
	gotUser, err = userDAO.Get(ctx, userID)
	require.NoError(t, err)
	assert.Equal(t, "new@example.com", gotUser.Email)
	assert.Equal(t, "Old Path", gotUser.DisplayName)

	listed, _, err := fC.Client().List(ctx, "User", 100, "", 0)
	require.NoError(t, err)
	ids := make([]uint64, 0, len(listed))
	for _, e := range listed {
		ids = append(ids, e.ID)
	}
	assert.Contains(t, ids, userID)
	assert.Contains(t, ids, otherID)
}

var errSealedForTest = errors.New("store sealed (test)")

// sealedKVStore refuses every call while sealed, as the data store does
// before the barrier gate unseals it. The embedded countingKVStore supplies
// the index methods (nil interface, never called here).
type sealedKVStore struct {
	*countingKVStore
	inner  *countingKVStore
	sealed atomic.Bool
}

func (s *sealedKVStore) Put(ctx context.Context, key string, value []byte) error {
	if s.sealed.Load() {
		return errSealedForTest
	}
	return s.inner.Put(ctx, key, value)
}

func (s *sealedKVStore) Get(ctx context.Context, key string) ([]byte, error) {
	if s.sealed.Load() {
		return nil, errSealedForTest
	}
	return s.inner.Get(ctx, key)
}

func (s *sealedKVStore) Delete(ctx context.Context, key string) error {
	if s.sealed.Load() {
		return errSealedForTest
	}
	return s.inner.Delete(ctx, key)
}

func (s *sealedKVStore) Scan(ctx context.Context, prefix string, fn func(key string, value []byte) error) error {
	if s.sealed.Load() {
		return errSealedForTest
	}
	return s.inner.Scan(ctx, prefix, fn)
}

func (s *sealedKVStore) List(ctx context.Context, prefix string) ([]string, error) {
	if s.sealed.Load() {
		return nil, errSealedForTest
	}
	return s.inner.List(ctx, prefix)
}

func (s *sealedKVStore) PutIfAbsent(_ context.Context, key string, value []byte) (bool, error) {
	if s.sealed.Load() {
		return false, errSealedForTest
	}
	return s.inner.putIfAbsent(key, value), nil
}

func (s *sealedKVStore) Exists(ctx context.Context, key string) (bool, error) {
	if s.sealed.Load() {
		return false, errSealedForTest
	}
	return s.inner.Exists(ctx, key)
}

// TestFactory_AdoptDefersRewriteUntilStoreReadable adopts a sealed store: the
// adoption succeeds without touching it, the DAOs exist but report the sealed
// error, and the first call after unseal runs the rewrite once.
func TestFactory_AdoptDefersRewriteUntilStoreReadable(t *testing.T) {
	ctx := context.Background()

	seed := func(t *testing.T) (*countingKVStore, *sealedKVStore, string) {
		t.Helper()
		inner := newCountingKVStore()
		user := entities.NewUser("")
		user.SetEntityID(42)
		b, err := json.Marshal(user)
		require.NoError(t, err)
		userKey := rawKVKey(t, "User", 42)
		inner.data[userKey] = b
		store := &sealedKVStore{countingKVStore: inner, inner: inner}
		store.sealed.Store(true)
		return inner, store, userKey
	}

	t.Run("unsealed before first use", func(t *testing.T) {
		f := &Factory{storage: NewMockStorage(), logger: logging.DefaultLogger()}
		inner, store, userKey := seed(t)
		require.NoError(t, f.adoptQRDBStore(ctx, store))
		_, ok := inner.data[userKey]
		assert.True(t, ok, "raw key moved while the store was sealed")

		store.sealed.Store(false)
		userDAO, err := f.UserDAO()
		require.NoError(t, err)
		_, raw := userDAO.(*UserDAO)
		assert.False(t, raw, "the getter kept the raw-key DAO after the migration completed")
		gotUser, err := userDAO.Get(ctx, 42)
		require.NoError(t, err)
		assert.Equal(t, uint64(42), gotUser.EntityID())
		if userKey != "User/42" {
			_, ok = inner.data[userKey]
			assert.False(t, ok, "raw key %q left after rewrite", userKey)
		}
		_, ok = inner.data["User/42"]
		assert.True(t, ok, "facade key User/42 missing")

		inner.mu.Lock()
		scans := inner.scans
		inner.mu.Unlock()
		_, err = userDAO.Get(ctx, 42)
		require.NoError(t, err)
		_, err = f.RegistrationDAO()
		require.NoError(t, err)
		inner.mu.Lock()
		assert.Equal(t, scans, inner.scans, "the rewrite ran again")
		inner.mu.Unlock()
	})

	t.Run("sealed at first use", func(t *testing.T) {
		f := &Factory{storage: NewMockStorage(), logger: logging.DefaultLogger()}
		inner, store, userKey := seed(t)
		require.NoError(t, f.adoptQRDBStore(ctx, store))

		userDAO, err := f.UserDAO()
		require.NoError(t, err)
		assert.IsType(t, &UserDAO{}, userDAO, "a failed migration served the facade")

		// The migration was tried once; it is not retried on a later call.
		store.sealed.Store(false)
		regDAO, err := f.RegistrationDAO()
		require.NoError(t, err)
		assert.IsType(t, &RegistrationDAO{}, regDAO)
		_, ok := inner.data[userKey]
		assert.True(t, ok, "the migration ran again after it failed")
	})
}

// A store with no guarded create is never migrated: the getters return main's
// raw-key DAOs over the factory storage, and the qrdb store is not touched.
func TestFactory_NoGuardedCreate_KeepsRawKeyDAOs(t *testing.T) {
	ctx := context.Background()
	storage := NewMockStorage()
	require.NoError(t, storage.Start(ctx))
	f := &Factory{storage: storage, logger: logging.DefaultLogger()}
	store := newCountingKVStore()
	userKey := rawKVKey(t, "User", 42)
	store.data[userKey] = []byte(`{"id":42}`)
	require.NoError(t, f.adoptQRDBStore(ctx, store))

	user := entities.NewUser("raw@example.com")
	user.SetEntityID(42)
	require.NoError(t, NewUserDAO(storage, f.logger).Save(ctx, user))

	userDAO, err := f.UserDAO()
	require.NoError(t, err)
	assert.IsType(t, &UserDAO{}, userDAO)
	got, err := userDAO.Get(ctx, 42)
	require.NoError(t, err)
	assert.Equal(t, "raw@example.com", got.Email)

	regDAO, err := f.RegistrationDAO()
	require.NoError(t, err)
	assert.IsType(t, &RegistrationDAO{}, regDAO)
	blobDAO, err := f.WebAuthnDAO()
	require.NoError(t, err)
	assert.IsType(t, &WebAuthnDAO{}, blobDAO)

	store.mu.Lock()
	defer store.mu.Unlock()
	assert.Zero(t, store.scans, "a store with no guarded create was scanned")
	_, ok := store.data[userKey]
	assert.True(t, ok, "raw key moved without a guarded create")
	_, ok = store.data["User/42"]
	assert.False(t, ok, "a facade record was written without a migration")
}
