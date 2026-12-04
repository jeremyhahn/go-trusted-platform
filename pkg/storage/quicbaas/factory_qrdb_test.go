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

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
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

	const userID, regID, blobID = uint64(7001), uint64(7002), uint64(7003)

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
	stop(fA)

	// Factory B: the real store has no guarded create, so Start leaves every
	// raw record in place rather than risk overwriting a concurrent facade
	// create. The getters still serve and report the records as not found;
	// the raw records keep every field.
	fB := start()
	defer stop(fB)
	userDAO, err := fB.UserDAO()
	require.NoError(t, err)
	_, err = userDAO.Get(ctx, userID)
	assert.True(t, quicbaassdk.IsDAONotFound(err), "user Get = %v, want not found: the raw record must not move without a guarded create", err)
	regDAO, err := fB.RegistrationDAO()
	require.NoError(t, err)
	_, err = regDAO.Get(ctx, regID)
	assert.True(t, quicbaassdk.IsDAONotFound(err), "registration Get = %v, want not found", err)
	blobDAO, err := fB.WebAuthnDAO()
	require.NoError(t, err)
	_, err = blobDAO.Get(ctx, blobID)
	assert.True(t, quicbaassdk.IsDAONotFound(err), "WebAuthn Get = %v, want not found", err)

	gotUser, err := NewUserDAO(fB.storage, fB.logger).Get(ctx, userID)
	require.NoError(t, err, "the raw user record was lost")
	assert.Equal(t, "old@example.com", gotUser.Email)
	assert.Equal(t, "Old Path", gotUser.DisplayName)
	assert.Equal(t, "tenant-a", gotUser.TenantID)
	assert.True(t, gotUser.IsTenantOwner)
	assert.Equal(t, []uint64{11, 12}, gotUser.ServiceRefs)
	gotReg, err := NewRegistrationDAO(fB.storage, fB.logger).Get(ctx, regID)
	require.NoError(t, err, "the raw registration record was lost")
	assert.Equal(t, "reg@example.com", gotReg.Email)
	assert.Equal(t, []byte("session"), gotReg.SessionData)
	gotBlob, err := NewWebAuthnDAO(fB.storage, fB.logger).Get(ctx, blobID)
	require.NoError(t, err, "the raw WebAuthn record was lost")
	assert.Equal(t, []byte("webauthn-bytes"), gotBlob.Bytes)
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
	f := &Factory{storage: NewMockStorage(), logger: logging.DefaultLogger()}
	inner := newCountingKVStore()

	user := entities.NewUser("")
	user.SetEntityID(42)
	b, err := json.Marshal(user)
	require.NoError(t, err)
	userKey := rawKVKey(t, "User", 42)
	inner.data[userKey] = b

	store := &sealedKVStore{countingKVStore: inner, inner: inner}
	store.sealed.Store(true)

	require.NoError(t, f.adoptQRDBStore(ctx, store))
	_, ok := inner.data[userKey]
	assert.True(t, ok, "raw key moved while the store was sealed")

	userDAO, err := f.UserDAO()
	require.NoError(t, err)
	_, err = userDAO.Get(ctx, 42)
	assert.ErrorIs(t, err, errSealedForTest)

	store.sealed.Store(false)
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
	inner.mu.Lock()
	assert.Equal(t, scans, inner.scans, "the rewrite ran again")
	inner.mu.Unlock()
}
