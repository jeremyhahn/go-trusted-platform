//go:build codec_json

package quicbaas

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
)

// TestFactory_QRDBGettersReadRewrittenRecords writes user, registration and
// WebAuthn records under the old raw-KV keys, adopts the store (which runs
// the one-time rewrite) and reads each record back through its getter.
func TestFactory_QRDBGettersReadRewrittenRecords(t *testing.T) {
	ctx := context.Background()
	f := &Factory{storage: NewMockStorage(), logger: logging.DefaultLogger()}
	store := newCountingKVStore()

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
