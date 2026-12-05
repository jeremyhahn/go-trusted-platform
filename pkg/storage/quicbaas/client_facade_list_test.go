//go:build codec_json

package quicbaas

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
)

// TestClient_ListFacade pages a migrated type out of the qrdb facade in
// ascending id order, resuming after the id in the page token.
func TestClient_ListFacade(t *testing.T) {
	ctx := context.Background()
	store := newCountingKVStore()
	for id := 1; id <= 5; id++ {
		store.data[fmt.Sprintf("User/%d", id)] = []byte(fmt.Sprintf(`{"id":%d}`, id))
	}
	store.data["User/idx:email:x"] = []byte(`{}`)

	c := &Client{config: &Config{RequestTimeout: 5 * time.Second}, logger: logging.DefaultLogger()}
	c.setFacadeStore(store)

	var pages [][]uint64
	token := ""
	for i := 0; i < 4; i++ {
		listed, next, err := c.List(ctx, "User", 2, token, 0)
		require.NoError(t, err)
		ids := make([]uint64, 0, len(listed))
		for _, e := range listed {
			assert.Equal(t, "User", e.EntityType)
			assert.JSONEq(t, fmt.Sprintf(`{"id":%d}`, e.ID), string(e.Data))
			ids = append(ids, e.ID)
		}
		pages = append(pages, ids)
		if next == "" {
			break
		}
		token = next
	}
	assert.Equal(t, [][]uint64{{1, 2}, {3, 4}, {5}}, pages)

	_, _, err := c.List(ctx, "User", 2, "not-a-number", 0)
	assert.Error(t, err)

	// A non-migrated type does not read the facade: with no SDK it refuses.
	_, _, err = c.List(ctx, "Device", 2, "", 0)
	assert.ErrorIs(t, err, ErrServerNotStarted{})
}

// TestClient_ListEntityTypesIncludesFacadeTypes saves a user through the
// facade DAO and expects ListEntityTypes to name its type exactly once.
func TestClient_ListEntityTypesIncludesFacadeTypes(t *testing.T) {
	ctx := context.Background()
	factory, err := NewFactory(TestConfig(t), logging.DefaultLogger(), nil)
	require.NoError(t, err)
	require.NoError(t, factory.Start(ctx))
	defer func() {
		stopCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		assert.NoError(t, factory.Stop(stopCtx))
	}()

	userDAO, err := factory.UserDAO()
	require.NoError(t, err)
	require.NoError(t, userDAO.Save(ctx, entities.NewUser("types@example.com")))

	types, _, _, err := factory.Client().ListEntityTypes(ctx, 100, "")
	require.NoError(t, err)
	count := 0
	for _, typ := range types {
		if typ == "User" {
			count++
		}
	}
	assert.Equal(t, 1, count, "ListEntityTypes must name User once: %v", types)
	assert.NotContains(t, types, "Registration")
}

// TestClient_ListEntityTypesPagesMergedSet pages the merged set of upstream
// and facade entity types one name at a time: every page holds at most one
// name, the total is the same on every page, and no name appears twice.
func TestClient_ListEntityTypesPagesMergedSet(t *testing.T) {
	ctx := context.Background()
	factory, err := NewFactory(TestConfig(t), logging.DefaultLogger(), nil)
	require.NoError(t, err)
	require.NoError(t, factory.Start(ctx))
	defer func() {
		stopCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		assert.NoError(t, factory.Stop(stopCtx))
	}()

	userDAO, err := factory.UserDAO()
	require.NoError(t, err)
	require.NoError(t, userDAO.Save(ctx, entities.NewUser("pages@example.com")))

	client := factory.Client()
	require.NoError(t, client.Put(ctx, "Zone", 1, []byte(`{"id":1}`), 0))
	require.NoError(t, client.Put(ctx, "Device", 1, []byte(`{"id":1}`), 0))
	require.NoError(t, client.Put(ctx, "User", 99, []byte(`{"id":99}`), 0))

	var names []string
	totals := map[int]bool{}
	token := ""
	for page := 0; ; page++ {
		require.Less(t, page, 10, "ListEntityTypes did not finish in 10 pages: %v", names)
		types, next, total, err := client.ListEntityTypes(ctx, 1, token)
		require.NoError(t, err)
		assert.LessOrEqual(t, len(types), 1, "page %d holds %v", page, types)
		totals[total] = true
		names = append(names, types...)
		if next == "" {
			break
		}
		token = next
	}

	assert.Len(t, totals, 1, "total differs between pages: %v", totals)
	for total := range totals {
		assert.Equal(t, len(names), total, "total must equal the names paged: %v", names)
	}
	seen := map[string]bool{}
	for _, name := range names {
		assert.False(t, seen[name], "%s paged twice: %v", name, names)
		seen[name] = true
	}
	assert.True(t, sort.StringsAreSorted(names), "names not in order: %v", names)
	assert.Contains(t, names, "User")
	assert.Contains(t, names, "Zone")
	assert.Contains(t, names, "Device")
}

// TestClient_FacadeTypesRoundTripDAOAndClient writes the migrated types
// through one interface (factory DAO or Client) and reads them back through
// the other: both must use the same facade keyspace.
func TestClient_FacadeTypesRoundTripDAOAndClient(t *testing.T) {
	ctx := context.Background()
	factory, err := NewFactory(TestConfig(t), logging.DefaultLogger(), nil)
	require.NoError(t, err)
	require.NoError(t, factory.Start(ctx))
	defer func() {
		stopCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		assert.NoError(t, factory.Stop(stopCtx))
	}()

	client := factory.Client()
	userDAO, err := factory.UserDAO()
	require.NoError(t, err)

	// (a) DAO to client.
	saved := entities.NewUser("dao@example.com")
	require.NoError(t, userDAO.Save(ctx, saved))
	id := saved.EntityID()
	require.NotZero(t, id)

	data, found, err := client.Get(ctx, "User", id, 0)
	require.NoError(t, err)
	require.True(t, found, "a DAO-saved user must be found through the client")
	var got entities.User
	require.NoError(t, json.Unmarshal(data, &got))
	assert.Equal(t, "dao@example.com", got.Email)

	require.NoError(t, client.Delete(ctx, "User", id, 0))
	_, err = userDAO.Get(ctx, id)
	// No migration ran (the store has no guarded create), so the getter
	// returned main's raw-key DAO, which reports a missing record its own way.
	require.Error(t, err, "DAO Get after client Delete")
	assert.Contains(t, err.Error(), "not found", "DAO Get after client Delete: %v", err)
	_, found, err = client.Get(ctx, "User", id, 0)
	require.NoError(t, err)
	assert.False(t, found)

	// (b) Client to DAO.
	u := entities.NewUser("client@example.com")
	u.SetEntityID(77)
	b, err := json.Marshal(u)
	require.NoError(t, err)
	require.NoError(t, client.Put(ctx, "User", 77, b, 0))
	fromDAO, err := userDAO.Get(ctx, 77)
	require.NoError(t, err)
	assert.Equal(t, "client@example.com", fromDAO.Email)

	listed, _, err := client.List(ctx, "User", 100, "", 0)
	require.NoError(t, err)
	listedIDs := make([]uint64, 0, len(listed))
	for _, e := range listed {
		listedIDs = append(listedIDs, e.ID)
	}
	assert.Contains(t, listedIDs, uint64(77))

	queried, err := client.Query(ctx, "User", "email", []byte("client@example.com"), 0)
	require.NoError(t, err)
	queriedIDs := make([]uint64, 0, len(queried))
	for _, e := range queried {
		queriedIDs = append(queriedIDs, e.ID)
	}
	assert.Contains(t, queriedIDs, uint64(77))

	// (c) Registration and WebAuthn.
	regDAO, err := factory.RegistrationDAO()
	require.NoError(t, err)
	rb, err := json.Marshal(&entities.Registration{ID: 78, Email: "reg@example.com"})
	require.NoError(t, err)
	require.NoError(t, client.Put(ctx, "Registration", 78, rb, 0))
	reg, err := regDAO.Get(ctx, 78)
	require.NoError(t, err)
	assert.Equal(t, "reg@example.com", reg.Email)

	waDAO, err := factory.WebAuthnDAO()
	require.NoError(t, err)
	wb, err := json.Marshal(&entities.Blob{ID: 79, Bytes: []byte("wa")})
	require.NoError(t, err)
	require.NoError(t, client.Put(ctx, "WebAuthn", 79, wb, 0))
	blob, err := waDAO.Get(ctx, 79)
	require.NoError(t, err)
	assert.Equal(t, []byte("wa"), blob.Bytes)

	// (d) A non-migrated type still uses raw KV.
	require.NoError(t, client.Put(ctx, "Zone", 5, []byte(`{"id":5}`), 0))
	zone, found, err := client.Get(ctx, "Zone", 5, 0)
	require.NoError(t, err)
	require.True(t, found)
	assert.JSONEq(t, `{"id":5}`, string(zone))
	require.NoError(t, client.Delete(ctx, "Zone", 5, 0))
	_, found, err = client.Get(ctx, "Zone", 5, 0)
	require.NoError(t, err)
	assert.False(t, found)
}

// TestClient_FacadeCRUDUsesSlashKeys drives Put, Get, Query and Delete for a
// migrated type against the facade store alone, with no SDK started.
func TestClient_FacadeCRUDUsesSlashKeys(t *testing.T) {
	ctx := context.Background()
	store := newCountingKVStore()
	c := &Client{config: &Config{RequestTimeout: 5 * time.Second}, logger: logging.DefaultLogger()}
	c.setFacadeStore(store)

	require.NoError(t, c.Put(ctx, "User", 5, []byte(`{"id":5}`), 0))
	assert.Contains(t, store.data, "User/5")
	for key := range store.data {
		assert.NotContains(t, key, "User:5")
	}

	data, found, err := c.Get(ctx, "User", 5, 0)
	require.NoError(t, err)
	assert.True(t, found)
	assert.JSONEq(t, `{"id":5}`, string(data))

	data, found, err = c.Get(ctx, "User", 6, 0)
	require.NoError(t, err)
	assert.False(t, found)
	assert.Nil(t, data)

	queried, err := c.Query(ctx, "User", "id", nil, 0)
	require.NoError(t, err)
	require.Len(t, queried, 1)
	assert.Equal(t, uint64(5), queried[0].ID)

	require.NoError(t, c.Delete(ctx, "User", 5, 0))
	assert.NotContains(t, store.data, "User/5")

	// A non-migrated type does not touch the facade: with no SDK it refuses.
	err = c.Put(ctx, "Device", 1, []byte(`{"id":1}`), 0)
	assert.ErrorIs(t, err, ErrServerNotStarted{})
}
