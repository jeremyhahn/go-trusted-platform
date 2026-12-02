//go:build codec_json

package quicbaas

import (
	"context"
	"fmt"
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
	_, _, err = c.List(ctx, "Zone", 2, "", 0)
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
