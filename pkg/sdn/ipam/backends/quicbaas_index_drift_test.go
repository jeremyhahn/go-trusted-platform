package backends

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var errIndexWrite = errors.New("index write refused")

// indexWriteFailClient fails the write of one ipam_index row (by key) once
// failIndex is set, and every pool write once failPool is set.
type indexWriteFailClient struct {
	*MockQuicBaaSClient
	failIndex atomic.Uint64
	failPool  atomic.Bool
}

func (c *indexWriteFailClient) Put(ctx context.Context, entityType string, id uint64, data []byte) error {
	if entityType == entityTypeIndex && id != 0 && c.failIndex.Load() == id {
		return errIndexWrite
	}
	if entityType == entityTypePool && c.failPool.Load() {
		return errPoolWrite
	}
	return c.MockQuicBaaSClient.Put(ctx, entityType, id, data)
}

func newIndexDriftBackend(t *testing.T) (*QuicBaaSBackend, *indexWriteFailClient) {
	t.Helper()
	client := &indexWriteFailClient{MockQuicBaaSClient: NewMockQuicBaaSClient()}
	backend, err := NewQuicBaaSBackend(client, nil)
	require.NoError(t, err)
	return backend, client
}

func driftNameKey(name string) uint64 { return stringToID("name:" + name) }

func driftCIDRKey(cidr string) uint64 {
	return stringToID("cidr:" + netip.MustParsePrefix(cidr).String())
}

func assertNoIndexRow(t *testing.T, c *indexWriteFailClient, id uint64) {
	t.Helper()
	_, found, err := c.MockQuicBaaSClient.Get(context.Background(), entityTypeIndex, id)
	require.NoError(t, err)
	assert.False(t, found, "index row left behind")
}

func seedIndexRow(t *testing.T, c *indexWriteFailClient, id uint64, poolID string) {
	t.Helper()
	require.NoError(t, c.MockQuicBaaSClient.Put(context.Background(), entityTypeIndex, id, []byte(poolID)))
}

func TestQuicBaaSBackend_CreatePool_IndexWriteFailureLeavesNoPool(t *testing.T) {
	cases := []struct {
		name    string
		failKey uint64
		wantKey string
	}{
		{name: "name index", failKey: driftNameKey("drift"), wantKey: "name:drift"},
		{name: "cidr index", failKey: driftCIDRKey("10.30.0.0/24"), wantKey: "cidr:10.30.0.0/24"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			backend, client := newIndexDriftBackend(t)
			client.failIndex.Store(tc.failKey)

			err := backend.CreatePool(ctx, &ipam.Pool{
				ID:   "p-drift",
				Name: "drift",
				CIDR: netip.MustParsePrefix("10.30.0.0/24"),
			})
			require.Error(t, err)
			var storageErr *ipam.ErrStorageOperation
			require.ErrorAs(t, err, &storageErr)
			assert.Equal(t, "put", storageErr.Operation)
			assert.Equal(t, tc.wantKey, storageErr.Key)
			assert.ErrorIs(t, err, errIndexWrite)

			_, err = backend.GetPool(ctx, "p-drift")
			assert.Equal(t, ipam.ErrPoolNotFound, err)
			assertNoIndexRow(t, client, driftNameKey("drift"))
			assertNoIndexRow(t, client, driftCIDRKey("10.30.0.0/24"))
		})
	}
}

func TestQuicBaaSBackend_CreatePool_PoolWriteFailureLeavesNoIndex(t *testing.T) {
	ctx := context.Background()
	backend, client := newIndexDriftBackend(t)
	client.failPool.Store(true)

	err := backend.CreatePool(ctx, &ipam.Pool{
		ID:   "p-drift",
		Name: "drift",
		CIDR: netip.MustParsePrefix("10.31.0.0/24"),
	})
	require.Error(t, err)
	assert.ErrorIs(t, err, errPoolWrite)

	_, err = backend.GetPool(ctx, "p-drift")
	assert.Equal(t, ipam.ErrPoolNotFound, err)
	assertNoIndexRow(t, client, driftNameKey("drift"))
	assertNoIndexRow(t, client, driftCIDRKey("10.31.0.0/24"))
}

func TestQuicBaaSBackend_GetPoolByName_StaleIndexIsNotFound(t *testing.T) {
	ctx := context.Background()
	backend, client := newIndexDriftBackend(t)
	require.NoError(t, backend.CreatePool(ctx, &ipam.Pool{
		ID:   "p-live",
		Name: "live",
		CIDR: netip.MustParsePrefix("10.32.0.0/24"),
	}))

	// An index row naming a pool that does not exist.
	seedIndexRow(t, client, driftNameKey("ghost"), "p-missing")
	_, err := backend.GetPoolByName(ctx, "ghost")
	assert.Equal(t, ipam.ErrPoolNotFound, err)

	// An index row naming a live pool that carries another name.
	seedIndexRow(t, client, driftNameKey("renamed"), "p-live")
	_, err = backend.GetPoolByName(ctx, "renamed")
	assert.Equal(t, ipam.ErrPoolNotFound, err)

	pool, err := backend.GetPoolByName(ctx, "live")
	require.NoError(t, err)
	assert.Equal(t, "p-live", pool.ID)
}

func TestQuicBaaSBackend_GetPoolByCIDR_StaleIndexIsNotFound(t *testing.T) {
	ctx := context.Background()
	backend, client := newIndexDriftBackend(t)
	require.NoError(t, backend.CreatePool(ctx, &ipam.Pool{
		ID:   "p-live",
		Name: "live",
		CIDR: netip.MustParsePrefix("10.33.0.0/24"),
	}))

	seedIndexRow(t, client, driftCIDRKey("10.34.0.0/24"), "p-missing")
	_, err := backend.GetPoolByCIDR(ctx, netip.MustParsePrefix("10.34.0.0/24"))
	assert.Equal(t, ipam.ErrPoolNotFound, err)

	seedIndexRow(t, client, driftCIDRKey("10.35.0.0/24"), "p-live")
	_, err = backend.GetPoolByCIDR(ctx, netip.MustParsePrefix("10.35.0.0/24"))
	assert.Equal(t, ipam.ErrPoolNotFound, err)

	pool, err := backend.GetPoolByCIDR(ctx, netip.MustParsePrefix("10.33.0.0/24"))
	require.NoError(t, err)
	assert.Equal(t, "p-live", pool.ID)
}

func TestQuicBaaSBackend_CreatePool_StaleNameIndexIsNotAConflict(t *testing.T) {
	ctx := context.Background()
	backend, client := newIndexDriftBackend(t)
	require.NoError(t, backend.CreatePool(ctx, &ipam.Pool{
		ID:   "p-live",
		Name: "live",
		CIDR: netip.MustParsePrefix("10.36.0.0/24"),
	}))

	// The pool behind the row is gone.
	seedIndexRow(t, client, driftNameKey("ghost"), "p-missing")
	require.NoError(t, backend.CreatePool(ctx, &ipam.Pool{
		ID:   "p-ghost",
		Name: "ghost",
		CIDR: netip.MustParsePrefix("10.37.0.0/24"),
	}))
	pool, err := backend.GetPoolByName(ctx, "ghost")
	require.NoError(t, err)
	assert.Equal(t, "p-ghost", pool.ID)

	// The pool behind the row carries another name.
	seedIndexRow(t, client, driftNameKey("old-name"), "p-live")
	require.NoError(t, backend.CreatePool(ctx, &ipam.Pool{
		ID:   "p-old",
		Name: "old-name",
		CIDR: netip.MustParsePrefix("10.38.0.0/24"),
	}))
	pool, err = backend.GetPoolByName(ctx, "old-name")
	require.NoError(t, err)
	assert.Equal(t, "p-old", pool.ID)

	// A live pool with the name is still a conflict.
	err = backend.CreatePool(ctx, &ipam.Pool{
		ID:   "p-dup",
		Name: "live",
		CIDR: netip.MustParsePrefix("10.39.0.0/24"),
	})
	assert.Equal(t, ipam.ErrPoolNameExists, err)
}

func TestQuicBaaSBackend_GetPool_HashCollisionIsNotFound(t *testing.T) {
	ctx := context.Background()
	backend, client := newIndexDriftBackend(t)

	data, err := json.Marshal(&ipam.Pool{
		ID:   "p-b",
		Name: "b",
		CIDR: netip.MustParsePrefix("10.40.0.0/24"),
	})
	require.NoError(t, err)
	require.NoError(t, client.MockQuicBaaSClient.Put(ctx, entityTypePool, stringToID("p-a"), data))

	_, err = backend.GetPool(ctx, "p-a")
	assert.Equal(t, ipam.ErrPoolNotFound, err)
}

func TestQuicBaaSBackend_UpdatePool_RenamePoolWriteFailureKeepsOldName(t *testing.T) {
	ctx := context.Background()
	backend, client := newIndexDriftBackend(t)
	require.NoError(t, backend.CreatePool(ctx, &ipam.Pool{
		ID:   "p-ren",
		Name: "before",
		CIDR: netip.MustParsePrefix("10.41.0.0/24"),
	}))

	pool, err := backend.GetPool(ctx, "p-ren")
	require.NoError(t, err)
	pool.Name = "after"
	client.failPool.Store(true)
	err = backend.UpdatePool(ctx, pool)
	require.Error(t, err)
	assert.ErrorIs(t, err, errPoolWrite)
	client.failPool.Store(false)

	got, err := backend.GetPoolByName(ctx, "before")
	require.NoError(t, err)
	assert.Equal(t, "p-ren", got.ID)
	_, err = backend.GetPoolByName(ctx, "after")
	assert.Equal(t, ipam.ErrPoolNotFound, err)
	assertNoIndexRow(t, client, driftNameKey("after"))
}
