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
	"errors"
	"sort"
	"strings"
	"sync"
	"testing"

	qbservice "github.com/jeremyhahn/go-quicbaas/pkg/service"
	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"

	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
)

// countingKVStore is a map-backed fake of the qrdb KVStore. The embedded
// interface is nil: the index methods (whose EntityIndex type the SDK does
// not re-export) are never reached by an entity without index tags, and a
// call to one panics so the test would show it.
type countingKVStore struct {
	quicbaassdk.QRDBKVStore

	mu    sync.Mutex
	data  map[string][]byte
	puts  int
	gets  int
	scans int
	lists int
}

func newCountingKVStore() *countingKVStore {
	return &countingKVStore{data: make(map[string][]byte)}
}

func (s *countingKVStore) Put(_ context.Context, key string, value []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.puts++
	s.data[key] = append([]byte(nil), value...)
	return nil
}

func (s *countingKVStore) Get(_ context.Context, key string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gets++
	v, ok := s.data[key]
	if !ok {
		return nil, nil
	}
	return append([]byte(nil), v...), nil
}

func (s *countingKVStore) Delete(_ context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.data, key)
	return nil
}

func (s *countingKVStore) sortedKeys(prefix string) []string {
	keys := make([]string, 0, len(s.data))
	for k := range s.data {
		if strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

func (s *countingKVStore) Scan(_ context.Context, prefix string, fn func(key string, value []byte) error) error {
	s.mu.Lock()
	s.scans++
	keys := s.sortedKeys(prefix)
	values := make([][]byte, len(keys))
	for i, k := range keys {
		values[i] = s.data[k]
	}
	s.mu.Unlock()
	for i, k := range keys {
		if err := fn(k, values[i]); err != nil {
			// Like the real stores, a callback error stops the scan and is
			// returned; the qrdb DAO filters its own stop sentinel.
			return err
		}
	}
	return nil
}

func (s *countingKVStore) List(_ context.Context, prefix string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lists++
	return s.sortedKeys(prefix), nil
}

func (s *countingKVStore) Exists(_ context.Context, key string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.data[key]
	return ok, nil
}

// qrdbTestEntity is a minimal KeyValueEntity with no index tags.
type qrdbTestEntity struct {
	ID   uint64 `json:"id"`
	Name string `json:"name"`
}

func (e *qrdbTestEntity) EntityID() uint64      { return e.ID }
func (e *qrdbTestEntity) SetEntityID(id uint64) { e.ID = id }

func newQRDBTestEntity() *qrdbTestEntity { return &qrdbTestEntity{} }

var _ datastore.GenericDAO[*qrdbTestEntity] = (*QRDBGenericDAO[*qrdbTestEntity])(nil)

func TestQRDBGenericDAO_PageCountNoListScan(t *testing.T) {
	ctx := context.Background()
	store := newCountingKVStore()
	dao, err := NewQRDBGenericDAO(store, "widgets", newQRDBTestEntity)
	if err != nil {
		t.Fatalf("NewQRDBGenericDAO: %v", err)
	}

	// IDs with the same number of digits so key order is ID order.
	for i := uint64(101); i <= 125; i++ {
		if err := dao.Save(ctx, &qrdbTestEntity{ID: i, Name: "w"}); err != nil {
			t.Fatalf("Save %d: %v", i, err)
		}
	}
	if _, ok := store.data["widgets/101"]; !ok {
		t.Fatalf("expected DAO key widgets/101, have %d keys", len(store.data))
	}

	count, err := dao.Count(ctx)
	if err != nil || count != 25 {
		t.Fatalf("Count = %d, %v; want 25", count, err)
	}

	wantSizes := []int{10, 10, 5}
	next := uint64(101)
	for page, want := range wantSizes {
		res, err := dao.Page(ctx, datastore.PageQuery{Page: page + 1, PageSize: 10})
		if err != nil {
			t.Fatalf("Page %d: %v", page+1, err)
		}
		if len(res.Entities) != want {
			t.Fatalf("Page %d has %d entities, want %d", page+1, len(res.Entities), want)
		}
		if res.Page != page+1 || res.PageSize != 10 || res.Total != 25 {
			t.Fatalf("Page %d result = page %d size %d total %d", page+1, res.Page, res.PageSize, res.Total)
		}
		if wantMore := page < len(wantSizes)-1; res.HasMore != wantMore {
			t.Fatalf("Page %d HasMore = %v, want %v", page+1, res.HasMore, wantMore)
		}
		for _, e := range res.Entities {
			if e.ID != next {
				t.Fatalf("Page %d entity ID %d, want %d", page+1, e.ID, next)
			}
			next++
		}
	}

	var seen, pages int
	err = dao.ForEachPage(ctx, datastore.PageQuery{Page: 1, PageSize: 10},
		func(r datastore.PageResult[*qrdbTestEntity]) error {
			pages++
			seen += len(r.Entities)
			return nil
		})
	if err != nil || pages != 3 || seen != 25 {
		t.Fatalf("ForEachPage = %d pages, %d entities, %v; want 3, 25", pages, seen, err)
	}

	pages = 0
	err = dao.ForEachPage(ctx, datastore.PageQuery{Page: 1, PageSize: 10},
		func(datastore.PageResult[*qrdbTestEntity]) error {
			pages++
			return datastore.ErrStopIteration
		})
	if err != nil || pages != 1 {
		t.Fatalf("ForEachPage stop = %d pages, %v; want 1, nil", pages, err)
	}

	if store.lists != 0 {
		t.Fatalf("store.List called %d times; paging must not list-scan", store.lists)
	}
}

func TestQRDBGenericDAO_GetDelete(t *testing.T) {
	ctx := context.Background()
	store := newCountingKVStore()
	dao, err := NewQRDBGenericDAO(store, "widgets", newQRDBTestEntity)
	if err != nil {
		t.Fatalf("NewQRDBGenericDAO: %v", err)
	}
	e := &qrdbTestEntity{ID: 7, Name: "seven"}
	if err := dao.Save(ctx, e); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err := dao.Get(ctx, 7)
	if err != nil || got.Name != "seven" {
		t.Fatalf("Get = %+v, %v", got, err)
	}
	if err := dao.Delete(ctx, e); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	_, err = dao.Get(ctx, 7)
	if !quicbaassdk.IsDAONotFound(err) {
		t.Fatalf("Get after Delete: %v, want not found", err)
	}
}

func TestQRDBGenericDAO_NotFoundMatchesBothChecks(t *testing.T) {
	ctx := context.Background()
	dao, err := NewQRDBGenericDAO(newCountingKVStore(), "widgets", newQRDBTestEntity)
	if err != nil {
		t.Fatalf("NewQRDBGenericDAO: %v", err)
	}
	_, err = dao.Get(ctx, 42)
	if err == nil {
		t.Fatal("Get of a missing ID returned no error")
	}
	var nf ErrNotFound
	if !errors.As(err, &nf) {
		t.Fatalf("errors.As(ErrNotFound) false for %v", err)
	}
	if nf.EntityType != "widgets" || nf.ID != 42 {
		t.Fatalf("ErrNotFound = %+v, want widgets/42", nf)
	}
	if !quicbaassdk.IsDAONotFound(err) {
		t.Fatalf("IsDAONotFound false for %v", err)
	}
	if !errors.Is(err, datastore.ErrRecordNotFound) {
		t.Fatalf("errors.Is(ErrRecordNotFound) false for %v", err)
	}
}

func TestTenantQRDBGenericDAO_Isolation(t *testing.T) {
	ctx := context.Background()
	store := newCountingKVStore()
	daoA, err := NewTenantQRDBGenericDAO(store, "a", "widgets", newQRDBTestEntity)
	if err != nil {
		t.Fatalf("tenant a: %v", err)
	}
	daoAB, err := NewTenantQRDBGenericDAO(store, "ab", "widgets", newQRDBTestEntity)
	if err != nil {
		t.Fatalf("tenant ab: %v", err)
	}

	if err := daoAB.Save(ctx, &qrdbTestEntity{ID: 9, Name: "ab-row"}); err != nil {
		t.Fatalf("Save ab: %v", err)
	}
	if err := daoA.Save(ctx, &qrdbTestEntity{ID: 1, Name: "a-row"}); err != nil {
		t.Fatalf("Save a: %v", err)
	}

	if _, err := daoA.Get(ctx, 9); !quicbaassdk.IsDAONotFound(err) {
		t.Fatalf("tenant a Get of tenant ab row: %v, want not found", err)
	}
	if n, err := daoA.Count(ctx); err != nil || n != 1 {
		t.Fatalf("tenant a Count = %d, %v; want 1", n, err)
	}
	res, err := daoA.Page(ctx, datastore.PageQuery{Page: 1, PageSize: 10})
	if err != nil || len(res.Entities) != 1 || res.Entities[0].ID != 1 {
		t.Fatalf("tenant a Page = %+v, %v; want only ID 1", res.Entities, err)
	}
	if n, err := daoAB.Count(ctx); err != nil || n != 1 {
		t.Fatalf("tenant ab Count = %d, %v; want 1", n, err)
	}
	if _, ok := store.data["a/widgets/1"]; !ok {
		t.Fatal("expected tenant key a/widgets/1")
	}
}

// TestQRDBGenericDAO_RawKVKeyCompatibility checks whether records stored
// through the raw-KV path (Client.Put(ctx, entityType, id, json, shard), the
// path the adapter GenericDAO and the factory getters use today) stay
// readable through QRDBGenericDAO, and the reverse. The raw-KV key is the one
// the quicbaas service builds with its KeyspaceResolver; the facade key is
// the one the qrdb DAO writes into the store.
func TestQRDBGenericDAO_RawKVKeyCompatibility(t *testing.T) {
	ctx := context.Background()
	const entityType = "widgets"
	const id uint64 = 42

	rawKeyBytes, err := qbservice.NewKeyspaceResolver().BuildKey(ctx, entityType, id)
	if err != nil {
		t.Fatalf("BuildKey: %v", err)
	}
	rawKey := string(rawKeyBytes)

	// Facade write: capture the key the qrdb DAO stores.
	store := newCountingKVStore()
	dao, err := NewQRDBGenericDAO(store, entityType, newQRDBTestEntity)
	if err != nil {
		t.Fatalf("NewQRDBGenericDAO: %v", err)
	}
	if err := dao.Save(ctx, &qrdbTestEntity{ID: id, Name: "facade"}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	keys := store.sortedKeys("")
	if len(keys) != 1 {
		t.Fatalf("facade wrote keys %q, want exactly one", keys)
	}
	facadeKey := keys[0]
	t.Logf("raw-KV key %q, facade key %q", rawKey, facadeKey)

	// Old write: the adapter stores json.Marshal(entity) at the raw-KV key.
	old := newCountingKVStore()
	data, err := json.Marshal(&qrdbTestEntity{ID: id, Name: "raw"})
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	old.data[rawKey] = data
	oldDAO, err := NewQRDBGenericDAO(old, entityType, newQRDBTestEntity)
	if err != nil {
		t.Fatalf("NewQRDBGenericDAO: %v", err)
	}
	_, getErr := oldDAO.Get(ctx, id)
	page, pageErr := oldDAO.Page(ctx, datastore.PageQuery{Page: 1, PageSize: 10})
	if pageErr != nil {
		t.Fatalf("Page over raw-KV record: %v", pageErr)
	}
	_, rawReadable := store.data[rawKey]

	// The two key shapes differ ("{entityType}:{id}" against
	// "{entityType}/{id}"), so a record written before the rewire is not
	// found by the facade, and a facade record is not found by the old path.
	// Rewiring the factory onto the facade needs a data migration first.
	if facadeKey == rawKey {
		t.Fatalf("key formats now match (%q): the factory can be rewired; update this test", rawKey)
	}
	if !quicbaassdk.IsDAONotFound(getErr) {
		t.Fatalf("facade Get of raw-KV record = %v, want not found (keys differ)", getErr)
	}
	if len(page.Entities) != 0 {
		t.Fatalf("facade Page over raw-KV record = %+v, want empty (keys differ)", page.Entities)
	}
	if rawReadable {
		t.Fatalf("old path finds the facade record at %q", rawKey)
	}
}

func TestTenantQRDBGenericDAO_RefusesBadTenant(t *testing.T) {
	for _, tenant := range []string{"", "a/b"} {
		if _, err := NewTenantQRDBGenericDAO(newCountingKVStore(), tenant, "widgets", newQRDBTestEntity); err == nil {
			t.Fatalf("tenant %q accepted, want error", tenant)
		}
	}
}

func TestNewQRDBGenericDAO_RefusesNilStore(t *testing.T) {
	if _, err := NewQRDBGenericDAO[*qrdbTestEntity](nil, "widgets", newQRDBTestEntity); err == nil {
		t.Fatal("nil store accepted, want error")
	}
}
