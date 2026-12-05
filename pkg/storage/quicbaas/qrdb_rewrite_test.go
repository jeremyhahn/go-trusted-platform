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

	qbservice "github.com/jeremyhahn/go-quicbaas/pkg/service"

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
	store := newCountingKVStore()
	want := map[uint64]string{101: "one", 102: "two", 103: "three"}
	for id, name := range want {
		putRawKV(t, store, rawKVKey(t, "widgets", id), &qrdbTestEntity{ID: id, Name: name})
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

func TestRewriteRawKVKeys_TenantReadBack(t *testing.T) {
	ctx := context.Background()
	store := newCountingKVStore()
	putRawKV(t, store, "__t:acme:widgets:7", &qrdbTestEntity{ID: 7, Name: "acme-seven"})
	putRawKV(t, store, "__t:acme:widgets:8", &qrdbTestEntity{ID: 8, Name: "acme-eight"})
	putRawKV(t, store, "__t:other:gadgets:7", &qrdbTestEntity{ID: 7, Name: "other-gadget"})

	moved, err := RewriteRawKVKeys(ctx, store, "widgets")
	if err != nil || moved != 2 {
		t.Fatalf("RewriteRawKVKeys = %d, %v; want 2, nil", moved, err)
	}
	if _, ok := store.data["acme/widgets/7"]; !ok {
		t.Fatalf("expected facade key acme/widgets/7, have %q", store.sortedKeys(""))
	}
	if _, ok := store.data["__t:other:gadgets:7"]; !ok {
		t.Fatal("unlisted entity type key was touched")
	}

	acme, err := NewTenantQRDBGenericDAO(store, "acme", "widgets", newQRDBTestEntity)
	if err != nil {
		t.Fatalf("tenant acme: %v", err)
	}
	got, err := acme.Get(ctx, 7)
	if err != nil || got.ID != 7 || got.Name != "acme-seven" {
		t.Fatalf("acme Get(7) = %+v, %v", got, err)
	}
	if n, err := acme.Count(ctx); err != nil || n != 2 {
		t.Fatalf("acme Count = %d, %v; want 2", n, err)
	}
	res, err := acme.Page(ctx, datastore.PageQuery{Page: 1, PageSize: 10})
	if err != nil || len(res.Entities) != 2 || res.Entities[0].Name != "acme-seven" || res.Entities[1].Name != "acme-eight" {
		t.Fatalf("acme Page = %+v, %v", res.Entities, err)
	}

	other, err := NewTenantQRDBGenericDAO(store, "other", "widgets", newQRDBTestEntity)
	if err != nil {
		t.Fatalf("tenant other: %v", err)
	}
	if n, err := other.Count(ctx); err != nil || n != 0 {
		t.Fatalf("other Count = %d, %v; want 0", n, err)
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

func TestRewriteRawKVKeys_RefusesBadTenant(t *testing.T) {
	for _, key := range []string{"__t:a/b:widgets:1", "__t::widgets:1"} {
		store := newCountingKVStore()
		putRawKV(t, store, key, &qrdbTestEntity{ID: 1, Name: "bad"})
		if _, err := RewriteRawKVKeys(context.Background(), store, "widgets"); err == nil {
			t.Fatalf("raw key %q accepted, want error", key)
		}
		if _, ok := store.data[key]; !ok {
			t.Fatalf("raw key %q deleted although refused", key)
		}
	}
}

// TestRewriteRawKVKeys_TenantScopedRawKeyFailsClosed: the facade serves only
// the system tenant's keyspace, so a tenant-scoped raw key of a requested
// entity type has nowhere to move; the rewrite refuses it and changes nothing.
func TestRewriteRawKVKeys_TenantScopedRawKeyFailsClosed(t *testing.T) {
	ctx := context.Background()
	store := newCountingKVStore()
	putRawKV(t, store, "widgets:7", &qrdbTestEntity{ID: 7, Name: "system"})
	putRawKV(t, store, "__t:acme:widgets:42", &qrdbTestEntity{ID: 42, Name: "tenant"})
	before := make(map[string]string, len(store.data))
	for k, v := range store.data {
		before[k] = string(v)
	}

	moved, err := RewriteRawKVKeys(ctx, store, "widgets")
	if err == nil {
		t.Fatal("tenant-scoped raw key accepted, want error")
	}
	if !strings.Contains(err.Error(), "__t:acme:widgets:42") {
		t.Fatalf("error %q does not name the tenant-scoped key", err)
	}
	if moved != 0 {
		t.Fatalf("moved = %d, want 0", moved)
	}
	if len(store.data) != len(before) {
		t.Fatalf("store has %d keys after refusal, want %d", len(store.data), len(before))
	}
	for k, v := range before {
		if got, ok := store.data[k]; !ok || string(got) != v {
			t.Fatalf("key %q changed after refusal", k)
		}
	}
}
