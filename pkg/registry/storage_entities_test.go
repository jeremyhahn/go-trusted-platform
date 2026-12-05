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

package registry

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/service"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
)

// countingStorage counts the Get, Query and List calls the entity path
// makes on the quicbaas storage seam.
type countingStorage struct {
	*quicbaas.MockStorage
	gets, queries, lists atomic.Int64
}

func (c *countingStorage) Get(ctx context.Context, entityType string, id uint64, shardID uint64) ([]byte, bool, error) {
	c.gets.Add(1)
	return c.MockStorage.Get(ctx, entityType, id, shardID)
}

func (c *countingStorage) Query(ctx context.Context, entityType, indexField string, value []byte, shardID uint64) ([]*service.Entity, error) {
	c.queries.Add(1)
	return c.MockStorage.Query(ctx, entityType, indexField, value, shardID)
}

func (c *countingStorage) List(ctx context.Context, entityType string, pageSize uint64, pageToken string, shardID uint64) ([]*service.Entity, string, error) {
	c.lists.Add(1)
	return c.MockStorage.List(ctx, entityType, pageSize, pageToken, shardID)
}

func (c *countingStorage) reset() {
	c.gets.Store(0)
	c.queries.Store(0)
	c.lists.Store(0)
}

// countingKVClient counts the KV client's List calls.
type countingKVClient struct {
	*mockStorageClient
	lists atomic.Int64
}

func (c *countingKVClient) List(ctx context.Context, entityType, prefix string, limit int, cursor string) ([]string, string, bool, error) {
	c.lists.Add(1)
	return c.mockStorageClient.List(ctx, entityType, prefix, limit, cursor)
}

func newEntityStorage(t *testing.T) (*QuicBaaSStorage, *countingStorage, *mockStorageClient) {
	t.Helper()
	mock := quicbaas.NewMockStorage()
	if err := mock.Start(context.Background()); err != nil {
		t.Fatalf("start mock storage: %v", err)
	}
	counting := &countingStorage{MockStorage: mock}
	client := newMockStorageClient()
	s, err := NewQuicBaaSStorage(client, WithMetadataDAO(counting, logging.DefaultLogger()))
	if err != nil {
		t.Fatalf("NewQuicBaaSStorage: %v", err)
	}
	return s, counting, client
}

func entityTestManifest(configDigest string) *ImageManifest {
	return &ImageManifest{
		SchemaVersion: 2,
		MediaType:     "application/vnd.oci.image.manifest.v1+json",
		Config:        Descriptor{Digest: configDigest},
		Layers:        []Descriptor{{Digest: "sha256:" + strings.Repeat("b", 64)}},
	}
}

func storeRefs(t *testing.T, s *QuicBaaSStorage, refs ...string) {
	t.Helper()
	for _, ref := range refs {
		if err := s.StoreManifest(context.Background(), ref, entityTestManifest("sha256:"+strings.Repeat("a", 64))); err != nil {
			t.Fatalf("StoreManifest(%s): %v", ref, err)
		}
	}
}

func TestEntityStorage_ManifestRoundTrip(t *testing.T) {
	ctx := context.Background()
	s, counting, _ := newEntityStorage(t)

	in := entityTestManifest("sha256:" + strings.Repeat("c", 64))
	if err := s.StoreManifest(ctx, "apps/web:v1", in); err != nil {
		t.Fatalf("StoreManifest: %v", err)
	}
	got, err := s.GetManifest(ctx, "apps/web:v1")
	if err != nil {
		t.Fatalf("GetManifest: %v", err)
	}
	if got.SchemaVersion != 2 || len(got.Layers) != 1 || got.Layers[0].Digest != in.Layers[0].Digest || got.Reference != "apps/web:v1" {
		t.Fatalf("round trip mismatch: %+v", got)
	}
	if ok, err := s.ManifestExists(ctx, "apps/web:v1"); err != nil || !ok {
		t.Fatalf("ManifestExists = %v, %v; want true", ok, err)
	}
	if err := s.DeleteManifest(ctx, "apps/web:v1"); err != nil {
		t.Fatalf("DeleteManifest: %v", err)
	}
	_, err = s.GetManifest(ctx, "apps/web:v1")
	var notFound ErrManifestNotFound
	if !errors.As(err, &notFound) {
		t.Fatalf("GetManifest after delete = %v; want ErrManifestNotFound", err)
	}
	if ok, err := s.ManifestExists(ctx, "apps/web:v1"); err != nil || ok {
		t.Fatalf("ManifestExists after delete = %v, %v; want false", ok, err)
	}
	if n := counting.MockStorage.Count(entityTypeRegistryTag); n != 0 {
		t.Fatalf("RegistryTag entities after delete = %d; want 0", n)
	}
}

func TestEntityStorage_TagEntityPerRepositoryTag(t *testing.T) {
	ctx := context.Background()
	s, counting, _ := newEntityStorage(t)

	configDigest := "sha256:" + strings.Repeat("d", 64)
	for i := 0; i < 2; i++ {
		if err := s.StoreManifest(ctx, "apps/web:v1", entityTestManifest(configDigest)); err != nil {
			t.Fatalf("StoreManifest: %v", err)
		}
	}
	if n := counting.MockStorage.Count(entityTypeRegistryManifest); n != 1 {
		t.Fatalf("RegistryManifest entities = %d; want 1", n)
	}
	if n := counting.MockStorage.Count(entityTypeRegistryTag); n != 1 {
		t.Fatalf("RegistryTag entities = %d; want 1", n)
	}
	data, found, err := counting.MockStorage.Get(ctx, entityTypeRegistryTag, registryEntityID(s.tagKey("apps/web:v1")), 0)
	if err != nil || !found {
		t.Fatalf("tag entity get = %v, %v", found, err)
	}
	var tag RegistryTag
	if err := datastore.DecodeEntity(data, &tag); err != nil {
		t.Fatalf("decode tag: %v", err)
	}
	if tag.Repository != "apps/web" || tag.Tag != "v1" || tag.Digest != configDigest {
		t.Fatalf("tag entity = %+v", tag)
	}
}

func TestEntityStorage_ListRepository_NoPerItemGet(t *testing.T) {
	ctx := context.Background()
	s, counting, _ := newEntityStorage(t)

	storeRefs(t, s, "apps/web:v1", "apps/web:v2", "apps/web:v3", "apps/web:v4", "apps/web:v5",
		"apps/webx:v1", "apps/webx:v2", "apps/web@sha256:"+strings.Repeat("e", 64))
	counting.reset()

	res, err := s.ListManifests(ctx, ListOptions{Repository: "apps/web"})
	if err != nil {
		t.Fatalf("ListManifests: %v", err)
	}
	if len(res.Manifests) != 6 {
		t.Fatalf("listed %d manifests; want 6", len(res.Manifests))
	}
	for _, m := range res.Manifests {
		if repo, _ := refRepository(m.Reference); repo != "apps/web" {
			t.Fatalf("listed %q outside apps/web", m.Reference)
		}
	}
	if n := counting.gets.Load(); n != 0 {
		t.Fatalf("Get calls = %d; want 0", n)
	}
	if n := counting.queries.Load(); n != 1 {
		t.Fatalf("Query calls = %d; want 1", n)
	}
}

func TestEntityStorage_ListCursorPaging(t *testing.T) {
	ctx := context.Background()
	s, _, _ := newEntityStorage(t)
	storeRefs(t, s, "apps/web:v3", "apps/web:v1", "apps/web:v5", "apps/web:v2", "apps/web:v4")

	wantSizes := []int{2, 2, 1}
	wantMore := []bool{true, true, false}
	cursor := ""
	var seen []string
	for i := range wantSizes {
		res, err := s.ListManifests(ctx, ListOptions{Repository: "apps/web", Limit: 2, Cursor: cursor})
		if err != nil {
			t.Fatalf("page %d: %v", i, err)
		}
		if len(res.Manifests) != wantSizes[i] || res.HasMore != wantMore[i] {
			t.Fatalf("page %d: %d manifests, HasMore %v", i, len(res.Manifests), res.HasMore)
		}
		for _, m := range res.Manifests {
			seen = append(seen, m.Reference)
		}
		cursor = res.NextCursor
		if wantMore[i] && cursor == "" {
			t.Fatalf("page %d: empty NextCursor with HasMore", i)
		}
	}
	want := []string{"apps/web:v1", "apps/web:v2", "apps/web:v3", "apps/web:v4", "apps/web:v5"}
	if strings.Join(seen, ",") != strings.Join(want, ",") {
		t.Fatalf("paged refs = %v; want %v", seen, want)
	}

	if _, err := s.ListManifests(ctx, ListOptions{Repository: "apps/web", Cursor: "bogus"}); err == nil {
		t.Fatal("bad cursor: want error")
	}
}

func TestEntityStorage_ListPrefixAndAll(t *testing.T) {
	ctx := context.Background()
	s, counting, _ := newEntityStorage(t)
	storeRefs(t, s, "apps/web:v1", "apps/web:v2", "apps/web:latest", "apps/webx:v1", "lib/db:v1")

	res, err := s.ListManifests(ctx, ListOptions{Repository: "apps/web", Prefix: "v"})
	if err != nil {
		t.Fatalf("ListManifests prefix: %v", err)
	}
	if len(res.Manifests) != 2 {
		t.Fatalf("prefix listed %d; want 2", len(res.Manifests))
	}

	counting.reset()
	res, err = s.ListManifests(ctx, ListOptions{})
	if err != nil {
		t.Fatalf("ListManifests all: %v", err)
	}
	if len(res.Manifests) != 5 {
		t.Fatalf("all listed %d; want 5", len(res.Manifests))
	}
	if n := counting.gets.Load(); n != 0 {
		t.Fatalf("Get calls = %d; want 0", n)
	}
}

func TestEntityStorage_BlobsStayOnClient(t *testing.T) {
	ctx := context.Background()
	s, counting, client := newEntityStorage(t)

	digest := "sha256:" + strings.Repeat("f", 64)
	if err := s.StoreBlob(ctx, digest, []byte("layer")); err != nil {
		t.Fatalf("StoreBlob: %v", err)
	}
	got, err := s.GetBlob(ctx, digest)
	if err != nil || string(got) != "layer" {
		t.Fatalf("GetBlob = %q, %v", got, err)
	}
	client.mu.RLock()
	_, ok := client.data[entityTypeBlob+":"+s.blobKey(digest)]
	client.mu.RUnlock()
	if !ok {
		t.Fatal("blob not on the KV client")
	}
	if n := counting.MockStorage.Count(entityTypeBlob); n != 0 {
		t.Fatalf("DAO storage holds %d blobs; want 0", n)
	}
	if n := counting.MockStorage.Count(entityTypeRegistryManifest); n != 0 {
		t.Fatalf("DAO storage holds %d manifests; want 0", n)
	}
}

func TestEntityStorage_NoOptionUnchanged(t *testing.T) {
	ctx := context.Background()
	client := &countingKVClient{mockStorageClient: newMockStorageClient()}
	s, err := NewQuicBaaSStorage(client)
	if err != nil {
		t.Fatalf("NewQuicBaaSStorage: %v", err)
	}
	if s.manifests != nil || s.tags != nil {
		t.Fatal("entity DAOs set without WithMetadataDAO")
	}
	storeRefs(t, s, "apps/web:v1")
	res, err := s.ListManifests(ctx, ListOptions{Repository: "apps/web"})
	if err != nil {
		t.Fatalf("ListManifests: %v", err)
	}
	if len(res.Manifests) != 1 {
		t.Fatalf("listed %d; want 1", len(res.Manifests))
	}
	if n := client.lists.Load(); n != 1 {
		t.Fatalf("KV List calls = %d; want 1", n)
	}

	// A nil storage keeps the KV path.
	s2, err := NewQuicBaaSStorage(newMockStorageClient(), WithMetadataDAO(nil, logging.DefaultLogger()))
	if err != nil {
		t.Fatalf("NewQuicBaaSStorage nil DAO: %v", err)
	}
	if s2.manifests != nil {
		t.Fatal("nil storage set the entity DAO")
	}
}
