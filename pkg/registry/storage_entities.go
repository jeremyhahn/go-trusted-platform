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
	"hash/fnv"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
)

// Entity type names the registry metadata is stored under when
// WithMetadataDAO is set. They are part of the persisted key layout;
// renaming one orphans every existing record.
const (
	entityTypeRegistryManifest = "RegistryManifest"
	entityTypeRegistryTag      = "RegistryTag"

	// registryEntityPageSize is the page size of a full manifest walk.
	registryEntityPageSize = 500
)

// RegistryManifest is a persisted image manifest. Its ID is the FNV-1a hash
// of the KV manifest key, so a Save of the same reference is an upsert.
// Like the KV path (which stores manifests with TTL 0) it never expires.
//
// TODO(#2735, #2412): page through PageByIndex(Repository) and declare the
// Repository index and the (Repository, Tag) unique index once the
// go-quicbaas bump (#2735) and the qrdb-backed GenericDAO (row 1, #2412) land.
type RegistryManifest struct {
	ID         uint64        `json:"id"`
	Repository string        `json:"repository"`
	Reference  string        `json:"reference"`
	Digest     string        `json:"digest"`
	Manifest   ImageManifest `json:"manifest"`

	entities.KeyValueEntity `json:"-"`
}

// EntityID returns the entity's unique identifier.
func (e *RegistryManifest) EntityID() uint64 { return e.ID }

// SetEntityID sets the entity's unique identifier.
func (e *RegistryManifest) SetEntityID(id uint64) { e.ID = id }

// RegistryTag is a persisted tag-to-digest mapping. Its ID is the FNV-1a
// hash of the KV tag key, so (Repository, Tag) is unique by construction.
// Like the KV path (which stores tags with TTL 0) it never expires.
//
// TODO(#2735, #2412): declare the (Repository, Tag) unique index once the
// go-quicbaas bump (#2735) and the qrdb-backed GenericDAO (row 1, #2412) land.
type RegistryTag struct {
	ID         uint64 `json:"id"`
	Repository string `json:"repository"`
	Tag        string `json:"tag"`
	Digest     string `json:"digest"`

	entities.KeyValueEntity `json:"-"`
}

// EntityID returns the entity's unique identifier.
func (e *RegistryTag) EntityID() uint64 { return e.ID }

// SetEntityID sets the entity's unique identifier.
func (e *RegistryTag) SetEntityID(id uint64) { e.ID = id }

// registryEntityID maps a storage key onto the entity keyspace (FNV-1a 64;
// 0 is reserved for "unset" and maps to 1).
func registryEntityID(key string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(key))
	sum := h.Sum64()
	if sum == 0 {
		return 1
	}
	return sum
}

// refRepository splits a reference into its repository and its tag or
// digest. "repo@sha256:..." splits at the last '@'; a bare digest has no
// repository; "repo:tag" splits at the last ':'.
func refRepository(ref string) (repo, tagOrDigest string) {
	if i := strings.LastIndex(ref, "@"); i >= 0 && isDigestReference(ref) {
		return ref[:i], ref[i+1:]
	}
	if isDigestReference(ref) {
		return "", ref
	}
	return splitRef(ref)
}

// WithMetadataDAO stores manifests and tags as RegistryManifest and
// RegistryTag entities on the platform's quicbaas DAO seam instead of raw
// KV values. Blobs stay on the KV client. A nil storage leaves the KV path.
func WithMetadataDAO(storage quicbaas.Storage, logger *logging.Logger, opts ...quicbaas.DAOOption) StorageOption {
	return func(s *QuicBaaSStorage) {
		if storage == nil {
			return
		}
		s.entityStorage = storage
		s.manifests = quicbaas.NewGenericDAO[*RegistryManifest](storage, entityTypeRegistryManifest,
			func() *RegistryManifest { return &RegistryManifest{} }, logger, opts...)
		s.tags = quicbaas.NewGenericDAO[*RegistryTag](storage, entityTypeRegistryTag,
			func() *RegistryTag { return &RegistryTag{} }, logger, opts...)
	}
}

// storeManifestEntity saves the manifest entity and, for a tag reference,
// its tag entity (the digest the KV storeTag stores).
func (s *QuicBaaSStorage) storeManifestEntity(ctx context.Context, ref string, manifest *ImageManifest) error {
	now := time.Now().UTC()
	manifest.Reference = ref
	if manifest.CreatedAt.IsZero() {
		manifest.CreatedAt = now
	}
	manifest.UpdatedAt = now

	repo, tagOrDigest := refRepository(ref)
	digest := manifest.Config.Digest
	if isDigestReference(ref) {
		digest = tagOrDigest
	}
	entity := &RegistryManifest{
		ID:         registryEntityID(s.manifestKey(ref)),
		Repository: repo,
		Reference:  ref,
		Digest:     digest,
		Manifest:   *manifest,
	}
	if err := s.manifests.Save(ctx, entity); err != nil {
		return ErrStorageError{Operation: "store_manifest", Key: ref, Cause: err}
	}

	if !isDigestReference(ref) {
		tag := &RegistryTag{
			ID:         registryEntityID(s.tagKey(ref)),
			Repository: repo,
			Tag:        tagOrDigest,
			Digest:     manifest.Config.Digest,
		}
		if err := s.tags.Save(ctx, tag); err != nil {
			return ErrStorageError{Operation: "store_tag", Key: ref, Cause: err}
		}
	}
	return nil
}

// getManifestEntity reads the manifest entity for ref.
func (s *QuicBaaSStorage) getManifestEntity(ctx context.Context, ref string) (*ImageManifest, error) {
	entity, err := s.manifests.Get(ctx, registryEntityID(s.manifestKey(ref)))
	if err != nil {
		var notFound quicbaas.ErrNotFound
		if errors.As(err, &notFound) {
			return nil, ErrManifestNotFound{Reference: ref}
		}
		return nil, ErrStorageError{Operation: "get_manifest", Key: ref, Cause: err}
	}
	manifest := entity.Manifest
	return &manifest, nil
}

// deleteManifestEntity deletes the manifest entity and, for a tag
// reference, the tag entity.
func (s *QuicBaaSStorage) deleteManifestEntity(ctx context.Context, ref string) error {
	if err := s.manifests.Delete(ctx, &RegistryManifest{ID: registryEntityID(s.manifestKey(ref))}); err != nil {
		return ErrStorageError{Operation: "delete_manifest", Key: ref, Cause: err}
	}
	if !isDigestReference(ref) {
		_ = s.tags.Delete(ctx, &RegistryTag{ID: registryEntityID(s.tagKey(ref))})
	}
	return nil
}

// manifestEntityExists reports whether the manifest entity for ref exists.
func (s *QuicBaaSStorage) manifestEntityExists(ctx context.Context, ref string) (bool, error) {
	_, err := s.manifests.Get(ctx, registryEntityID(s.manifestKey(ref)))
	if err == nil {
		return true, nil
	}
	var notFound quicbaas.ErrNotFound
	if errors.As(err, &notFound) {
		return false, nil
	}
	return false, ErrStorageError{Operation: "manifest_exists", Key: ref, Cause: err}
}

// listManifestEntities lists manifests without a per-item Get: one
// Storage.Query on Repository when a repository is named, otherwise one
// paged walk over every manifest entity. The Cursor is a decimal offset.
//
// TODO(#2735, #2412): page through PageByIndex(Repository) and declare the
// Repository index and the (Repository, Tag) unique index once the
// go-quicbaas bump (#2735) and the qrdb-backed GenericDAO (row 1, #2412) land.
func (s *QuicBaaSStorage) listManifestEntities(ctx context.Context, opts ListOptions) (*ListResult, error) {
	offset := 0
	if opts.Cursor != "" {
		n, err := strconv.Atoi(opts.Cursor)
		if err != nil || n < 0 {
			return nil, ErrStorageError{Operation: "list_manifests", Cause: errors.New("invalid cursor: " + opts.Cursor)}
		}
		offset = n
	}
	limit := opts.Limit
	if limit <= 0 {
		limit = 100
	}

	all, err := s.collectManifestEntities(ctx, opts.Repository)
	if err != nil {
		return nil, ErrStorageError{Operation: "list_manifests", Cause: err}
	}

	// Query on an unindexed server (and the mock) returns every entity of
	// the type, so the repository and prefix filter is always applied.
	matched := make([]*RegistryManifest, 0, len(all))
	for _, e := range all {
		if opts.Repository != "" {
			if e.Repository != opts.Repository {
				continue
			}
			_, tagOrDigest := refRepository(e.Reference)
			if !strings.HasPrefix(tagOrDigest, opts.Prefix) {
				continue
			}
		}
		matched = append(matched, e)
	}
	sort.Slice(matched, func(i, j int) bool { return matched[i].Reference < matched[j].Reference })

	result := &ListResult{Manifests: make([]ImageManifest, 0)}
	if offset >= len(matched) {
		return result, nil
	}
	end := offset + limit
	if end > len(matched) {
		end = len(matched)
	}
	for _, e := range matched[offset:end] {
		result.Manifests = append(result.Manifests, e.Manifest)
	}
	if end < len(matched) {
		result.HasMore = true
		result.NextCursor = strconv.Itoa(end)
	}
	return result, nil
}

// collectManifestEntities returns the manifest entities of repo (one Query,
// falling back to a paged walk on a Query error) or of every repository.
func (s *QuicBaaSStorage) collectManifestEntities(ctx context.Context, repo string) ([]*RegistryManifest, error) {
	if repo != "" {
		rows, err := s.entityStorage.Query(ctx, entityTypeRegistryManifest, "Repository", []byte(repo), s.manifests.ShardID())
		if err == nil {
			out := make([]*RegistryManifest, 0, len(rows))
			for _, row := range rows {
				if row == nil {
					continue
				}
				e := &RegistryManifest{}
				if err := datastore.DecodeEntity(row.Data, e); err != nil {
					continue
				}
				out = append(out, e)
			}
			return out, nil
		}
	}

	var out []*RegistryManifest
	err := s.manifests.ForEachPage(ctx, datastore.PageQuery{Page: 1, PageSize: registryEntityPageSize},
		func(page datastore.PageResult[*RegistryManifest]) error {
			out = append(out, page.Entities...)
			return nil
		})
	if err != nil {
		return nil, err
	}
	return out, nil
}
