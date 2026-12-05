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
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// rawKVTenantPrefix starts every tenant-scoped raw-KV key:
// "__t:{tenant}:{entityType}:{id}". The facade serves only the system
// tenant's keyspace, so such a key of a requested entity type stops the
// rewrite instead of moving.
const rawKVTenantPrefix = "__t:"

// errFacadeConflict marks a raw record whose facade key holds different
// bytes: a later run fails the same way until someone resolves it.
var errFacadeConflict = errors.New("facade record conflict")

// rawKVRecord is one stored record waiting to move to its facade key.
type rawKVRecord struct {
	rawKey    string
	facadeKey string
	value     []byte
}

// RewriteRawKVKeys moves the records of each entity type once from the
// raw-KV keys the quicbaas KeyspaceResolver builds to the keys the qrdb
// facade (NewQRDBGenericDAO, the system tenant's keyspace) reads:
//
//	"{entityType}:{id}" -> "{entityType}/{id}"
//
// The stored bytes are copied unchanged, then the raw key is deleted. A
// facade key that already holds the same bytes only has its raw key deleted;
// one that holds different bytes fails that record with an error naming the
// entity type and both keys, and its raw key stays. A facade key that does
// not exist yet is created only through a guarded create (PutIfAbsent); a
// store without one leaves the raw key in place and fails that record with a
// *GuardedCreateUnavailableError, so a record another process creates after
// Exists is never overwritten. A failed record does not stop the others: the
// errors are joined.
//
// A tenant-scoped raw key "__t:{tenant}:{entityType}:{id}" of a requested
// entity type has no facade key in the system keyspace: it is left in place
// (with a warning naming the key when a logger is given) and the system
// keyspace records of that type still move.
// Keys of other entity types, index keys and facade keys are left as they
// are, so a second run moves nothing. It returns the number of records moved.
//
// migratingKVStore runs the rewrite once, on the factory's first getter call
// of a migrated type, and only on a store with a guarded create. Until it has
// completed the factory keeps the raw-key DAOs for those types; the facade
// never reads a raw key.
func RewriteRawKVKeys(ctx context.Context, store quicbaassdk.QRDBKVStore, entityTypes ...string) (int, error) {
	return rewriteRawKVKeys(ctx, store, nil, entityTypes...)
}

func rewriteRawKVKeys(ctx context.Context, store quicbaassdk.QRDBKVStore, logger *logging.Logger, entityTypes ...string) (int, error) {
	if store == nil {
		return 0, fmt.Errorf("rewrite raw-KV keys: store cannot be nil")
	}
	moved := 0
	var errs []error
	for _, entityType := range entityTypes {
		if entityType == "" {
			return moved, fmt.Errorf("rewrite raw-KV keys: entity type is required")
		}
		records, tenantKeys, err := collectRawKVRecords(ctx, store, entityType)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if logger != nil {
			for _, key := range tenantKeys {
				logger.Warn("qrdb facade key rewrite: tenant-scoped raw record left in place",
					"entity_type", entityType, "key", key)
			}
		}
		for _, rec := range records {
			if err := moveRawKVRecord(ctx, store, entityType, rec); err != nil {
				errs = append(errs, err)
				continue
			}
			moved++
		}
	}
	return moved, errors.Join(errs...)
}

// collectRawKVRecords scans the raw-KV prefix for entityType before anything
// is written, so the scan never sees its own changes. It then scans the
// tenant-scoped prefix and returns the "__t:{tenant}:{entityType}:{id}" keys
// it finds apart: the facade serves only the system tenant's keyspace, so
// those records are not moved.
func collectRawKVRecords(ctx context.Context, store quicbaassdk.QRDBKVStore, entityType string) ([]rawKVRecord, []string, error) {
	var records []rawKVRecord
	plainPrefix := entityType + ":"
	err := store.Scan(ctx, plainPrefix, func(key string, value []byte) error {
		if id, ok := rawKVID(strings.TrimPrefix(key, plainPrefix)); ok {
			records = append(records, rawKVRecord{
				rawKey:    key,
				facadeKey: entityType + "/" + id,
				value:     append([]byte(nil), value...),
			})
		}
		return nil
	})
	if err != nil {
		return nil, nil, fmt.Errorf("rewrite raw-KV keys %q: scan %q: %w", entityType, plainPrefix, err)
	}

	var tenantKeys []string
	err = store.Scan(ctx, rawKVTenantPrefix, func(key string, _ []byte) error {
		_, rest, found := strings.Cut(strings.TrimPrefix(key, rawKVTenantPrefix), ":")
		if !found || !strings.HasPrefix(rest, plainPrefix) {
			return nil
		}
		if _, ok := rawKVID(strings.TrimPrefix(rest, plainPrefix)); ok {
			tenantKeys = append(tenantKeys, key)
		}
		return nil
	})
	if err != nil {
		return nil, nil, fmt.Errorf("rewrite raw-KV keys %q: scan %q: %w", entityType, rawKVTenantPrefix, err)
	}
	return records, tenantKeys, nil
}

// rawKVID reports whether s is a canonical decimal entity ID, the only
// suffix a raw-KV record key carries; index keys and other shapes do not
// match.
func rawKVID(s string) (string, bool) {
	id, err := strconv.ParseUint(s, 10, 64)
	if err != nil || strconv.FormatUint(id, 10) != s {
		return "", false
	}
	return s, true
}

// putIfAbsentKVStore is the guarded create of go-qrdb's sdk AtomicKVStore
// (go-qrdb sdk >= v0.47.0-alpha), declared locally because go-quicbaas sdk
// does not re-export it. Only a store that has it lets moveRawKVRecord create
// a facade key; the pinned store (go-qrdb sdk v0.19.0-alpha) does not.
type putIfAbsentKVStore interface {
	PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error)
}

// moveRawKVRecord creates rec's facade key through the store's guarded
// create, or finds it already holding the same bytes, then deletes the raw
// key. Differing bytes at the facade key, or a missing facade key on a store
// without a guarded create, fail closed and leave the raw key in place.
func moveRawKVRecord(ctx context.Context, store quicbaassdk.QRDBKVStore, entityType string, rec rawKVRecord) error {
	exists, err := store.Exists(ctx, rec.facadeKey)
	if err != nil {
		return fmt.Errorf("rewrite raw-KV keys %q: check %q: %w", entityType, rec.facadeKey, err)
	}
	if !exists {
		atomic, ok := store.(putIfAbsentKVStore)
		if !ok {
			// No guarded create: a Put here would overwrite a record another
			// process created after Exists. Leave the raw key in place.
			return &GuardedCreateUnavailableError{EntityType: entityType, FacadeKey: rec.facadeKey, RawKey: rec.rawKey}
		}
		created, err := atomic.PutIfAbsent(ctx, rec.facadeKey, rec.value)
		if err != nil {
			return fmt.Errorf("rewrite raw-KV keys %q: put %q: %w", entityType, rec.facadeKey, err)
		}
		// Not created: another writer took the key after Exists.
		exists = !created
	}
	if exists {
		current, err := store.Get(ctx, rec.facadeKey)
		if err != nil {
			return fmt.Errorf("rewrite raw-KV keys %q: read %q: %w", entityType, rec.facadeKey, err)
		}
		if !bytes.Equal(current, rec.value) {
			return fmt.Errorf("rewrite raw-KV keys %q: facade key %q holds a different record than raw key %q: %w",
				entityType, rec.facadeKey, rec.rawKey, errFacadeConflict)
		}
	}
	if err := store.Delete(ctx, rec.rawKey); err != nil {
		return fmt.Errorf("rewrite raw-KV keys %q: delete %q: %w", entityType, rec.rawKey, err)
	}
	return nil
}

// GuardedCreateUnavailableError reports a raw-KV record left in place because
// the store offers no guarded create (PutIfAbsent) for its facade key. The
// pinned store, go-qrdb sdk v0.19.0-alpha's kvstore.KVStore, has Put, Get,
// Delete, Scan, List and Exists only, and the QuicBaaS transaction client
// rejects its own request type on the embedded server, so an Exists-then-Put
// could overwrite a record another process creates in between.
type GuardedCreateUnavailableError struct {
	EntityType string
	FacadeKey  string
	RawKey     string
}

func (e *GuardedCreateUnavailableError) Error() string {
	return fmt.Sprintf("rewrite raw-KV keys %q: raw key %q left in place: the store has no guarded create (PutIfAbsent) for facade key %q",
		e.EntityType, e.RawKey, e.FacadeKey)
}
