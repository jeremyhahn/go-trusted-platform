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
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// migratingKVStore serves the adopted qrdb data store and runs the one-time
// raw-KV to facade key rewrite on its first use. The store is sealed until
// the barrier gate unseals it, which happens after Factory.Start returns, so
// the rewrite cannot run at Start. Every key-value and index read or write
// first runs the rewrite until it has succeeded once. A failed rewrite is
// logged once and never fails the call: while the store stays sealed the
// call itself fails and the next call retries; records the rewrite left in
// place (no guarded create, a facade conflict, see RewriteRawKVKeys) are
// retried after retryInterval while every other record is served.
//
// The mutex serialises the rewrite within this process only; it does not
// make the migration exclusive across processes.
type migratingKVStore struct {
	// QRDBKVStore supplies RegisterEntityIndexes: its index definition type
	// is not re-exported by the SDK, so it cannot be declared here. Every
	// other method is declared below and runs ensure first.
	quicbaassdk.QRDBKVStore

	inner  quicbaassdk.QRDBKVStore
	types  []string
	logger *logging.Logger
	// canCreate: the store has PutIfAbsent, so the rewrite can move records.
	canCreate bool

	mu            sync.Mutex
	done          bool
	warned        bool
	retryAt       time.Time
	retryInterval time.Duration

	// readThrough holds the facade keys served from their raw record; a Put
	// of one of them updates that record. Guarded by readMu, never by mu.
	readMu      sync.Mutex
	readThrough map[string]struct{}
}

// migratingRewriteRetryInterval spaces out reruns of a rewrite that left
// records in place, so a store without a guarded create is not rescanned on
// every call.
const migratingRewriteRetryInterval = time.Minute

var _ quicbaassdk.QRDBKVStore = (*migratingKVStore)(nil)

func newMigratingKVStore(inner quicbaassdk.QRDBKVStore, logger *logging.Logger, entityTypes ...string) *migratingKVStore {
	_, canCreate := inner.(putIfAbsentKVStore)
	if !canCreate && logger != nil {
		logger.Info("qrdb facade key rewrite off: the store has no guarded create; raw records are read through")
	}
	return &migratingKVStore{
		QRDBKVStore: inner,
		inner:       inner,
		types:       entityTypes,
		logger:      logger,
		canCreate:   canCreate,

		retryInterval: migratingRewriteRetryInterval,
	}
}

// ensure runs the raw-KV key rewrite once. It marks the rewrite done only on
// success.
func (s *migratingKVStore) ensure(ctx context.Context) error {
	if !s.canCreate {
		// Decided at construction: a store with no guarded create can never
		// move a record, so no request waits on a rescan.
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done {
		return nil
	}
	now := time.Now()
	if now.Before(s.retryAt) {
		return nil
	}
	moved, err := rewriteRawKVKeys(ctx, s.inner, s.logger, s.types...)
	if err != nil {
		// A failed rewrite never fails the caller: the records it could not
		// move stay under their raw keys and every other record is served.
		// Log it once; a record-level failure (no guarded create, a facade
		// conflict) waits retryInterval before the next run, any other error
		// (a sealed or unreachable store) is retried on the next call.
		if !s.warned && s.logger != nil {
			s.logger.Warn("qrdb facade key rewrite failed; serving the store and retrying later", "moved", moved, "error", err)
		}
		s.warned = true
		var guarded *GuardedCreateUnavailableError
		if errors.As(err, &guarded) || errors.Is(err, errFacadeConflict) {
			s.retryAt = now.Add(s.retryInterval)
		}
		return nil
	}
	if s.logger != nil {
		s.logger.Info("qrdb facade key rewrite done", "moved", moved)
	}
	s.done = true
	return nil
}

// Put writes key. A facade key whose id still belongs to a raw record (no
// facade record yet) is refused with errFacadeConflict unless the record was
// read through that key first (by Get, Scan or List): then the write is an
// update and the record
// moves to its facade key.
func (s *migratingKVStore) Put(ctx context.Context, key string, value []byte) error {
	if err := s.ensure(ctx); err != nil {
		return err
	}
	rawKey, ok := s.rawKeyFor(key)
	if !ok {
		return s.inner.Put(ctx, key, value)
	}
	exists, err := s.inner.Exists(ctx, key)
	if err != nil {
		return fmt.Errorf("qrdb facade put %q: check: %w", key, err)
	}
	if exists {
		return s.inner.Put(ctx, key, value)
	}
	rawExists, err := s.inner.Exists(ctx, rawKey)
	if err != nil {
		return fmt.Errorf("qrdb facade put %q: check raw key %q: %w", key, rawKey, err)
	}
	if !rawExists {
		return s.inner.Put(ctx, key, value)
	}
	s.readMu.Lock()
	_, read := s.readThrough[key]
	s.readMu.Unlock()
	if !read {
		return fmt.Errorf("qrdb facade put %q: raw key %q holds a record written before the facade: %w",
			key, rawKey, errFacadeConflict)
	}
	if err := s.inner.Put(ctx, key, value); err != nil {
		return err
	}
	if err := s.inner.Delete(ctx, rawKey); err != nil && s.logger != nil {
		// The facade record wins every read; the raw record is only shadowed.
		s.logger.Warn("qrdb facade put: raw key left after update", "key", rawKey, "error", err)
	}
	s.readMu.Lock()
	delete(s.readThrough, key)
	s.readMu.Unlock()
	return nil
}

// rawKeyFor maps the facade key <type>/<id> of a migrated entity type to the
// raw key <type>:<id> the previous DAOs wrote it under.
func (s *migratingKVStore) rawKeyFor(key string) (string, bool) {
	for _, entityType := range s.types {
		if rest, ok := strings.CutPrefix(key, entityType+"/"); ok {
			if _, ok := rawKVID(rest); ok {
				return entityType + ":" + rest, true
			}
		}
	}
	return "", false
}

// Get reads the facade key; when it holds no record and the raw key does,
// the raw record is served (read-through), so records written before the
// facade stay visible on a store that cannot move them.
func (s *migratingKVStore) Get(ctx context.Context, key string) ([]byte, error) {
	if err := s.ensure(ctx); err != nil {
		return nil, err
	}
	data, err := s.inner.Get(ctx, key)
	if err == nil && data != nil {
		return data, nil
	}
	rawKey, ok := s.rawKeyFor(key)
	if !ok {
		return data, err
	}
	raw, rerr := s.inner.Get(ctx, rawKey)
	if rerr != nil || raw == nil {
		return data, err
	}
	s.markReadThrough(key)
	return raw, nil
}

// markReadThrough records that key was served from its raw record, so a
// later Put of key is an update of that record, not a create.
func (s *migratingKVStore) markReadThrough(key string) {
	s.readMu.Lock()
	defer s.readMu.Unlock()
	if s.readThrough == nil {
		s.readThrough = make(map[string]struct{})
	}
	s.readThrough[key] = struct{}{}
}

// Delete removes the raw key behind the facade key first, then the facade
// key, so a read-through running between the two deletes finds nothing to
// write back and a deleted record does not reappear.
func (s *migratingKVStore) Delete(ctx context.Context, key string) error {
	if err := s.ensure(ctx); err != nil {
		return err
	}
	if rawKey, ok := s.rawKeyFor(key); ok {
		exists, err := s.inner.Exists(ctx, rawKey)
		if err != nil {
			return fmt.Errorf("qrdb facade delete %q: check raw key %q: %w", key, rawKey, err)
		}
		if exists {
			if err := s.inner.Delete(ctx, rawKey); err != nil {
				return fmt.Errorf("qrdb facade delete %q: delete raw key %q: %w", key, rawKey, err)
			}
		}
	}
	if err := s.inner.Delete(ctx, key); err != nil {
		return err
	}
	s.readMu.Lock()
	delete(s.readThrough, key)
	s.readMu.Unlock()
	return nil
}

// rawPrefixesFor returns, for a facade prefix under <type>/, the raw prefix
// <type>: with the same remainder, and the entity type.
func (s *migratingKVStore) rawPrefixesFor(prefix string) (entityType, rawPrefix string, ok bool) {
	for _, t := range s.types {
		if rest, found := strings.CutPrefix(prefix, t+"/"); found {
			return t, t + ":" + rest, true
		}
	}
	return "", "", false
}

// Scan visits the facade records under prefix, then every raw record of the
// same entity type and id range whose facade key holds no record, under its
// facade key.
func (s *migratingKVStore) Scan(ctx context.Context, prefix string, fn func(key string, value []byte) error) error {
	if err := s.ensure(ctx); err != nil {
		return err
	}
	entityType, rawPrefix, ok := s.rawPrefixesFor(prefix)
	if !ok {
		return s.inner.Scan(ctx, prefix, fn)
	}
	seen := make(map[string]struct{})
	if err := s.inner.Scan(ctx, prefix, func(key string, value []byte) error {
		seen[key] = struct{}{}
		return fn(key, value)
	}); err != nil {
		return err
	}
	var raws []rawKVRecord
	if err := s.inner.Scan(ctx, rawPrefix, func(key string, value []byte) error {
		id, ok := rawKVID(strings.TrimPrefix(key, entityType+":"))
		if !ok {
			return nil
		}
		facadeKey := entityType + "/" + id
		if _, dup := seen[facadeKey]; dup {
			return nil
		}
		raws = append(raws, rawKVRecord{rawKey: key, facadeKey: facadeKey, value: append([]byte(nil), value...)})
		return nil
	}); err != nil {
		return err
	}
	for _, rec := range raws {
		s.markReadThrough(rec.facadeKey)
		if err := fn(rec.facadeKey, rec.value); err != nil {
			return err
		}
	}
	return nil
}

// List lists the facade keys under prefix plus the facade key of every raw
// record behind it that has no facade record.
func (s *migratingKVStore) List(ctx context.Context, prefix string) ([]string, error) {
	if err := s.ensure(ctx); err != nil {
		return nil, err
	}
	keys, err := s.inner.List(ctx, prefix)
	if err != nil {
		return nil, err
	}
	entityType, rawPrefix, ok := s.rawPrefixesFor(prefix)
	if !ok {
		return keys, nil
	}
	rawKeys, err := s.inner.List(ctx, rawPrefix)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		seen[k] = struct{}{}
	}
	for _, rk := range rawKeys {
		id, ok := rawKVID(strings.TrimPrefix(rk, entityType+":"))
		if !ok {
			continue
		}
		facadeKey := entityType + "/" + id
		if _, dup := seen[facadeKey]; dup {
			continue
		}
		seen[facadeKey] = struct{}{}
		s.markReadThrough(facadeKey)
		keys = append(keys, facadeKey)
	}
	return keys, nil
}

// Exists reports a facade key as present when it or its raw key holds a
// record.
func (s *migratingKVStore) Exists(ctx context.Context, key string) (bool, error) {
	if err := s.ensure(ctx); err != nil {
		return false, err
	}
	exists, err := s.inner.Exists(ctx, key)
	if err != nil || exists {
		return exists, err
	}
	rawKey, ok := s.rawKeyFor(key)
	if !ok {
		return false, nil
	}
	return s.inner.Exists(ctx, rawKey)
}

func (s *migratingKVStore) QueryIndex(ctx context.Context, indexName string, value []byte) ([][]byte, error) {
	if err := s.ensure(ctx); err != nil {
		return nil, err
	}
	return s.inner.QueryIndex(ctx, indexName, value)
}

func (s *migratingKVStore) ScanIndex(ctx context.Context, indexName string, start, end []byte) (map[string][][]byte, error) {
	if err := s.ensure(ctx); err != nil {
		return nil, err
	}
	return s.inner.ScanIndex(ctx, indexName, start, end)
}

func (s *migratingKVStore) QueryCompoundIndex(ctx context.Context, indexName string, values [][]byte) ([][]byte, error) {
	if err := s.ensure(ctx); err != nil {
		return nil, err
	}
	return s.inner.QueryCompoundIndex(ctx, indexName, values)
}

func (s *migratingKVStore) ScanCompoundIndex(ctx context.Context, indexName string, prefixValues [][]byte, rangeStart, rangeEnd []byte) (map[string][][]byte, error) {
	if err := s.ensure(ctx); err != nil {
		return nil, err
	}
	return s.inner.ScanCompoundIndex(ctx, indexName, prefixValues, rangeStart, rangeEnd)
}
