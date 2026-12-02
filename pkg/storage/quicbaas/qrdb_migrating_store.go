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
	"sync"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// migratingKVStore serves the adopted qrdb data store and runs the one-time
// raw-KV to facade key rewrite on its first use. The store is sealed until
// the barrier gate unseals it, which happens after Factory.Start returns, so
// the rewrite cannot run at Start. Every key-value and index read or write
// first ensures the rewrite has finished: while the store stays sealed the
// rewrite fails, its error reaches the caller and the next call retries.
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

	mu   sync.Mutex
	done bool
}

var _ quicbaassdk.QRDBKVStore = (*migratingKVStore)(nil)

func newMigratingKVStore(inner quicbaassdk.QRDBKVStore, logger *logging.Logger, entityTypes ...string) *migratingKVStore {
	return &migratingKVStore{
		QRDBKVStore: inner,
		inner:       inner,
		types:       entityTypes,
		logger:      logger,
	}
}

// ensure runs the raw-KV key rewrite once. It marks the rewrite done only on
// success.
func (s *migratingKVStore) ensure(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done {
		return nil
	}
	moved, err := RewriteRawKVKeys(ctx, s.inner, s.types...)
	if err != nil {
		return err
	}
	if s.logger != nil {
		s.logger.Info("qrdb facade key rewrite done", "moved", moved)
	}
	s.done = true
	return nil
}

func (s *migratingKVStore) Put(ctx context.Context, key string, value []byte) error {
	if err := s.ensure(ctx); err != nil {
		return err
	}
	return s.inner.Put(ctx, key, value)
}

func (s *migratingKVStore) Get(ctx context.Context, key string) ([]byte, error) {
	if err := s.ensure(ctx); err != nil {
		return nil, err
	}
	return s.inner.Get(ctx, key)
}

func (s *migratingKVStore) Delete(ctx context.Context, key string) error {
	if err := s.ensure(ctx); err != nil {
		return err
	}
	return s.inner.Delete(ctx, key)
}

func (s *migratingKVStore) Scan(ctx context.Context, prefix string, fn func(key string, value []byte) error) error {
	if err := s.ensure(ctx); err != nil {
		return err
	}
	return s.inner.Scan(ctx, prefix, fn)
}

func (s *migratingKVStore) List(ctx context.Context, prefix string) ([]string, error) {
	if err := s.ensure(ctx); err != nil {
		return nil, err
	}
	return s.inner.List(ctx, prefix)
}

func (s *migratingKVStore) Exists(ctx context.Context, key string) (bool, error) {
	if err := s.ensure(ctx); err != nil {
		return false, err
	}
	return s.inner.Exists(ctx, key)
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
