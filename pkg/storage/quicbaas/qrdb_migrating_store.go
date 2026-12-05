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

// migratingKVStore is the adopted qrdb data store and the one-time raw-KV to
// facade key migration that must complete before the factory serves the
// user, registration and WebAuthn types from it (owner ruling 1844 (1): no
// record is ever read from two keys).
//
// Every key-value and index call goes to the inner store unchanged: a facade
// Get, Exists, Scan, List, Put or Delete touches the facade key it names and
// never a raw key. Until migrate has returned true the factory keeps main's
// raw-key DAOs for the three types and does not serve them from this store.
//
// The mutex serialises the migration within this process only; it does not
// make the migration exclusive across processes.
type migratingKVStore struct {
	quicbaassdk.QRDBKVStore

	inner  quicbaassdk.QRDBKVStore
	types  []string
	logger *logging.Logger
	// canCreate: the store has PutIfAbsent, so the migration can move records
	// without overwriting a concurrent facade create.
	canCreate bool

	mu        sync.Mutex
	attempted bool
	done      bool
}

// newMigratingKVStore wraps inner for the entity types whose raw-KV records
// the migration moves to their facade keys.
func newMigratingKVStore(inner quicbaassdk.QRDBKVStore, logger *logging.Logger, entityTypes ...string) *migratingKVStore {
	_, canCreate := inner.(putIfAbsentKVStore)
	if !canCreate && logger != nil {
		logger.Info("qrdb facade key migration off: the store has no guarded create; the raw-key DAOs stay in use")
	}
	return &migratingKVStore{
		QRDBKVStore: inner,
		inner:       inner,
		types:       entityTypes,
		logger:      logger,
		canCreate:   canCreate,
	}
}

// migrate runs the raw-KV to facade key migration once and reports whether it
// completed. A store with no guarded create never migrates. The first call
// decides: a failed run (a sealed store, a facade conflict) is logged and not
// retried in this process, so the caller keeps the raw-key DAOs and the next
// start tries again; every later call returns the first call's result.
func (s *migratingKVStore) migrate(ctx context.Context) bool {
	if !s.canCreate {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.attempted {
		return s.done
	}
	s.attempted = true
	moved, err := rewriteRawKVKeys(ctx, s.inner, s.logger, s.types...)
	if err != nil {
		if s.logger != nil {
			s.logger.Warn("qrdb facade key migration failed; the raw-key DAOs stay in use until the next start", "moved", moved, "error", err)
		}
		return false
	}
	if s.logger != nil {
		s.logger.Info("qrdb facade key migration done", "moved", moved)
	}
	s.done = true
	return true
}
