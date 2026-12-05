package tenant

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"

	qberrors "github.com/jeremyhahn/go-quicbaas/pkg/errors"
	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
)

// ErrDEKCleanupPending is returned by DeleteTenant when IAM removed the
// tenant but its DEK could not be deleted yet. The cleanup stays recorded in
// the manager's PendingDEKCleanupStore; DeleteTenant with the same tenant ID,
// or RetryPendingDEKCleanup, retries it.
var ErrDEKCleanupPending = errors.New("tenant deleted; DEK cleanup pending")

// PendingDEKCleanupStore records tenants whose DEK must still be deleted.
// DeleteTenant adds the tenant before it deletes the IAM record and removes
// it once the key is gone, so a crash between the two leaves a record that a
// retry can act on. A store that must survive a restart persists the set
// (see NewFilePendingDEKCleanupStore).
type PendingDEKCleanupStore interface {
	Add(ctx context.Context, tenantID string) error
	Remove(ctx context.Context, tenantID string) error
	Has(ctx context.Context, tenantID string) (bool, error)
	List(ctx context.Context) ([]string, error)
}

// memoryPendingDEKCleanup is the in-process default store: it makes the
// cleanup retryable for the life of the process only.
type memoryPendingDEKCleanup struct {
	mu  sync.Mutex
	ids map[string]struct{}
}

// NewMemoryPendingDEKCleanupStore returns an in-process store.
func NewMemoryPendingDEKCleanupStore() PendingDEKCleanupStore {
	return &memoryPendingDEKCleanup{ids: map[string]struct{}{}}
}

func (s *memoryPendingDEKCleanup) Add(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ids[id] = struct{}{}
	return nil
}

func (s *memoryPendingDEKCleanup) Remove(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.ids, id)
	return nil
}

func (s *memoryPendingDEKCleanup) Has(_ context.Context, id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.ids[id]
	return ok, nil
}

func (s *memoryPendingDEKCleanup) List(_ context.Context) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return sortedIDs(s.ids), nil
}

// filePendingDEKCleanup persists the pending set as a JSON array, replaced
// atomically (write to a temp file, fsync, rename) on every change.
type filePendingDEKCleanup struct {
	mu   sync.Mutex
	path string
}

// NewFilePendingDEKCleanupStore returns a store persisted at path, so a
// pending DEK cleanup survives a process exit.
func NewFilePendingDEKCleanupStore(path string) (PendingDEKCleanupStore, error) {
	if path == "" {
		return nil, ErrInvalidRequest{Reason: "pending DEK cleanup path is required"}
	}
	s := &filePendingDEKCleanup{path: path}
	if _, err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *filePendingDEKCleanup) load() (map[string]struct{}, error) {
	ids := map[string]struct{}{}
	b, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return ids, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read pending DEK cleanup: %w", err)
	}
	var list []string
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, fmt.Errorf("decode pending DEK cleanup: %w", err)
	}
	for _, id := range list {
		ids[id] = struct{}{}
	}
	return ids, nil
}

func (s *filePendingDEKCleanup) save(ids map[string]struct{}) error {
	b, err := json.Marshal(sortedIDs(ids))
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create pending DEK cleanup dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".pending-dek-*")
	if err != nil {
		return fmt.Errorf("write pending DEK cleanup: %w", err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return fmt.Errorf("write pending DEK cleanup: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("sync pending DEK cleanup: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close pending DEK cleanup: %w", err)
	}
	if err := os.Rename(tmp.Name(), s.path); err != nil {
		return fmt.Errorf("replace pending DEK cleanup: %w", err)
	}
	return nil
}

func (s *filePendingDEKCleanup) update(fn func(map[string]struct{})) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids, err := s.load()
	if err != nil {
		return err
	}
	fn(ids)
	return s.save(ids)
}

func (s *filePendingDEKCleanup) Add(_ context.Context, id string) error {
	return s.update(func(ids map[string]struct{}) { ids[id] = struct{}{} })
}

func (s *filePendingDEKCleanup) Remove(_ context.Context, id string) error {
	return s.update(func(ids map[string]struct{}) { delete(ids, id) })
}

func (s *filePendingDEKCleanup) Has(_ context.Context, id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids, err := s.load()
	if err != nil {
		return false, err
	}
	_, ok := ids[id]
	return ok, nil
}

func (s *filePendingDEKCleanup) List(_ context.Context) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids, err := s.load()
	if err != nil {
		return nil, err
	}
	return sortedIDs(ids), nil
}

func sortedIDs(ids map[string]struct{}) []string {
	out := make([]string, 0, len(ids))
	for id := range ids {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// cleanupTenantDEK deletes the tenant's DEK and clears its pending record.
// On failure the record stays and ErrDEKCleanupPending is returned.
func (m *Manager) cleanupTenantDEK(ctx context.Context, tenantID string) error {
	if err := m.deleteTenantDEK(ctx, tenantID); err != nil {
		// A delete that committed earlier (a lost response, or a process
		// exit before the record was cleared) leaves no key to delete: a
		// confirmed absent key is a finished cleanup, anything else stays
		// pending.
		if !m.tenantDEKAbsent(ctx, tenantID, err) {
			return ErrStorageFailed{Operation: "DeleteTenant DEK cleanup", Err: fmt.Errorf("%w: %w", ErrDEKCleanupPending, err)}
		}
		m.logger.Info("DEK already absent; cleanup complete", "tenant_id", tenantID)
	}
	if err := m.pendingDEK.Remove(ctx, tenantID); err != nil {
		// The key is gone; a stale record only makes a later retry a no-op
		// delete, so report it without failing the delete.
		m.logger.Warn("DEK deleted but pending record not cleared", "tenant_id", tenantID, "error", err)
	}
	return nil
}

// tenantDEKAbsent reports whether the key service confirms the tenant's DEK
// is gone after a delete failed with deleteErr: the delete's own not-found,
// or a status lookup's not-found. Any other answer is no confirmation.
func (m *Manager) tenantDEKAbsent(ctx context.Context, tenantID string, deleteErr error) bool {
	if isIAMNotFound(deleteErr) {
		return true
	}
	if m.dekClient == nil {
		return false
	}
	_, err := m.dekClient.TenantDEKStatus(ctx, &TenantDEKStatusRequest{TenantID: tenantID})
	return err != nil && isIAMNotFound(err)
}

// RetryPendingDEKCleanup retries the DEK deletion of every tenant whose IAM
// record was deleted but whose key cleanup did not finish (a key-service
// error, or a process exit between the two). It returns the first error and
// keeps the failed records for the next retry.
func (m *Manager) RetryPendingDEKCleanup(ctx context.Context) error {
	ids, err := m.pendingDEK.List(ctx)
	if err != nil {
		return ErrStorageFailed{Operation: "list pending DEK cleanup", Err: err}
	}
	var first error
	for _, id := range ids {
		// A record can outlive a refused or unfinished delete; only a
		// tenant IAM confirms gone gives up its key.
		gone, err := m.tenantGone(ctx, id)
		if err != nil {
			if first == nil {
				first = err
			}
			continue
		}
		if !gone {
			m.logger.Warn("pending DEK cleanup skipped: tenant still live", "tenant_id", id)
			continue
		}
		if err := m.cleanupTenantDEK(ctx, id); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// tenantGone asks IAM whether the tenant is deleted. Only a not-found
// answer counts as gone; any other lookup failure is returned, so an IAM
// outage never authorizes a key deletion.
func (m *Manager) tenantGone(ctx context.Context, tenantID string) (bool, error) {
	_, err := m.getFromIAM(ctx, tenantID)
	switch {
	case err == nil:
		return false, nil
	case isIAMNotFound(err):
		return true, nil
	default:
		return false, ErrStorageFailed{Operation: "confirm tenant deleted", Err: err}
	}
}

// isIAMNotFound reports whether an IAM error means the record does not exist.
func isIAMNotFound(err error) bool {
	return sdkerrors.IsNotFound(err) || qberrors.IsNotFound(err)
}
