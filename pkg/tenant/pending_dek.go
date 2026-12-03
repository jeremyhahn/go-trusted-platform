package tenant

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"os"
	"path/filepath"
	"sort"
	"sync"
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
	// A record is written before the IAM delete, so it alone never proves
	// the tenant is gone: only IAM's own not-found does.
	if _, err := m.getFromIAM(ctx, tenantID); err == nil {
		return ErrStorageFailed{Operation: "DeleteTenant DEK cleanup", Err: fmt.Errorf("%w: %w", ErrDEKCleanupPending, errTenantStillInIAM)}
	} else if !isIAMNotFound(err) {
		return ErrStorageFailed{Operation: "DeleteTenant DEK cleanup", Err: fmt.Errorf("%w: confirm tenant absence: %w", ErrDEKCleanupPending, err)}
	}
	m.cache.Delete(tenantID)
	if err := m.deleteTenantDEK(ctx, tenantID); err != nil && !isIAMNotFound(err) {
		return ErrStorageFailed{Operation: "DeleteTenant DEK cleanup", Err: fmt.Errorf("%w: %w", ErrDEKCleanupPending, err)}
	}
	// The key is gone (now, or by an earlier run): the cleanup is done only
	// once its record is cleared.
	if err := m.pendingDEK.Remove(ctx, tenantID); err != nil {
		return ErrStorageFailed{Operation: "DeleteTenant clear DEK cleanup", Err: fmt.Errorf("%w: %w", ErrDEKCleanupPending, err)}
	}
	return nil
}

// dropPendingDEKRecord clears the cleanup record of a delete that did not
// happen. A record left behind is harmless: cleanupTenantDEK confirms the
// tenant's absence before it deletes any key.
func (m *Manager) dropPendingDEKRecord(ctx context.Context, tenantID string, owned bool) {
	if !owned {
		return
	}
	if err := m.pendingDEK.Remove(ctx, tenantID); err != nil {
		m.logger.Warn("pending DEK cleanup record not cleared after a refused delete",
			"tenant_id", tenantID, "error", err)
	}
}

// isIAMNotFound reports whether err is the backend's own not-found answer:
// the SDK's typed error, or a gRPC NotFound status from an in-process
// service. Every other error leaves the tenant's existence unknown.
func isIAMNotFound(err error) bool {
	if err == nil {
		return false
	}
	if sdkerrors.IsNotFound(err) {
		return true
	}
	var se interface{ GRPCStatus() *status.Status }
	return errors.As(err, &se) && se.GRPCStatus().Code() == codes.NotFound
}

// errTenantStillInIAM marks a cleanup record whose tenant IAM still holds:
// its delete never reached IAM (a process exit after the record was written)
// or is still running, so its key stays.
var errTenantStillInIAM = errors.New("tenant still exists in IAM")

// RetryPendingDEKCleanup retries the DEK deletion of every tenant whose IAM
// record was deleted but whose key cleanup did not finish (a key-service
// error, or a process exit between the two). Each record is reconciled with
// IAM first: a tenant IAM still holds keeps its key and its record, and is
// not an error. It returns the first error and keeps the failed records for
// the next retry.
func (m *Manager) RetryPendingDEKCleanup(ctx context.Context) error {
	ids, err := m.pendingDEK.List(ctx)
	if err != nil {
		return ErrStorageFailed{Operation: "list pending DEK cleanup", Err: err}
	}
	var first error
	for _, id := range ids {
		err := m.cleanupTenantDEK(ctx, id)
		if errors.Is(err, errTenantStillInIAM) {
			m.logger.Info("pending DEK cleanup skipped: tenant still in IAM", "tenant_id", id)
			continue
		}
		if err != nil && first == nil {
			first = err
		}
	}
	return first
}
