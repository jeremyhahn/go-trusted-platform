package tenant

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// pendingCheckIAM records whether the DEK cleanup was already recorded when
// the IAM delete ran, and can fail that delete.
type pendingCheckIAM struct {
	*mockIAMClient
	store      PendingDEKCleanupStore
	sawPending bool
	failDelete error
}

func (p *pendingCheckIAM) Delete(ctx context.Context, tenantID string) error {
	p.sawPending, _ = p.store.Has(ctx, tenantID)
	if p.failDelete != nil {
		return p.failDelete
	}
	return p.mockIAMClient.Delete(ctx, tenantID)
}

func newPendingDEKManager(t *testing.T, iamClient *pendingCheckIAM, dek *mockDEKClient, store PendingDEKCleanupStore) *Manager {
	t.Helper()
	cfg := &ManagerConfig{
		IAMTenantClient:   iamClient,
		IAMRoleClient:     iamClient.mockIAMClient,
		DEKClient:         dek,
		PendingDEKCleanup: store,
		Config:            DefaultConfig(),
		Logger:            newTestLogger(),
	}
	cfg.Config.EnableDEKIsolation = true
	m, err := NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	return m
}

// The pending DEK cleanup is persisted before the IAM record is deleted; a
// key-service failure keeps it and is returned; a new manager on the same
// store (a restart) finishes it by tenant ID.
func TestDeleteTenant_DEKCleanupPersistsAndRetriesAfterRestart(t *testing.T) {
	ctx := context.Background()
	store, err := NewFilePendingDEKCleanupStore(filepath.Join(t.TempDir(), "pending-dek.json"))
	if err != nil {
		t.Fatalf("NewFilePendingDEKCleanupStore: %v", err)
	}
	iamClient := &pendingCheckIAM{mockIAMClient: newMockIAMClient(), store: store}
	dek := newMockDEKClient()
	m := newPendingDEKManager(t, iamClient, dek, store)

	entity, err := m.CreateTenant(ctx, &CreateTenantRequest{Name: "doomed"})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	dek.deleteErr = errors.New("key service down")
	err = m.DeleteTenant(ctx, entity.ID)
	if !errors.Is(err, ErrDEKCleanupPending) {
		t.Fatalf("DeleteTenant with a failing key service: err = %v, want ErrDEKCleanupPending", err)
	}
	if !iamClient.sawPending {
		t.Fatal("the DEK cleanup was not recorded before the IAM delete")
	}
	if pending, _ := store.Has(ctx, entity.ID); !pending {
		t.Fatal("the pending DEK cleanup record was dropped after a key-service error")
	}

	// Restart: a fresh manager over the same store and backends.
	dek.deleteErr = nil
	restarted := newPendingDEKManager(t, iamClient, dek, store)
	if err := restarted.DeleteTenant(ctx, entity.ID); err != nil {
		t.Fatalf("DeleteTenant retry after restart: %v", err)
	}
	if _, ok := dek.deks[entity.ID]; ok {
		t.Fatal("the tenant DEK survived the retried cleanup")
	}
	if pending, _ := store.Has(ctx, entity.ID); pending {
		t.Fatal("the pending record survived a finished cleanup")
	}
	var nf ErrTenantNotFound
	if err := restarted.DeleteTenant(ctx, entity.ID); !errors.As(err, &nf) {
		t.Fatalf("DeleteTenant after the cleanup finished: err = %v, want ErrTenantNotFound", err)
	}
}

// RetryPendingDEKCleanup finishes every recorded cleanup.
func TestRetryPendingDEKCleanup_FinishesRecordedTenants(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryPendingDEKCleanupStore()
	iamClient := &pendingCheckIAM{mockIAMClient: newMockIAMClient(), store: store}
	dek := newMockDEKClient()
	m := newPendingDEKManager(t, iamClient, dek, store)

	entity, err := m.CreateTenant(ctx, &CreateTenantRequest{Name: "doomed"})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	dek.deleteErr = errors.New("key service down")
	if err := m.DeleteTenant(ctx, entity.ID); !errors.Is(err, ErrDEKCleanupPending) {
		t.Fatalf("DeleteTenant: err = %v, want ErrDEKCleanupPending", err)
	}
	if err := m.RetryPendingDEKCleanup(ctx); !errors.Is(err, ErrDEKCleanupPending) {
		t.Fatalf("RetryPendingDEKCleanup while the key service is down: err = %v", err)
	}
	dek.deleteErr = nil
	if err := m.RetryPendingDEKCleanup(ctx); err != nil {
		t.Fatalf("RetryPendingDEKCleanup: %v", err)
	}
	if ids, _ := store.List(ctx); len(ids) != 0 {
		t.Fatalf("pending after retry = %v, want none", ids)
	}
}

// faultyPendingStore wraps a store with injected Add and Remove failures.
type faultyPendingStore struct {
	PendingDEKCleanupStore
	addErr    error
	removeErr error
}

func (s *faultyPendingStore) Add(ctx context.Context, id string) error {
	if s.addErr != nil {
		return s.addErr
	}
	return s.PendingDEKCleanupStore.Add(ctx, id)
}

func (s *faultyPendingStore) Remove(ctx context.Context, id string) error {
	if s.removeErr != nil {
		return s.removeErr
	}
	return s.PendingDEKCleanupStore.Remove(ctx, id)
}

func hasDEK(d *mockDEKClient, id string) bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	_, ok := d.deks[id]
	return ok
}

// A restart right after the record is written leaves a live tenant in the
// pending set: recovery must keep its key.
func TestRetryPendingDEKCleanup_RestartAfterRecordKeepsLiveTenantKey(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryPendingDEKCleanupStore()
	iamClient := &pendingCheckIAM{mockIAMClient: newMockIAMClient(), store: store}
	dek := newMockDEKClient()
	m := newPendingDEKManager(t, iamClient, dek, store)

	entity, err := m.CreateTenant(ctx, &CreateTenantRequest{Name: "survivor"})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	if err := store.Add(ctx, entity.ID); err != nil { // the crash point
		t.Fatalf("Add: %v", err)
	}
	restarted := newPendingDEKManager(t, iamClient, dek, store)
	if err := restarted.RetryPendingDEKCleanup(ctx); err != nil {
		t.Fatalf("RetryPendingDEKCleanup: %v", err)
	}
	if !hasDEK(dek, entity.ID) {
		t.Fatal("recovery deleted the key of a tenant IAM still holds")
	}
	if ok, _ := store.Has(ctx, entity.ID); !ok {
		t.Fatal("record of a live tenant dropped; a later delete would orphan its key")
	}
}

// A cold cache and an IAM outage must not read as "tenant gone".
func TestDeleteTenant_IAMOutageOnRetryKeepsKey(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryPendingDEKCleanupStore()
	iamClient := &pendingCheckIAM{mockIAMClient: newMockIAMClient(), store: store}
	dek := newMockDEKClient()
	m := newPendingDEKManager(t, iamClient, dek, store)

	entity, err := m.CreateTenant(ctx, &CreateTenantRequest{Name: "live"})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	_ = store.Add(ctx, entity.ID)
	cold := newPendingDEKManager(t, iamClient, dek, store)
	iamClient.getErr = errors.New("iam unavailable")
	err = cold.DeleteTenant(ctx, entity.ID)
	var nf ErrTenantNotFound
	if err == nil || errors.As(err, &nf) {
		t.Fatalf("DeleteTenant during an IAM outage: err = %v, want a storage error", err)
	}
	if !hasDEK(dek, entity.ID) {
		t.Fatal("an IAM outage authorised the key delete")
	}
}

// A pending-record read failure on a retry by ID is returned, not hidden.
func TestDeleteTenant_RetryPropagatesPendingLookupError(t *testing.T) {
	ctx := context.Background()
	inner := NewMemoryPendingDEKCleanupStore()
	iamClient := &pendingCheckIAM{mockIAMClient: newMockIAMClient(), store: inner}
	m := newPendingDEKManager(t, iamClient, newMockDEKClient(), &hasErrStore{PendingDEKCleanupStore: inner})
	err := m.DeleteTenant(ctx, "gone")
	if err == nil || !strings.Contains(err.Error(), "store down") {
		t.Fatalf("DeleteTenant: err = %v, want the store error", err)
	}
}

type hasErrStore struct{ PendingDEKCleanupStore }

func (hasErrStore) Has(context.Context, string) (bool, error) {
	return false, errors.New("store down")
}

// IAM commits the delete but its answer is lost: the record stays and the
// cleanup finishes.
func TestDeleteTenant_LostIAMDeleteAnswerStillCleansKey(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryPendingDEKCleanupStore()
	iamClient := &pendingCheckIAM{mockIAMClient: newMockIAMClient(), store: store}
	dek := newMockDEKClient()
	m := newPendingDEKManager(t, iamClient, dek, store)

	entity, err := m.CreateTenant(ctx, &CreateTenantRequest{Name: "lost-answer"})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	iamClient.onDelete = func(id string) error {
		iamClient.mu.Lock()
		delete(iamClient.tenants, id)
		iamClient.mu.Unlock()
		return errors.New("connection reset")
	}
	if err := m.DeleteTenant(ctx, entity.ID); err != nil {
		t.Fatalf("DeleteTenant: %v", err)
	}
	if hasDEK(dek, entity.ID) {
		t.Fatal("key of an IAM-deleted tenant left behind")
	}
	if ok, _ := store.Has(ctx, entity.ID); ok {
		t.Fatal("record not cleared after the cleanup")
	}
}

// IAM's answer is lost and IAM cannot be asked: the record stays for a
// later retry, which finishes once IAM answers.
func TestDeleteTenant_UnknownIAMDeleteOutcomeKeepsRecord(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryPendingDEKCleanupStore()
	iamClient := &pendingCheckIAM{mockIAMClient: newMockIAMClient(), store: store}
	dek := newMockDEKClient()
	m := newPendingDEKManager(t, iamClient, dek, store)

	entity, err := m.CreateTenant(ctx, &CreateTenantRequest{Name: "unknown"})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	iamClient.onDelete = func(id string) error {
		iamClient.mu.Lock()
		delete(iamClient.tenants, id)
		iamClient.mu.Unlock()
		iamClient.getErr = errors.New("iam unavailable")
		return errors.New("connection reset")
	}
	if err := m.DeleteTenant(ctx, entity.ID); err == nil {
		t.Fatal("DeleteTenant with an unknown outcome: want an error")
	}
	if ok, _ := store.Has(ctx, entity.ID); !ok {
		t.Fatal("cleanup record dropped on an unknown IAM outcome")
	}
	iamClient.getErr = nil
	iamClient.onDelete = nil
	if err := m.DeleteTenant(ctx, entity.ID); err != nil {
		t.Fatalf("retry DeleteTenant: %v", err)
	}
	if hasDEK(dek, entity.ID) {
		t.Fatal("retry left the key behind")
	}
}

// A refused record write leaves the tenant as it was.
func TestDeleteTenant_RecordWriteFailureKeepsState(t *testing.T) {
	ctx := context.Background()
	inner := NewMemoryPendingDEKCleanupStore()
	store := &faultyPendingStore{PendingDEKCleanupStore: inner, addErr: errors.New("disk full")}
	iamClient := &pendingCheckIAM{mockIAMClient: newMockIAMClient(), store: inner}
	m := newPendingDEKManager(t, iamClient, newMockDEKClient(), store)

	entity, err := m.CreateTenant(ctx, &CreateTenantRequest{Name: "steady"})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	if err := m.DeleteTenant(ctx, entity.ID); err == nil {
		t.Fatal("DeleteTenant with a refused record write: want an error")
	}
	got, err := m.GetTenant(ctx, entity.ID)
	if err != nil {
		t.Fatalf("GetTenant: %v", err)
	}
	if got.State != entity.State {
		t.Fatalf("state = %v after a refused record write, want %v", got.State, entity.State)
	}
}

// A key already gone completes the cleanup; a failed record clear is
// returned and keeps the cleanup pending.
func TestCleanupTenantDEK_AbsentKeyCompletesAndRemoveFailurePropagates(t *testing.T) {
	ctx := context.Background()
	inner := NewMemoryPendingDEKCleanupStore()
	store := &faultyPendingStore{PendingDEKCleanupStore: inner}
	iamClient := &pendingCheckIAM{mockIAMClient: newMockIAMClient(), store: inner}
	m := newPendingDEKManager(t, iamClient, newMockDEKClient(), store)

	_ = inner.Add(ctx, "gone-a") // no key and no IAM tenant: an earlier run deleted it
	if err := m.RetryPendingDEKCleanup(ctx); err != nil {
		t.Fatalf("RetryPendingDEKCleanup on an absent key: %v", err)
	}
	if ok, _ := inner.Has(ctx, "gone-a"); ok {
		t.Fatal("absent key left its record pending")
	}

	_ = inner.Add(ctx, "gone-b")
	store.removeErr = errors.New("store down")
	if err := m.RetryPendingDEKCleanup(ctx); !errors.Is(err, ErrDEKCleanupPending) {
		t.Fatalf("RetryPendingDEKCleanup with a failed record clear: err = %v", err)
	}
}

// A refused IAM delete leaves a live tenant: its key stays and no cleanup
// record is left behind.
func TestDeleteTenant_RefusedIAMDeleteClearsPendingRecord(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryPendingDEKCleanupStore()
	iamClient := &pendingCheckIAM{mockIAMClient: newMockIAMClient(), store: store}
	dek := newMockDEKClient()
	m := newPendingDEKManager(t, iamClient, dek, store)

	entity, err := m.CreateTenant(ctx, &CreateTenantRequest{Name: "kept"})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	iamClient.failDelete = errors.New("iam refused")
	if err := m.DeleteTenant(ctx, entity.ID); err == nil {
		t.Fatal("DeleteTenant with a refused IAM delete: want an error")
	}
	if pending, _ := store.Has(ctx, entity.ID); pending {
		t.Fatal("a refused IAM delete left a pending DEK cleanup record")
	}
	if _, ok := dek.deks[entity.ID]; !ok {
		t.Fatal("a refused IAM delete removed the live tenant's DEK")
	}
}

func TestFilePendingDEKCleanupStore_RequiresPathAndRejectsCorruptFile(t *testing.T) {
	if _, err := NewFilePendingDEKCleanupStore(""); err == nil {
		t.Fatal("empty path: want an error")
	}
	path := filepath.Join(t.TempDir(), "pending.json")
	s, err := NewFilePendingDEKCleanupStore(path)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	ctx := context.Background()
	if err := s.Add(ctx, "b"); err != nil {
		t.Fatal(err)
	}
	if err := s.Add(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewFilePendingDEKCleanupStore(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if ids, _ := reopened.List(ctx); len(ids) != 2 || ids[0] != "a" || ids[1] != "b" {
		t.Fatalf("reopened list = %v, want [a b]", ids)
	}
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFilePendingDEKCleanupStore(path); err == nil {
		t.Fatal("corrupt file: want an error")
	}
}
