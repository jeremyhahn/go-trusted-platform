package tenant

import (
	"context"
	"errors"
	"os"
	"path/filepath"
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
