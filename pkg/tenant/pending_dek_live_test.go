package tenant

import (
	"context"
	"errors"
	"testing"

	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
)

// hasDEK reports whether the mock key service still holds the tenant's key.
func hasDEK(dek *mockDEKClient, tenantID string) bool {
	dek.mu.RLock()
	defer dek.mu.RUnlock()
	_, ok := dek.deks[tenantID]
	return ok
}

// A pending record left beside a live tenant (a process exit between the
// record and the IAM delete) must never cost that tenant its key.
func TestRetryPendingDEKCleanup_SkipsLiveTenant(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryPendingDEKCleanupStore()
	iamClient := &pendingCheckIAM{mockIAMClient: newMockIAMClient(), store: store}
	dek := newMockDEKClient()
	m := newPendingDEKManager(t, iamClient, dek, store)

	entity, err := m.CreateTenant(ctx, &CreateTenantRequest{Name: "alive"})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	if err := store.Add(ctx, entity.ID); err != nil {
		t.Fatalf("Add: %v", err)
	}

	if err := m.RetryPendingDEKCleanup(ctx); err != nil {
		t.Fatalf("RetryPendingDEKCleanup: %v", err)
	}
	if !hasDEK(dek, entity.ID) {
		t.Fatal("RetryPendingDEKCleanup deleted a live tenant's DEK")
	}
}

// An IAM lookup that fails is not proof the tenant is gone: the bulk
// retry reports it and keeps the key.
func TestRetryPendingDEKCleanup_FailedLookupKeepsKey(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryPendingDEKCleanupStore()
	iamClient := &pendingCheckIAM{mockIAMClient: newMockIAMClient(), store: store}
	dek := newMockDEKClient()
	m := newPendingDEKManager(t, iamClient, dek, store)

	entity, err := m.CreateTenant(ctx, &CreateTenantRequest{Name: "unknown"})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	if err := store.Add(ctx, entity.ID); err != nil {
		t.Fatalf("Add: %v", err)
	}
	iamClient.getErr = sdkerrors.NewUnavailable("tenant.get", "iam down")

	if err := m.RetryPendingDEKCleanup(ctx); err == nil {
		t.Fatal("RetryPendingDEKCleanup with IAM down: err = nil, want the lookup error")
	}
	if !hasDEK(dek, entity.ID) {
		t.Fatal("RetryPendingDEKCleanup deleted a DEK while IAM could not be read")
	}
	if pending, _ := store.Has(ctx, entity.ID); !pending {
		t.Fatal("pending record dropped after a failed lookup")
	}
}

// A retry by tenant ID whose IAM lookup fails must not read the failure as
// "tenant deleted" and destroy the key.
func TestDeleteTenant_FailedLookupNeverDeletesPendingDEK(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryPendingDEKCleanupStore()
	iamClient := &pendingCheckIAM{mockIAMClient: newMockIAMClient(), store: store}
	dek := newMockDEKClient()
	m := newPendingDEKManager(t, iamClient, dek, store)

	entity, err := m.CreateTenant(ctx, &CreateTenantRequest{Name: "unreadable"})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	if err := store.Add(ctx, entity.ID); err != nil {
		t.Fatalf("Add: %v", err)
	}
	m.cache.Delete(entity.ID)
	iamClient.getErr = sdkerrors.NewUnavailable("tenant.get", "iam down")

	err = m.DeleteTenant(ctx, entity.ID)
	if err == nil {
		t.Fatal("DeleteTenant with IAM down: err = nil")
	}
	var nf ErrTenantNotFound
	if errors.As(err, &nf) {
		t.Fatalf("DeleteTenant with IAM down: err = %v, want a storage error, not not-found", err)
	}
	if !hasDEK(dek, entity.ID) {
		t.Fatal("DeleteTenant deleted a DEK while IAM could not be read")
	}
}
