package tenant

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"sort"

	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/service"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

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

// SystemTenantKV is the part of the QuicBaaS SDK KV client
// (quicbaassdk.KVClient) the system-tenant cleanup store uses. The platform's
// SDK client operates as the system tenant, so its KV writes land in the
// system tenant's datastore (docs/SPEC.md: system-level records live in the
// system tenant), which outlives every deleted tenant and is shared by every
// daemon of the deployment.
type SystemTenantKV interface {
	Put(ctx context.Context, req *service.PutRequest) (*service.PutResponse, error)
	Get(ctx context.Context, req *service.GetRequest) (*service.GetResponse, error)
	Delete(ctx context.Context, req *service.DeleteRequest) (*service.DeleteResponse, error)
	List(ctx context.Context, req *service.ListRequest) (*service.ListResponse, error)
}

// PendingDEKCleanupEntityType is the system-tenant KV entity type of a DEK
// cleanup record.
const PendingDEKCleanupEntityType = "tenant.pending-dek-cleanup"

// pendingDEKListPageSize bounds one List page of cleanup records.
const pendingDEKListPageSize = 256

// pendingDEKRecord is one cleanup record's KV payload. The KV ID is derived
// from the tenant ID; the record carries the tenant ID itself so a read never
// trusts the derived ID alone.
type pendingDEKRecord struct {
	TenantID string `json:"tenant_id"`
}

// kvPendingDEKCleanup keeps the pending set in the system tenant's datastore
// through the SDK, one KV entity per tenant.
type kvPendingDEKCleanup struct {
	kv SystemTenantKV
}

// NewSystemTenantPendingDEKCleanupStore returns the cleanup store a
// DEK-enabled manager uses: records persist in the system tenant's datastore
// through kv, so a restart, or another daemon, resumes the cleanup.
func NewSystemTenantPendingDEKCleanupStore(kv SystemTenantKV) (PendingDEKCleanupStore, error) {
	if kv == nil {
		return nil, ErrInvalidRequest{Reason: "system tenant KV client is required for the DEK cleanup store"}
	}
	return &kvPendingDEKCleanup{kv: kv}, nil
}

// pendingDEKKey derives the KV ID of a tenant's cleanup record (FNV-1a 64).
// Zero is reserved by the KV for "assign an ID", so it maps to one.
func pendingDEKKey(tenantID string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(tenantID))
	if k := h.Sum64(); k != 0 {
		return k
	}
	return 1
}

// read returns the tenant ID stored under tenantID's key, "" when absent.
func (s *kvPendingDEKCleanup) read(ctx context.Context, tenantID string) (string, error) {
	resp, err := s.kv.Get(ctx, &service.GetRequest{
		EntityType:  PendingDEKCleanupEntityType,
		ID:          pendingDEKKey(tenantID),
		Consistency: service.ConsistencyLevelLinearizable,
	})
	if err != nil {
		if isIAMNotFound(err) {
			return "", nil
		}
		return "", fmt.Errorf("read DEK cleanup record: %w", err)
	}
	if resp == nil || !resp.Found || len(resp.Data) == 0 {
		return "", nil
	}
	var rec pendingDEKRecord
	if err := json.Unmarshal(resp.Data, &rec); err != nil {
		return "", fmt.Errorf("decode DEK cleanup record: %w", err)
	}
	return rec.TenantID, nil
}

func (s *kvPendingDEKCleanup) Add(ctx context.Context, id string) error {
	stored, err := s.read(ctx, id)
	if err != nil {
		return err
	}
	if stored != "" && stored != id {
		return fmt.Errorf("DEK cleanup record key of tenant %q holds tenant %q", id, stored)
	}
	data, err := json.Marshal(pendingDEKRecord{TenantID: id})
	if err != nil {
		return err
	}
	if _, err := s.kv.Put(ctx, &service.PutRequest{
		EntityType:  PendingDEKCleanupEntityType,
		ID:          pendingDEKKey(id),
		Data:        data,
		Consistency: service.ConsistencyLevelLinearizable,
	}); err != nil {
		return fmt.Errorf("write DEK cleanup record: %w", err)
	}
	return nil
}

func (s *kvPendingDEKCleanup) Remove(ctx context.Context, id string) error {
	stored, err := s.read(ctx, id)
	if err != nil {
		return err
	}
	if stored != id {
		// Absent, or another tenant's record: nothing of id's to remove.
		return nil
	}
	if _, err := s.kv.Delete(ctx, &service.DeleteRequest{
		EntityType:  PendingDEKCleanupEntityType,
		ID:          pendingDEKKey(id),
		Consistency: service.ConsistencyLevelLinearizable,
	}); err != nil && !isIAMNotFound(err) {
		return fmt.Errorf("clear DEK cleanup record: %w", err)
	}
	return nil
}

func (s *kvPendingDEKCleanup) Has(ctx context.Context, id string) (bool, error) {
	stored, err := s.read(ctx, id)
	if err != nil {
		return false, err
	}
	return stored == id, nil
}

func (s *kvPendingDEKCleanup) List(ctx context.Context) ([]string, error) {
	ids := map[string]struct{}{}
	token := ""
	for {
		resp, err := s.kv.List(ctx, &service.ListRequest{
			EntityType:  PendingDEKCleanupEntityType,
			PageSize:    pendingDEKListPageSize,
			PageToken:   token,
			Consistency: service.ConsistencyLevelLinearizable,
		})
		if err != nil {
			return nil, fmt.Errorf("list DEK cleanup records: %w", err)
		}
		if resp == nil {
			break
		}
		for _, e := range resp.Entities {
			if e == nil || len(e.Data) == 0 {
				continue
			}
			var rec pendingDEKRecord
			if err := json.Unmarshal(e.Data, &rec); err != nil {
				return nil, fmt.Errorf("decode DEK cleanup record %d: %w", e.ID, err)
			}
			if rec.TenantID != "" && e.ID == pendingDEKKey(rec.TenantID) {
				ids[rec.TenantID] = struct{}{}
			}
		}
		if resp.NextPageToken == "" || resp.NextPageToken == token {
			break
		}
		token = resp.NextPageToken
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
