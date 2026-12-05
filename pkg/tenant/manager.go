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

package tenant

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/google/uuid"
	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/barrier"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant/quota"
)

// TenantBarrierClient defines the interface for per-tenant barrier operations.
// This interface is satisfied by the QRDB TenantClient
// (quicbaassdk.QRDBTenantClient) from the go-quicbaas SDK and gives the
// platform tenant manager full lifecycle control over per-tenant barriers
// (init, unseal, seal, status) across every QRDB transport (REST, gRPC, QUIC,
// MCP, Unix).
type TenantBarrierClient interface {
	// TenantBarrierInit initializes a per-tenant barrier.
	TenantBarrierInit(ctx context.Context, req *quicbaassdk.QRDBTenantBarrierInitRequest) error

	// TenantBarrierUnseal unseals a per-tenant barrier.
	TenantBarrierUnseal(ctx context.Context, req *quicbaassdk.QRDBTenantBarrierUnsealRequest) error

	// TenantBarrierSeal seals a per-tenant barrier, refusing further reads
	// and writes against the tenant namespace until unsealed again.
	TenantBarrierSeal(ctx context.Context, req *quicbaassdk.QRDBTenantBarrierSealRequest) error

	// TenantBarrierStatus reports the current sealed/initialized state and
	// active strategy metadata of a per-tenant barrier.
	TenantBarrierStatus(ctx context.Context, req *quicbaassdk.QRDBTenantBarrierStatusRequest) (*quicbaassdk.QRDBTenantBarrierStatusResponse, error)

	// TenantIsolationType reports the tenant's engine isolation type. Only
	// barrier, volume and raft tenants route their data through the
	// per-tenant barrier.
	TenantIsolationType(ctx context.Context, tenantID string) (string, error)
}

// TenantBarrierState describes the current state of a per-tenant barrier as
// returned by Manager.TenantBarrierStatus. It mirrors the SDK's
// QRDBTenantBarrierStatusResponse without exposing the wire-level type to
// platform callers.
type TenantBarrierState struct {
	// TenantID is the tenant whose barrier is being reported on.
	TenantID string

	// Sealed is true when the tenant barrier is in sealed state.
	Sealed bool

	// Initialized is true when the tenant barrier has been registered and
	// initialized at least once via TenantBarrierInit.
	Initialized bool

	// Strategy identifies the active sealing strategy (e.g. "software",
	// "shamir", "pkcs11").
	Strategy string

	// HardwareBacked is true when the active strategy uses dedicated
	// cryptographic hardware (HSM, TPM, etc.).
	HardwareBacked bool

	// Isolation is the tenant's isolation type ("prefix", "barrier",
	// "volume", "raft"). Only barrier, volume and raft tenants have a
	// per-tenant barrier; for any other the barrier fields are not
	// applicable and stay zero.
	Isolation string
}

// DEKStatus represents the status of a tenant's DEK.
type DEKStatus struct {
	Path              string
	Algorithm         string
	Version           uint64
	Status            string
	IsDefault         bool
	CreatedAt         time.Time
	RotatedAt         time.Time
	UsageCount        uint64
	BytesUsed         uint64
	MaxUsageCount     uint64
	MaxBytesUsed      uint64
	WarningPercent    int32
	UsagePercent      float64
	NeedsRotation     bool
	ReencryptProgress *ReencryptionProgress
}

// ReencryptionProgress tracks DEK rotation re-encryption progress.
type ReencryptionProgress struct {
	InProgress          bool
	TotalKeys           int32
	ProcessedKeys       int32
	FailedKeys          int32
	StartedAt           time.Time
	EstimatedCompletion time.Time
}

// DEKRotationResult represents the result of a DEK rotation operation.
type DEKRotationResult struct {
	TenantID   string
	OldVersion uint32
	NewVersion uint32
	Timestamp  time.Time
}

// RoleReconciler provisions an IAM tenant's built-in roles. It is satisfied by
// the quicbaas SDK's iam.RoleClient: Reconcile seeds every absent built-in
// role, re-permissions drifted ones, never touches custom roles, and writes
// nothing on a tenant that already matches.
type RoleReconciler interface {
	Reconcile(ctx context.Context, tenantID string) (*iam.ReconcileRolesResponse, error)
}

// Manager coordinates all tenant lifecycle operations.
// It wraps QuicBaaS IAM operations and adds platform-specific orchestration
// for quota enforcement, DEK isolation, and per-tenant barrier management.
//
// A tenant has no network identity of its own yet: the per-tenant VLAN range
// and OVS bridge were retired with the reference network (#708), and a
// tenant's routing domain becomes a VRF (plan §5.3).
type Manager struct {
	// QuicBaaS IAM SDK tenant client for tenant CRUD
	iamTenantClient iam.TenantClient

	// QuicBaaS IAM SDK role client that provisions each tenant's default roles
	iamRoleClient RoleReconciler

	// Tenant DEK client for per-tenant DEK isolation
	dekClient TenantDEKClient

	// Per-tenant barrier client for barrier init/unseal
	tenantBarrierClient TenantBarrierClient

	// Tenants whose DEK deletion is owed after the IAM delete
	pendingDEK PendingDEKCleanupStore

	// Platform barrier manager for global barrier awareness
	barrierManager *barrier.Manager

	// Component managers
	quotaEnforcer *quota.Enforcer
	usageTracker  *quota.Tracker

	// Configuration
	config *Config
	logger *slog.Logger

	// Runtime state - using sync.Map for lock-free concurrent access
	cache sync.Map // map[string]*TenantEntity
}

// ManagerConfig holds manager dependencies.
type ManagerConfig struct {
	IAMTenantClient     iam.TenantClient
	IAMRoleClient       RoleReconciler
	DEKClient           TenantDEKClient
	TenantBarrierClient TenantBarrierClient
	BarrierManager      *barrier.Manager
	QuotaEnforcer       *quota.Enforcer
	UsageTracker        *quota.Tracker
	// PendingDEKCleanup records tenants whose DEK deletion is still owed
	// after their IAM record is gone. Nil selects an in-process store; a
	// deployment with DEK isolation passes NewFilePendingDEKCleanupStore so
	// the record survives a restart.
	PendingDEKCleanup PendingDEKCleanupStore
	Config            *Config
	Logger            *slog.Logger
}

// CreateTenantRequest contains parameters for creating a new tenant.
type CreateTenantRequest struct {
	Name        string
	DisplayName string
	Labels      map[string]string
	Annotations map[string]string

	// Optional custom quotas (use defaults if nil)
	ComputeQuota *ComputeQuota
	NetworkQuota *NetworkQuota
	StorageQuota *StorageQuota
}

// UpdateTenantRequest contains parameters for updating a tenant.
type UpdateTenantRequest struct {
	DisplayName *string
	Labels      map[string]string
	Annotations map[string]string
}

// TenantQuotas holds all quota types for a tenant.
type TenantQuotas struct {
	Compute ComputeQuota
	Network NetworkQuota
	Storage StorageQuota
}

// NewManager creates a new tenant manager with the provided configuration.
func NewManager(cfg *ManagerConfig) (*Manager, error) {
	if cfg == nil {
		return nil, ErrInvalidRequest{Reason: "manager config is required"}
	}

	if cfg.IAMTenantClient == nil {
		return nil, ErrInvalidRequest{Reason: "IAM tenant client is required"}
	}

	if cfg.IAMRoleClient == nil {
		return nil, ErrInvalidRequest{Reason: "IAM role client is required"}
	}

	if cfg.Config == nil {
		cfg.Config = DefaultConfig()
	}

	if err := cfg.Config.Validate(); err != nil {
		return nil, err
	}

	// Validate DEK client is provided when DEK isolation is enabled
	if cfg.Config.EnableDEKIsolation && cfg.DEKClient == nil {
		return nil, ErrInvalidRequest{Reason: "DEK client is required when EnableDEKIsolation is true"}
	}

	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	m := &Manager{
		iamTenantClient:     cfg.IAMTenantClient,
		iamRoleClient:       cfg.IAMRoleClient,
		dekClient:           cfg.DEKClient,
		tenantBarrierClient: cfg.TenantBarrierClient,
		barrierManager:      cfg.BarrierManager,
		quotaEnforcer:       cfg.QuotaEnforcer,
		usageTracker:        cfg.UsageTracker,
		pendingDEK:          cfg.PendingDEKCleanup,
		config:              cfg.Config,
		logger:              cfg.Logger,
	}
	if m.pendingDEK == nil {
		m.pendingDEK = NewMemoryPendingDEKCleanupStore()
	}

	return m, nil
}

// CreateTenant creates a new tenant with full resource provisioning.
// Steps:
// 1. Create in QuicBaaS IAM
// 2. Initialize quotas
// 3. Create DEK (if enabled)
//
// The per-tenant barrier is left uninitialized; the operator initializes it
// with InitTenantBarrier.
func (m *Manager) CreateTenant(ctx context.Context, req *CreateTenantRequest) (*TenantEntity, error) {
	if req == nil {
		return nil, ErrInvalidRequest{Reason: "create request is required"}
	}

	if req.Name == "" {
		return nil, ErrInvalidRequest{Reason: "tenant name is required"}
	}

	m.logger.Info("creating tenant",
		slog.String("name", req.Name),
		slog.String("display_name", req.DisplayName),
	)

	// Check if tenant already exists by name
	existingTenant, err := m.GetTenantByName(ctx, req.Name)
	if err == nil && existingTenant != nil {
		return nil, ErrTenantExists{Name: req.Name}
	}
	// Create only after a completed lookup established absence: a failed
	// uniqueness check must not fall through to the IAM create.
	var notFound ErrTenantNotFound
	if err != nil && !errors.As(err, &notFound) {
		return nil, err
	}

	// Generate tenant ID
	tenantID := uuid.New().String()

	// Track resources for rollback
	var rollbackActions []func()
	defer func() {
		// Execute rollback actions in reverse order if any remain
		for i := len(rollbackActions) - 1; i >= 0; i-- {
			rollbackActions[i]()
		}
	}()

	// Step 1: Create tenant in QuicBaaS IAM
	iamTenant, err := m.createInIAM(ctx, tenantID, req.Name)
	if err != nil {
		m.logger.Error("failed to create tenant in IAM",
			slog.String("name", req.Name),
			slog.Any("error", err),
		)
		return nil, ErrStorageFailed{Operation: "CreateTenant", Err: err}
	}

	rollbackActions = append(rollbackActions, func() {
		m.logger.Warn("rolling back IAM tenant creation",
			slog.String("tenant_id", tenantID),
		)
		if delErr := m.deleteFromIAM(ctx, tenantID); delErr != nil {
			m.logger.Error("failed to rollback IAM tenant",
				slog.String("tenant_id", tenantID),
				slog.Any("error", delErr),
			)
		}
	})

	// Step 1b: Provision the tenant's default roles. Users are mirrored
	// into IAM by role name, so a tenant without them cannot hold a user.
	if err := m.EnsureDefaultRoles(ctx, tenantID); err != nil {
		return nil, err
	}

	// Create entity from IAM response
	entity := FromIAM(iamTenant)
	entity.ID = tenantID
	entity.DisplayName = req.DisplayName
	if entity.DisplayName == "" {
		entity.DisplayName = req.Name
	}
	entity.State = StateCreated
	entity.Labels = req.Labels
	entity.Annotations = req.Annotations

	// Step 2: Initialize quotas
	entity.ComputeQuota = m.config.DefaultComputeQuota
	entity.NetworkQuota = m.config.DefaultNetworkQuota
	entity.StorageQuota = m.config.DefaultStorageQuota

	if req.ComputeQuota != nil {
		entity.ComputeQuota = *req.ComputeQuota
	}
	if req.NetworkQuota != nil {
		entity.NetworkQuota = *req.NetworkQuota
	}
	if req.StorageQuota != nil {
		entity.StorageQuota = *req.StorageQuota
	}

	// Step 3: Create DEK (if enabled)
	if m.config.EnableDEKIsolation {
		dekPath, err := m.ensureTenantDEK(ctx, tenantID)
		if err != nil {
			m.logger.Error("failed to create DEK",
				slog.String("tenant_id", tenantID),
				slog.Any("error", err),
			)
			return nil, ErrDEKOperationFailed{
				TenantID:  tenantID,
				Operation: "create",
				Err:       err,
			}
		}
		entity.DEKPath = dekPath

		m.logger.Info("DEK created for tenant",
			slog.String("tenant_id", tenantID),
			slog.String("dek_path", dekPath),
		)

		rollbackActions = append(rollbackActions, func() {
			m.logger.Warn("rolling back DEK creation",
				slog.String("tenant_id", tenantID),
			)
			if delErr := m.deleteTenantDEK(ctx, tenantID); delErr != nil {
				m.logger.Error("failed to rollback DEK",
					slog.String("tenant_id", tenantID),
					slog.Any("error", delErr),
				)
			}
		})
	}

	// The per-tenant barrier is not initialized here. Its passphrase comes
	// only from the operator in InitTenantBarrier and is never defaulted, so
	// creation leaves the barrier uninitialized and sends no Initialize.

	// Transition to active state
	if err := entity.SetState(StateActive); err != nil {
		return nil, err
	}

	// Store in cache
	m.cache.Store(tenantID, entity)

	// Clear rollback actions since we succeeded
	rollbackActions = nil

	m.logger.Info("tenant created successfully",
		slog.String("tenant_id", tenantID),
		slog.String("name", req.Name),
		slog.String("dek_path", entity.DEKPath),
	)

	return entity.Clone(), nil
}

// GetTenant retrieves a tenant by ID.
func (m *Manager) GetTenant(ctx context.Context, id string) (*TenantEntity, error) {
	if id == "" {
		return nil, ErrInvalidRequest{Reason: "tenant ID is required"}
	}

	// Check cache first
	if cached, ok := m.cache.Load(id); ok {
		entity := cached.(*TenantEntity)
		return entity.Clone(), nil
	}

	// Fetch from IAM
	iamTenant, err := m.getFromIAM(ctx, id)
	if err != nil {
		return nil, ErrTenantNotFound{ID: id}
	}

	entity := FromIAM(iamTenant)

	// Enrich with DEK path
	if m.config.EnableDEKIsolation {
		entity.DEKPath = BuildDEKPath(id)
	}

	// A record cached meanwhile is the richer one: IAM carries no
	// lifecycle state, so the rebuild must never replace it.
	cached, _ := m.cache.LoadOrStore(id, entity)

	return cached.(*TenantEntity).Clone(), nil
}

// GetTenantByName retrieves a tenant by name.
func (m *Manager) GetTenantByName(ctx context.Context, name string) (*TenantEntity, error) {
	if name == "" {
		return nil, ErrInvalidRequest{Reason: "tenant name is required"}
	}

	// Search cache first
	var found *TenantEntity
	m.cache.Range(func(key, value any) bool {
		entity := value.(*TenantEntity)
		if entity.Name == name {
			found = entity
			return false
		}
		return true
	})

	if found != nil {
		return found.Clone(), nil
	}

	// Fetch from IAM
	iamTenant, err := m.getFromIAMByName(ctx, name)
	if err != nil {
		// Only a completed walk that found no match is "not found"; a
		// failed page read keeps its storage error.
		var nf ErrTenantNotFound
		if errors.As(err, &nf) {
			return nil, ErrTenantNotFound{Name: name}
		}
		return nil, err
	}

	entity := FromIAM(iamTenant)

	// Enrich with DEK path
	if m.config.EnableDEKIsolation {
		entity.DEKPath = BuildDEKPath(entity.ID)
	}

	// The IAM record holds no lifecycle state, and the SDK rewrites its
	// name to the DisplayName on update, so a by-name hit on a tenant this
	// manager already holds is answered from the cached record and never
	// replaces it. A name the cached record does not carry is a display
	// name, not the tenant's name.
	cached, loaded := m.cache.LoadOrStore(entity.ID, entity)
	if loaded && cached.(*TenantEntity).Name != name {
		return nil, ErrTenantNotFound{Name: name}
	}

	return cached.(*TenantEntity).Clone(), nil
}

// ListTenants lists all tenants with pagination.
func (m *Manager) ListTenants(ctx context.Context, limit, offset int) ([]*TenantEntity, int, error) {
	if limit <= 0 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}

	// List from IAM
	tenants, total, err := m.listFromIAM(ctx, limit, offset)
	if err != nil {
		return nil, 0, ErrStorageFailed{Operation: "ListTenants", Err: err}
	}

	entities := make([]*TenantEntity, 0, len(tenants))
	for _, t := range tenants {
		// A cached tenant is the richer record: IAM carries no lifecycle
		// state, quotas, labels or annotations, so replacing it with
		// FromIAM would reset an active tenant to "created".
		if cached, ok := m.cache.Load(t.ID); ok {
			entities = append(entities, cached.(*TenantEntity).Clone())
			continue
		}

		entity := FromIAM(&t)

		// Enrich with DEK path
		if m.config.EnableDEKIsolation {
			entity.DEKPath = BuildDEKPath(entity.ID)
		}

		// Update cache
		m.cache.Store(entity.ID, entity)
		entities = append(entities, entity.Clone())
	}

	return entities, total, nil
}

// UpdateTenant updates tenant metadata.
func (m *Manager) UpdateTenant(ctx context.Context, id string, req *UpdateTenantRequest) (*TenantEntity, error) {
	if id == "" {
		return nil, ErrInvalidRequest{Reason: "tenant ID is required"}
	}
	if req == nil {
		return nil, ErrInvalidRequest{Reason: "update request is required"}
	}

	entity, err := m.GetTenant(ctx, id)
	if err != nil {
		return nil, err
	}

	m.logger.Info("updating tenant",
		slog.String("tenant_id", id),
	)

	// Apply updates
	if req.DisplayName != nil {
		entity.DisplayName = *req.DisplayName
	}

	if req.Labels != nil {
		entity.Labels = req.Labels
	}

	if req.Annotations != nil {
		entity.Annotations = req.Annotations
	}

	entity.UpdatedAt = time.Now()

	// Update in IAM
	if err := m.updateInIAM(ctx, entity); err != nil {
		return nil, ErrStorageFailed{Operation: "UpdateTenant", Err: err}
	}

	// Update cache
	m.cache.Store(id, entity)

	m.logger.Info("tenant updated successfully",
		slog.String("tenant_id", id),
	)

	return entity.Clone(), nil
}

// DeleteTenant deletes a tenant and all its resources.
// Steps:
// 1. Set state to deleting
// 2. Delete DEK
// 3. Delete from QuicBaaS IAM, which deprovisions the tenant's users and
// then destroys the per-tenant barrier. The platform does not seal the
// barrier first: the upstream user deprovisioning refuses a sealed tenant.
func (m *Manager) DeleteTenant(ctx context.Context, id string) error {
	if id == "" {
		return ErrInvalidRequest{Reason: "tenant ID is required"}
	}

	entity, err := m.GetTenant(ctx, id)
	if err != nil {
		// A tenant IAM already deleted may still owe its DEK cleanup
		// (key-service error, or a process exit before it): a retry by
		// tenant ID finishes it.
		var nf ErrTenantNotFound
		if errors.As(err, &nf) {
			if pending, perr := m.pendingDEK.Has(ctx, id); perr == nil && pending {
				// GetTenant reports any IAM failure as not found; only
				// IAM's own not-found authorizes the key deletion.
				gone, gerr := m.tenantGone(ctx, id)
				if gerr != nil {
					return gerr
				}
				if !gone {
					return ErrStorageFailed{Operation: "DeleteTenant", Err: fmt.Errorf("tenant %s still present in IAM", id)}
				}
				return m.cleanupTenantDEK(ctx, id)
			}
		}
		return err
	}

	m.logger.Info("deleting tenant",
		slog.String("tenant_id", id),
		slog.String("name", entity.Name),
	)

	// Step 1: the barrier precondition, before any destructive work. IAM
	// deprovisions the tenant's users through its open barrier, so a sealed
	// barrier would refuse the delete after the state change and the DEK
	// removal; refuse it here instead, with nothing changed.
	if err := m.requireDeletableBarrier(ctx, id); err != nil {
		return err
	}

	// Step 2: Set state to deleting on the caller's copy; it is published
	// only once the DEK cleanup intent is recorded, so a failed record
	// leaves the cached tenant as it was.
	if err := entity.SetState(StateDeleting); err != nil {
		return err
	}

	// Step 3: record the DEK cleanup the delete will owe, before the IAM
	// record goes: a process exit between the IAM delete and the key delete
	// then leaves a record a retry by tenant ID acts on.
	ownsDEK := m.config.EnableDEKIsolation && entity.DEKPath != ""
	if ownsDEK {
		if err := m.pendingDEK.Add(ctx, id); err != nil {
			return ErrStorageFailed{Operation: "DeleteTenant record DEK cleanup", Err: err}
		}
	}
	prior, hadPrior := m.cache.Load(id)
	m.cache.Store(id, entity)

	// Step 4: Delete from QuicBaaS IAM. The upstream delete deprovisions the
	// tenant's users while the barrier is still open, then destroys it.
	if err := m.deleteFromIAM(ctx, id); err != nil {
		m.logger.Error("failed to delete tenant from IAM",
			slog.String("tenant_id", id),
			slog.Any("error", err),
		)
		// The error alone does not say whether IAM committed the delete
		// (a lost response): ask IAM. Only a tenant IAM still holds is a
		// refusal; one IAM reports gone was deleted; an unanswered lookup
		// keeps the pending record for a retry to reconcile.
		gone, gerr := m.tenantGone(ctx, id)
		switch {
		case gerr != nil:
			m.logger.Warn("IAM delete outcome unknown; DEK cleanup stays pending",
				slog.String("tenant_id", id), slog.Any("error", gerr))
			return ErrStorageFailed{Operation: "DeleteTenant", Err: err}
		case !gone:
			// The tenant is still live and still needs its key.
			if hadPrior {
				m.cache.CompareAndSwap(id, entity, prior)
			} else {
				m.cache.CompareAndDelete(id, entity)
			}
			if ownsDEK {
				if rerr := m.pendingDEK.Remove(ctx, id); rerr != nil {
					m.logger.Warn("pending DEK cleanup record not cleared after a refused IAM delete",
						slog.String("tenant_id", id), slog.Any("error", rerr))
				}
			}
			return ErrStorageFailed{Operation: "DeleteTenant", Err: err}
		}
		m.logger.Info("IAM confirms the tenant deleted despite the delete error",
			slog.String("tenant_id", id))
	}

	// The IAM record is gone: drop the cached entry whatever the key
	// cleanup does.
	m.cache.Delete(id)
	if m.usageTracker != nil {
		m.usageTracker.Invalidate(id)
	}
	// The QRDB client bound to the tenant goes with it.
	if f, ok := m.tenantBarrierClient.(interface{ forget(string) }); ok {
		f.forget(id)
	}

	// Step 5: Delete the DEK only once IAM has deprovisioned the tenant: a
	// refused IAM delete leaves a live tenant, which still needs its key. A
	// failure keeps the pending record and is returned, so the caller can
	// retry the delete by tenant ID.
	if ownsDEK {
		if err := m.cleanupTenantDEK(ctx, id); err != nil {
			m.logger.Error("failed to delete DEK; cleanup pending",
				slog.String("tenant_id", id),
				slog.String("dek_path", entity.DEKPath),
				slog.Any("error", err),
			)
			return err
		}
		m.logger.Info("DEK deleted for tenant",
			slog.String("tenant_id", id),
			slog.String("dek_path", entity.DEKPath),
		)
	}

	m.logger.Info("tenant deleted successfully",
		slog.String("tenant_id", id),
		slog.String("name", entity.Name),
	)

	return nil
}

// SuspendTenant moves a tenant to the suspended state. Blocking the
// tenant's traffic belongs to its VRF (plan §5.3); until tenancy has a
// routing domain, suspension is a state change only.
func (m *Manager) SuspendTenant(ctx context.Context, id string) error {
	if id == "" {
		return ErrInvalidRequest{Reason: "tenant ID is required"}
	}

	entity, err := m.GetTenant(ctx, id)
	if err != nil {
		return err
	}

	m.logger.Info("suspending tenant",
		slog.String("tenant_id", id),
		slog.String("name", entity.Name),
	)

	// Transition state
	if err := entity.SetState(StateSuspended); err != nil {
		return err
	}

	// Update cache
	entity.UpdatedAt = time.Now()
	m.cache.Store(id, entity)

	m.logger.Info("tenant suspended successfully",
		slog.String("tenant_id", id),
	)

	return nil
}

// ResumeTenant resumes a suspended tenant.
func (m *Manager) ResumeTenant(ctx context.Context, id string) error {
	if id == "" {
		return ErrInvalidRequest{Reason: "tenant ID is required"}
	}

	entity, err := m.GetTenant(ctx, id)
	if err != nil {
		return err
	}

	// Resuming an active tenant is a same-state transition: it succeeds
	// without a change so a retried resume never fails
	// (docs/tenant/engineering.md §2 rule 3).
	if entity.State == StateActive {
		return nil
	}

	if entity.State != StateSuspended {
		return ErrInvalidTransition{
			From: entity.State,
			To:   StateActive,
		}
	}

	m.logger.Info("resuming tenant",
		slog.String("tenant_id", id),
		slog.String("name", entity.Name),
	)

	// Transition state
	if err := entity.SetState(StateActive); err != nil {
		return err
	}

	// Update cache
	entity.UpdatedAt = time.Now()
	m.cache.Store(id, entity)

	m.logger.Info("tenant resumed successfully",
		slog.String("tenant_id", id),
	)

	return nil
}

// GetQuotas returns tenant quotas.
func (m *Manager) GetQuotas(ctx context.Context, tenantID string) (*TenantQuotas, error) {
	entity, err := m.GetTenant(ctx, tenantID)
	if err != nil {
		return nil, err
	}

	return &TenantQuotas{
		Compute: entity.ComputeQuota,
		Network: entity.NetworkQuota,
		Storage: entity.StorageQuota,
	}, nil
}

// UpdateQuotas updates tenant quotas.
func (m *Manager) UpdateQuotas(ctx context.Context, tenantID string, quotas *TenantQuotas) error {
	if quotas == nil {
		return ErrInvalidRequest{Reason: "quotas are required"}
	}

	entity, err := m.GetTenant(ctx, tenantID)
	if err != nil {
		return err
	}

	m.logger.Info("updating tenant quotas",
		slog.String("tenant_id", tenantID),
	)

	// Only limits come from the request; the usage counters are the
	// tenant's own and survive every update.
	entity.ComputeQuota.SetLimits(quotas.Compute)
	entity.NetworkQuota.SetLimits(quotas.Network)
	entity.StorageQuota.SetLimits(quotas.Storage)
	entity.UpdatedAt = time.Now()

	// Update cache
	m.cache.Store(tenantID, entity)

	m.logger.Info("tenant quotas updated successfully",
		slog.String("tenant_id", tenantID),
	)

	return nil
}

// GetUsage returns tenant resource usage. When the usage tracker is not
// configured (e.g. on a daemon wired with IAM-only tenant management),
// the manager returns a zero-valued TenantUsage for an existing tenant
// rather than an error so dashboards and admin tools can still render
// the page without the optional quota subsystem online.
func (m *Manager) GetUsage(ctx context.Context, tenantID string) (*quota.TenantUsage, error) {
	if m.usageTracker == nil {
		if _, err := m.GetTenant(ctx, tenantID); err != nil {
			return nil, err
		}
		return &quota.TenantUsage{TenantID: tenantID, Timestamp: time.Now()}, nil
	}

	return m.usageTracker.GetAllUsage(ctx, tenantID)
}

// entityAvailable maps a quota resource to the capacity a tenant entity
// still has for it. Volumes are absent: the entity tracks volume capacity
// in GB, not a volume count.
var entityAvailable = map[quota.ResourceType]func(*TenantEntity) int64{
	quota.ResourceVMs:        func(t *TenantEntity) int64 { return t.ComputeQuota.AvailableVMs() },
	quota.ResourceContainers: func(t *TenantEntity) int64 { return t.ComputeQuota.AvailableContainers() },
	quota.ResourceVCPUs:      func(t *TenantEntity) int64 { return t.ComputeQuota.AvailableVCPUs() },
	quota.ResourceMemory:     func(t *TenantEntity) int64 { return t.ComputeQuota.AvailableMemoryMB() },
	quota.ResourceDisk:       func(t *TenantEntity) int64 { return t.ComputeQuota.AvailableDiskGB() },
	quota.ResourceBridges:    func(t *TenantEntity) int64 { return t.NetworkQuota.AvailableBridges() },
	quota.ResourcePorts:      func(t *TenantEntity) int64 { return t.NetworkQuota.AvailablePorts() },
	quota.ResourceBandwidth:  func(t *TenantEntity) int64 { return t.NetworkQuota.MaxBandwidthMbps },
	quota.ResourceSnapshots:  func(t *TenantEntity) int64 { return t.StorageQuota.AvailableSnapshots() },
}

// CheckQuota checks if a resource request can be fulfilled. Without a
// quota enforcer (IAM-only tenant management) the tenant entity's own
// quotas, as set by CreateTenant and UpdateQuotas, are the limits.
func (m *Manager) CheckQuota(ctx context.Context, tenantID string, resource quota.ResourceType, amount int64) error {
	if m.quotaEnforcer != nil {
		return m.quotaEnforcer.CheckQuota(ctx, tenantID, resource, amount)
	}

	entity, err := m.GetTenant(ctx, tenantID)
	if err != nil {
		return err
	}

	available, ok := entityAvailable[resource]
	if !ok {
		return ErrInvalidRequest{Reason: fmt.Sprintf("resource %q is not tracked without a quota enforcer", resource)}
	}

	if remaining := available(entity); amount > remaining {
		return ErrQuotaExceeded{
			TenantID:  tenantID,
			Resource:  string(resource),
			Requested: amount,
			Available: remaining,
		}
	}
	return nil
}

// ReserveQuota reserves quota for a pending resource creation.
func (m *Manager) ReserveQuota(ctx context.Context, tenantID string, resource quota.ResourceType, amount int64) (*quota.Reservation, error) {
	if m.quotaEnforcer == nil {
		return nil, ErrInvalidRequest{Reason: "quota enforcer not configured"}
	}

	return m.quotaEnforcer.Reserve(ctx, tenantID, resource, amount)
}

// CommitQuota commits a quota reservation.
func (m *Manager) CommitQuota(ctx context.Context, reservationID string) error {
	if m.quotaEnforcer == nil {
		return ErrInvalidRequest{Reason: "quota enforcer not configured"}
	}

	return m.quotaEnforcer.Commit(ctx, reservationID)
}

// ReleaseQuota releases a quota reservation or used quota.
func (m *Manager) ReleaseQuota(ctx context.Context, reservationID string) error {
	if m.quotaEnforcer == nil {
		return ErrInvalidRequest{Reason: "quota enforcer not configured"}
	}

	return m.quotaEnforcer.Release(ctx, reservationID)
}

// RotateTenantDEK rotates the DEK for a tenant.
//
// Deprecated: Use RotateTenantDEKWithOptions for full rotation result.
func (m *Manager) RotateTenantDEK(ctx context.Context, tenantID string) error {
	_, err := m.RotateTenantDEKWithOptions(ctx, tenantID, false)
	return err
}

// RotateTenantDEKWithOptions rotates the DEK for a tenant with additional options.
// If background is true, the rotation will be performed asynchronously.
// Returns a DEKRotationResult containing the old and new version numbers.
func (m *Manager) RotateTenantDEKWithOptions(ctx context.Context, tenantID string, background bool) (*DEKRotationResult, error) {
	if tenantID == "" {
		return nil, ErrInvalidRequest{Reason: "tenant ID is required"}
	}

	if !m.config.EnableDEKIsolation {
		return nil, ErrInvalidRequest{Reason: "DEK isolation is not enabled"}
	}

	if m.dekClient == nil {
		return nil, ErrInvalidRequest{Reason: "DEK client is not configured"}
	}

	entity, err := m.GetTenant(ctx, tenantID)
	if err != nil {
		return nil, err
	}

	if entity.DEKPath == "" {
		return nil, ErrInvalidRequest{Reason: "tenant has no DEK configured"}
	}

	m.logger.Info("rotating tenant DEK",
		slog.String("tenant_id", tenantID),
		slog.String("dek_path", entity.DEKPath),
		slog.Bool("background", background),
	)

	req := &RotateTenantDEKRequest{
		TenantID:              tenantID,
		Reason:                fmt.Sprintf("tenant DEK rotation for %s", tenantID),
		AutoStartReencryption: background,
	}

	resp, err := m.dekClient.RotateTenantDEK(ctx, req)
	if err != nil {
		m.logger.Error("failed to rotate DEK",
			slog.String("tenant_id", tenantID),
			slog.String("dek_path", entity.DEKPath),
			slog.Any("error", err),
		)
		return nil, ErrDEKOperationFailed{
			TenantID:  tenantID,
			Operation: "rotate",
			Err:       err,
		}
	}

	m.logger.Info("DEK rotated successfully",
		slog.String("tenant_id", tenantID),
		slog.String("dek_path", entity.DEKPath),
		slog.Uint64("old_version", resp.OldVersion),
		slog.Uint64("new_version", resp.NewVersion),
	)

	return &DEKRotationResult{
		TenantID:   tenantID,
		OldVersion: uint32(resp.OldVersion),
		NewVersion: uint32(resp.NewVersion),
		Timestamp:  resp.RotatedAt,
	}, nil
}

// GetTenantDEKStatus returns the status of a tenant's DEK.
func (m *Manager) GetTenantDEKStatus(ctx context.Context, tenantID string) (*DEKStatus, error) {
	if tenantID == "" {
		return nil, ErrInvalidRequest{Reason: "tenant ID is required"}
	}

	if !m.config.EnableDEKIsolation {
		return nil, ErrInvalidRequest{Reason: "DEK isolation is not enabled"}
	}

	if m.dekClient == nil {
		return nil, ErrInvalidRequest{Reason: "DEK client is not configured"}
	}

	entity, err := m.GetTenant(ctx, tenantID)
	if err != nil {
		return nil, err
	}

	if entity.DEKPath == "" {
		return nil, ErrInvalidRequest{Reason: "tenant has no DEK configured"}
	}

	resp, err := m.dekClient.TenantDEKStatus(ctx, &TenantDEKStatusRequest{TenantID: tenantID})
	if err != nil {
		m.logger.Error("failed to get DEK status",
			slog.String("tenant_id", tenantID),
			slog.String("dek_path", entity.DEKPath),
			slog.Any("error", err),
		)
		return nil, ErrDEKOperationFailed{
			TenantID:  tenantID,
			Operation: "status",
			Err:       err,
		}
	}

	status := &DEKStatus{
		Path:      entity.DEKPath,
		Algorithm: resp.Algorithm,
		Version:   resp.CurrentVersion,
		CreatedAt: resp.CreatedAt,
	}

	if resp.RotatedAt != nil {
		status.RotatedAt = *resp.RotatedAt
	}

	// Include re-encryption progress if available
	if resp.ReencryptionInProgress {
		status.ReencryptProgress = &ReencryptionProgress{
			InProgress: true,
		}
	}

	return status, nil
}

// ---------------------------------------------------------------------------
// Per-tenant barrier operations
// ---------------------------------------------------------------------------

// InitTenantBarrier explicitly initializes the per-tenant barrier for the
// given tenant. This is useful when the automatic initialization during
// CreateTenant was skipped or failed.
//
// The passphrase is supplied by the operator in the Initialize request. It is
// passed straight to the barrier and never stored, logged or defaulted; an
// empty one is refused with ErrInvalidRequest before the barrier is called
// (go-qrdb refuses it with ErrEmptyPassphrase too).
// A tenant whose data does not route through a per-tenant barrier (prefix
// isolation) is refused with ErrInvalidRequest.
func (m *Manager) InitTenantBarrier(ctx context.Context, tenantID string, passphrase []byte) error {
	if tenantID == "" {
		return ErrInvalidRequest{Reason: "tenant ID is required"}
	}
	if len(passphrase) == 0 {
		return ErrInvalidRequest{Reason: "barrier passphrase is required"}
	}

	if m.tenantBarrierClient == nil {
		return ErrInvalidRequest{Reason: "tenant barrier client is not configured"}
	}

	// Verify tenant exists
	if _, err := m.GetTenant(ctx, tenantID); err != nil {
		return err
	}

	if err := m.requireBarrierIsolation(ctx, tenantID, "init"); err != nil {
		return err
	}

	return m.initTenantBarrierInternal(ctx, tenantID, passphrase)
}

// UnsealTenantBarrier explicitly unseals a per-tenant barrier using the
// provided key material.
// A tenant whose data does not route through a per-tenant barrier (prefix
// isolation) is refused with ErrInvalidRequest.
func (m *Manager) UnsealTenantBarrier(ctx context.Context, tenantID string, key []byte) error {
	if tenantID == "" {
		return ErrInvalidRequest{Reason: "tenant ID is required"}
	}

	if len(key) == 0 {
		return ErrInvalidRequest{Reason: "unseal key is required"}
	}

	if m.tenantBarrierClient == nil {
		return ErrInvalidRequest{Reason: "tenant barrier client is not configured"}
	}

	// Verify tenant exists
	if _, err := m.GetTenant(ctx, tenantID); err != nil {
		return err
	}

	if err := m.requireBarrierIsolation(ctx, tenantID, "unseal"); err != nil {
		return err
	}

	req := &quicbaassdk.QRDBTenantBarrierUnsealRequest{
		TenantID: tenantID,
		Key:      key,
	}

	if err := m.tenantBarrierClient.TenantBarrierUnseal(ctx, req); err != nil {
		return ErrBarrierOperationFailed{
			TenantID:  tenantID,
			Operation: "unseal",
			Err:       err,
		}
	}

	m.logger.Info("per-tenant barrier unsealed",
		slog.String("tenant_id", tenantID),
	)

	return nil
}

// SealTenantBarrier seals a per-tenant barrier, returning it to the sealed
// state. Subsequent reads and writes against the tenant's namespace fail
// until the barrier is unsealed again via UnsealTenantBarrier. The tenant
// must exist and its barrier must have been previously initialized.
// A tenant whose data does not route through a per-tenant barrier (prefix
// isolation) is refused with ErrInvalidRequest.
func (m *Manager) SealTenantBarrier(ctx context.Context, tenantID string) error {
	if tenantID == "" {
		return ErrInvalidRequest{Reason: "tenant ID is required"}
	}
	if m.tenantBarrierClient == nil {
		return ErrBarrierNotSupported{Operation: "SealTenantBarrier"}
	}
	if err := m.requireBarrierIsolation(ctx, tenantID, "seal"); err != nil {
		return err
	}

	req := &quicbaassdk.QRDBTenantBarrierSealRequest{TenantID: tenantID}
	if err := m.tenantBarrierClient.TenantBarrierSeal(ctx, req); err != nil {
		return ErrStorageFailed{Operation: "SealTenantBarrier", Err: err}
	}

	m.logger.Info("per-tenant barrier sealed", slog.String("tenant_id", tenantID))

	return nil
}

// TenantBarrierStatus returns the current sealed/initialized state, active
// strategy metadata and isolation type of a per-tenant barrier. When the
// barrier has never been registered the response carries Sealed=true,
// Initialized=false, and an empty Strategy — callers can use the Initialized
// flag to decide whether to call InitTenantBarrier first.
//
// A tenant whose isolation type has no per-tenant barrier (prefix isolation
// reports "prefix") gets a state carrying only TenantID and Isolation, and
// the barrier backend is not asked. A failed isolation lookup fails closed.
func (m *Manager) TenantBarrierStatus(ctx context.Context, tenantID string) (*TenantBarrierState, error) {
	if tenantID == "" {
		return nil, ErrInvalidRequest{Reason: "tenant ID is required"}
	}
	if m.tenantBarrierClient == nil {
		return nil, ErrBarrierNotSupported{Operation: "TenantBarrierStatus"}
	}

	iso, err := m.tenantBarrierClient.TenantIsolationType(ctx, tenantID)
	if err != nil {
		return nil, ErrStorageFailed{Operation: "TenantIsolationType", Err: err}
	}
	switch iso {
	case string(quicbaassdk.TenantIsolationBarrier), string(quicbaassdk.TenantIsolationVolume), string(quicbaassdk.TenantIsolationRaft):
	default:
		if iso == "" {
			iso = "prefix"
		}
		return &TenantBarrierState{TenantID: tenantID, Isolation: iso}, nil
	}

	req := &quicbaassdk.QRDBTenantBarrierStatusRequest{TenantID: tenantID}
	resp, err := m.tenantBarrierClient.TenantBarrierStatus(ctx, req)
	if err != nil {
		return nil, ErrStorageFailed{Operation: "TenantBarrierStatus", Err: err}
	}
	if resp == nil {
		return nil, ErrStorageFailed{Operation: "TenantBarrierStatus", Err: ErrNilBarrierStatus}
	}

	return &TenantBarrierState{
		TenantID:       resp.TenantID,
		Sealed:         resp.Sealed,
		Initialized:    resp.Initialized,
		Strategy:       resp.Strategy,
		HardwareBacked: resp.HardwareBacked,
		Isolation:      iso,
	}, nil
}

// BarrierManager returns the platform barrier manager, or nil if not configured.
func (m *Manager) BarrierManager() *barrier.Manager {
	return m.barrierManager
}

// BarrierConfigured reports whether the manager has a per-tenant barrier
// backend. Without one, every barrier operation fails (GetStatus and Seal
// with ErrBarrierNotSupported, Init and Unseal on the missing client), so a
// transport mounts those operations as not configured instead.
func (m *Manager) BarrierConfigured() bool {
	return m != nil && m.tenantBarrierClient != nil
}

// DEKConfigured reports whether the manager has a per-tenant DEK backend.
// Without one, RotateTenantDEK and GetTenantDEKStatus cannot answer.
func (m *Manager) DEKConfigured() bool {
	// A DEK client with isolation off serves no DEK route: GetTenantDEKStatus
	// and RotateTenantDEKWithOptions refuse every request, so the capability
	// is off too.
	return m != nil && m.dekClient != nil && m.config.EnableDEKIsolation
}

// ---------------------------------------------------------------------------
// Sync and cache operations
// ---------------------------------------------------------------------------

// Sync synchronizes manager state with external systems.
func (m *Manager) Sync(ctx context.Context) error {
	m.logger.Info("synchronizing manager state")

	// Sync usage tracker
	if m.usageTracker != nil {
		if err := m.usageTracker.SyncAll(ctx); err != nil {
			m.logger.Error("failed to sync usage tracker",
				slog.Any("error", err),
			)
		}
	}

	// Clean up expired quota reservations
	if m.quotaEnforcer != nil {
		cleaned := m.quotaEnforcer.CleanupExpiredReservations()
		if cleaned > 0 {
			m.logger.Info("cleaned up expired reservations",
				slog.Int("count", cleaned),
			)
		}
	}

	m.logger.Info("manager state synchronized")

	return nil
}

// InvalidateCache clears the tenant cache for a specific tenant or all tenants.
func (m *Manager) InvalidateCache(tenantID string) {
	if tenantID == "" {
		// Clear all cache entries
		m.cache.Range(func(key, _ any) bool {
			m.cache.Delete(key)
			return true
		})
		m.logger.Debug("cleared all tenant cache entries")
	} else {
		m.cache.Delete(tenantID)
		m.logger.Debug("cleared tenant cache entry",
			slog.String("tenant_id", tenantID),
		)
	}
}

// GetCacheSize returns the number of cached tenant entities.
func (m *Manager) GetCacheSize() int {
	count := 0
	m.cache.Range(func(_, _ any) bool {
		count++
		return true
	})
	return count
}

// ---------------------------------------------------------------------------
// IAM integration methods (using go-quicbaas SDK)
// ---------------------------------------------------------------------------

func (m *Manager) createInIAM(ctx context.Context, id, name string) (*iam.Tenant, error) {
	req := &iam.CreateTenantRequest{
		ID:   id,
		Name: name,
	}

	tenant, err := m.iamTenantClient.Create(ctx, req)
	if err != nil {
		return nil, err
	}

	return tenant, nil
}

// EnsureDefaultRoles provisions the IAM tenant's built-in roles through the
// SDK. It is idempotent: on a tenant that already carries them it writes
// nothing, and it never alters a custom role. CreateTenant calls it for every
// new tenant; the startup user reconcile calls it for tenants created before
// the roles were provisioned.
func (m *Manager) EnsureDefaultRoles(ctx context.Context, tenantID string) error {
	if tenantID == "" {
		return ErrInvalidRequest{Reason: "tenant ID is required"}
	}

	resp, err := m.iamRoleClient.Reconcile(ctx, tenantID)
	if err != nil {
		m.logger.Error("failed to provision default IAM roles",
			slog.String("tenant_id", tenantID),
			slog.Any("error", err),
		)
		return ErrDefaultRolesFailed{TenantID: tenantID, Err: err}
	}

	if resp != nil && resp.Changed {
		created := make([]string, 0, len(resp.Roles))
		for _, role := range resp.Roles {
			if role.Created {
				created = append(created, role.Name)
			}
		}
		m.logger.Info("provisioned default IAM roles",
			slog.String("tenant_id", tenantID),
			slog.Any("created", created),
		)
	}

	return nil
}

func (m *Manager) getFromIAM(ctx context.Context, id string) (*iam.Tenant, error) {
	tenant, err := m.iamTenantClient.Get(ctx, id)
	if err != nil {
		return nil, err
	}

	return tenant, nil
}

func (m *Manager) getFromIAMByName(ctx context.Context, name string) (*iam.Tenant, error) {
	var found *iam.Tenant
	err := m.walkIAMTenants(ctx, func(t *iam.Tenant, _ int) bool {
		if t.Name == name {
			found = t
			return false
		}
		return true
	})
	if err != nil {
		return nil, err
	}
	if found == nil {
		return nil, ErrTenantNotFound{Name: name}
	}
	return found, nil
}

// walkIAMTenants reads every IAM tenant once, sorts them by ID and calls
// visit with each tenant and the number of tenants read. The walk stops
// when visit returns false.
func (m *Manager) walkIAMTenants(ctx context.Context, visit func(t *iam.Tenant, total int) bool) error {
	// The walk shares listAllIAMTenants with the directory, so a cold-cache
	// lookup reaches tenants on every IAM page, not only the first.
	all, err := m.listAllIAMTenants(ctx)
	if err != nil {
		return err
	}
	for i := range all {
		if !visit(&all[i], len(all)) {
			return nil
		}
	}
	return nil
}

// listAllIAMTenants reads every IAM page, following NextPageToken, and
// returns the tenants sorted by ID. A backend that hands back a token it
// already gave is a pagination error: the rows read so far are not
// published as a complete list. The pinned embedded SDK ignores PageToken
// and returns no NextPageToken, so it is read in one request.
func (m *Manager) listAllIAMTenants(ctx context.Context) ([]iam.Tenant, error) {
	var all []iam.Tenant
	seen := make(map[string]struct{})
	token := ""
	for {
		resp, err := m.iamTenantClient.List(ctx, &iam.ListTenantsRequest{
			PageSize:  0,
			PageToken: token,
		})
		if err != nil {
			return nil, err
		}
		next := resp.Pagination.NextPageToken
		if next != "" {
			if _, dup := seen[next]; dup || next == token {
				return nil, ErrStorageFailed{
					Operation: "list IAM tenants",
					Err:       fmt.Errorf("%w %q", ErrIAMPageTokenRepeated, next),
				}
			}
		}
		all = append(all, resp.Tenants...)
		// An empty page with a fresh token is not the end: IAM may filter
		// a page down to nothing and still have rows on later pages.
		if next == "" {
			break
		}
		seen[next] = struct{}{}
		token = next
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].ID < all[j].ID })
	return all, nil
}

// listFromIAM reads the whole IAM tenant list and returns its limit/offset
// window. It asks for page size 0: the embedded IAM list handler ignores page
// tokens and returns no pagination, but answers page size 0 with every
// tenant; a token-paging backend answers it with its default page and a
// NextPageToken, which the walk follows. The total is the number of tenants
// collected rather than Pagination.TotalCount, which the embedded handler
// reports as 0, and the limit/offset window is cut after the walk.
func (m *Manager) listFromIAM(ctx context.Context, limit, offset int) ([]iam.Tenant, int, error) {
	all, err := m.listAllIAMTenants(ctx)
	if err != nil {
		return nil, 0, err
	}

	total := len(all)
	if limit <= 0 || offset >= total {
		return nil, total, nil
	}
	// Compare limit with what is left before adding it to offset: a huge
	// limit (math.MaxInt) would wrap offset+limit negative.
	end := total
	if limit < total-offset {
		end = offset + limit
	}
	return all[offset:end], total, nil
}

func (m *Manager) updateInIAM(ctx context.Context, entity *TenantEntity) error {
	req := &iam.UpdateTenantRequest{
		DisplayName: entity.DisplayName,
	}

	_, err := m.iamTenantClient.Update(ctx, entity.ID, req)
	return err
}

func (m *Manager) deleteFromIAM(ctx context.Context, id string) error {
	return m.iamTenantClient.Delete(ctx, id)
}

// ---------------------------------------------------------------------------
// DEK integration methods (using the go-quicbaas DEK SDK via TenantDEKClient)
// ---------------------------------------------------------------------------

func (m *Manager) ensureTenantDEK(ctx context.Context, tenantID string) (string, error) {
	if m.dekClient == nil {
		return "", ErrInvalidRequest{Reason: "DEK client is not configured"}
	}

	req := &EnsureTenantDEKRequest{
		TenantID:  tenantID,
		Algorithm: m.config.DEKAlgorithm,
	}

	resp, err := m.dekClient.EnsureTenantDEK(ctx, req)
	if err != nil {
		return "", err
	}

	return resp.DEKID, nil
}

func (m *Manager) deleteTenantDEK(ctx context.Context, tenantID string) error {
	if m.dekClient == nil {
		return ErrInvalidRequest{Reason: "DEK client is not configured"}
	}

	req := &DeleteTenantDEKRequest{
		TenantID: tenantID,
	}

	if _, err := m.dekClient.DeleteTenantDEK(ctx, req); err != nil {
		return err
	}
	return nil
}

// ---------------------------------------------------------------------------
// Per-tenant barrier internal methods
// ---------------------------------------------------------------------------

// initTenantBarrierInternal calls the SDK to initialize the per-tenant barrier
// with the operator's passphrase. The passphrase is never stored or logged.
func (m *Manager) initTenantBarrierInternal(ctx context.Context, tenantID string, passphrase []byte) error {
	req := &quicbaassdk.QRDBTenantBarrierInitRequest{
		TenantID:   tenantID,
		Passphrase: passphrase,
	}

	if err := m.tenantBarrierClient.TenantBarrierInit(ctx, req); err != nil {
		return ErrBarrierOperationFailed{
			TenantID:  tenantID,
			Operation: "init",
			Err:       err,
		}
	}

	return nil
}

// requireBarrierIsolation refuses a barrier operation on a tenant whose data
// does not route through a per-tenant barrier. Only barrier, volume and raft
// tenants do; an empty type is the engine default, prefix. A failed lookup
// fails closed.
func (m *Manager) requireBarrierIsolation(ctx context.Context, tenantID, op string) error {
	iso, err := m.tenantBarrierClient.TenantIsolationType(ctx, tenantID)
	if err != nil {
		return ErrStorageFailed{Operation: "TenantIsolationType", Err: err}
	}
	switch iso {
	case string(quicbaassdk.TenantIsolationBarrier), string(quicbaassdk.TenantIsolationVolume), string(quicbaassdk.TenantIsolationRaft):
		return nil
	}
	if iso == "" {
		iso = "prefix"
	}
	return ErrInvalidRequest{Reason: fmt.Sprintf("tenant %s uses %s isolation: its data does not route through a per-tenant barrier, so barrier %s is refused", tenantID, iso, op)}
}

// requireDeletableBarrier refuses to delete a tenant whose per-tenant
// barrier is initialized and sealed: IAM deprovisions the tenant's users
// through the open barrier, so the delete would fail part-way. A manager
// with no barrier backend, and a tenant with no per-tenant barrier (prefix
// isolation) or an uninitialized one, pass. A failed status read fails
// closed.
func (m *Manager) requireDeletableBarrier(ctx context.Context, tenantID string) error {
	if m.tenantBarrierClient == nil {
		return nil
	}
	state, err := m.TenantBarrierStatus(ctx, tenantID)
	if errors.Is(err, ErrBarrierClientUnavailable) {
		// No tenant client resolves (barrier backend unreachable): the
		// barrier cannot be read or unsealed here, so it does not block
		// the delete.
		return nil
	}
	if err != nil {
		return err
	}
	if state.Initialized && state.Sealed {
		return ErrInvalidRequest{Reason: fmt.Sprintf("tenant %s has a sealed barrier: unseal it before deleting the tenant", tenantID)}
	}
	return nil
}
