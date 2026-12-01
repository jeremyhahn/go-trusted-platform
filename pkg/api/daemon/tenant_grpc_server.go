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

package daemon

import (
	"context"
	"errors"
	"log/slog"
	"time"

	platformservice "github.com/jeremyhahn/go-trusted-platform/pkg/platform/service"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant/quota"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TenantGRPCServer implements the gRPC TenantService.
// It delegates all operations to the tenant.Manager for business logic.
type TenantGRPCServer struct {
	platformv1.UnimplementedTenantServiceServer

	manager *tenant.Manager
	logger  *slog.Logger

	// systemTenantID is the platform's operating tenant, the one tenant
	// that may act on every other (tenant_grpc_authz.go).
	systemTenantID string

	// pep is the IAM decision point a caller with no tenant-bound identity
	// (a Unix peer) is decided by; nil refuses such callers
	// (tenant_grpc_authz.go).
	pep quicbaassdk.IAMPEPClient

	// initialAdmin mints a tenant's owner invitation; nil until the
	// daemon wires the invitation service (SetInitialAdminInviter).
	initialAdmin initialAdminInviter
	inviters     inviterResolver
}

// inviterResolver maps a verified caller's login name or certificate email
// to the stored IAM user, so the owner invitation records the canonical
// inviter id. The platform user service satisfies it.
type inviterResolver interface {
	GetByEmail(ctx context.Context, email string) (*entities.User, error)
}

// SetInviterResolver wires the user lookup that turns a non-numeric caller
// subject into the IAM user id recorded as the inviter.
func (s *TenantGRPCServer) SetInviterResolver(r inviterResolver) {
	s.inviters = r
}

// initialAdminInviter is the one owner-minting capability the tenant
// server needs. It is declared here, at its point of use, so the general
// InvitationServicer never gains a method that confers tenant ownership.
type initialAdminInviter interface {
	CreateInitialAdmin(context.Context, *platformservice.CreateInvitationRequest) (*entities.Invitation, error)
}

// SetInitialAdminInviter wires the owner-invitation path.
func (s *TenantGRPCServer) SetInitialAdminInviter(inv initialAdminInviter) {
	s.initialAdmin = inv
}

// TenantGRPCServerOption is a functional option for configuring TenantGRPCServer.
type TenantGRPCServerOption func(*TenantGRPCServer)

// WithTenantManager sets the tenant manager for the gRPC server.
func WithTenantManager(manager *tenant.Manager) TenantGRPCServerOption {
	return func(s *TenantGRPCServer) {
		s.manager = manager
	}
}

// WithTenantLogger sets the logger for the gRPC server.
func WithTenantLogger(logger *slog.Logger) TenantGRPCServerOption {
	return func(s *TenantGRPCServer) {
		s.logger = logger
	}
}

// NewTenantGRPCServer creates a new TenantGRPCServer with the provided options.
func NewTenantGRPCServer(opts ...TenantGRPCServerOption) *TenantGRPCServer {
	svc := &TenantGRPCServer{}
	for _, opt := range opts {
		opt(svc)
	}
	if svc.logger == nil {
		svc.logger = slog.Default()
	}
	return svc
}

// SetManager sets the tenant manager (useful for late initialization).
func (s *TenantGRPCServer) SetManager(manager *tenant.Manager) {
	s.manager = manager
}

// =============================================================================
// Tenant CRUD Operations
// =============================================================================

// ListTenants lists all tenants with pagination.
func (s *TenantGRPCServer) ListTenants(
	ctx context.Context,
	req *platformv1.ListTenantsRequest,
) (*platformv1.ListTenantsResponse, error) {
	ctx = withOperationMethod(ctx, "/platform.v1.TenantService/ListTenants")
	if s.manager == nil {
		return nil, status.Error(codes.FailedPrecondition, "tenant manager not initialized")
	}
	if err := s.authorizeSystemTenant(ctx, "ListTenants"); err != nil {
		return nil, err
	}

	limit := int(req.GetLimit())
	if limit <= 0 {
		limit = 100
	}

	offset := int(req.GetOffset())
	if offset < 0 {
		offset = 0
	}

	entities, total, err := s.manager.ListTenants(ctx, limit, offset)
	if err != nil {
		s.logger.Error("failed to list tenants", "error", err)
		return nil, s.toGRPCError(err)
	}

	tenants := make([]*platformv1.Tenant, 0, len(entities))
	for _, entity := range entities {
		tenants = append(tenants, s.entityToTenantPb(entity))
	}

	return &platformv1.ListTenantsResponse{
		Tenants: tenants,
		Total:   int32(total),
	}, nil
}

// GetTenant retrieves a tenant by ID.
func (s *TenantGRPCServer) GetTenant(
	ctx context.Context,
	req *platformv1.GetTenantRequest,
) (*platformv1.GetTenantResponse, error) {
	ctx = withOperationMethod(ctx, "/platform.v1.TenantService/GetTenant")
	if s.manager == nil {
		return nil, status.Error(codes.FailedPrecondition, "tenant manager not initialized")
	}

	if req.GetTenantId() == "" {
		return nil, status.Error(codes.InvalidArgument, "tenant_id is required")
	}
	if err := s.authorizeTenant(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}

	entity, err := s.manager.GetTenant(ctx, req.GetTenantId())
	if err != nil {
		s.logger.Error("failed to get tenant", "tenant_id", req.GetTenantId(), "error", err)
		return nil, s.toGRPCError(err)
	}

	return &platformv1.GetTenantResponse{
		Tenant: s.entityToTenantPb(entity),
	}, nil
}

// GetTenantByName retrieves a tenant by name.
func (s *TenantGRPCServer) GetTenantByName(
	ctx context.Context,
	req *platformv1.GetTenantByNameRequest,
) (*platformv1.GetTenantByNameResponse, error) {
	ctx = withOperationMethod(ctx, "/platform.v1.TenantService/GetTenantByName")
	if s.manager == nil {
		return nil, status.Error(codes.FailedPrecondition, "tenant manager not initialized")
	}

	if req.GetName() == "" {
		return nil, status.Error(codes.InvalidArgument, "name is required")
	}

	// The name is resolved before the caller is checked: a tenant-bound
	// caller may look up its own tenant, and only the resolved ID can say
	// whether the name is its own.
	entity, err := s.manager.GetTenantByName(ctx, req.GetName())
	if err != nil {
		s.logger.Error("failed to get tenant by name", "name", req.GetName(), "error", err)
	}
	resolvedID := ""
	if err == nil {
		resolvedID = entity.ID
	}
	if authErr := s.authorizeTenantName(ctx, resolvedID); authErr != nil {
		return nil, authErr
	}
	if err != nil {
		return nil, s.toGRPCError(err)
	}

	return &platformv1.GetTenantByNameResponse{
		Tenant: s.entityToTenantPb(entity),
	}, nil
}

// CreateTenant creates a new tenant.
func (s *TenantGRPCServer) CreateTenant(
	ctx context.Context,
	req *platformv1.CreateTenantRequest,
) (*platformv1.CreateTenantResponse, error) {
	ctx = withOperationMethod(ctx, "/platform.v1.TenantService/CreateTenant")
	if s.manager == nil {
		return nil, status.Error(codes.FailedPrecondition, "tenant manager not initialized")
	}
	if err := s.authorizeSystemTenant(ctx, "CreateTenant"); err != nil {
		return nil, err
	}

	if req.GetName() == "" {
		return nil, status.Error(codes.InvalidArgument, "name is required")
	}

	createReq := &tenant.CreateTenantRequest{
		Name:        req.GetName(),
		DisplayName: req.GetDisplayName(),
		Labels:      req.GetLabels(),
		Annotations: req.GetAnnotations(),
	}

	// Set quotas if provided
	if req.GetComputeQuota() != nil {
		createReq.ComputeQuota = &tenant.ComputeQuota{
			MaxVMs:        req.GetComputeQuota().GetMaxVms(),
			MaxContainers: req.GetComputeQuota().GetMaxContainers(),
			MaxVCPUs:      req.GetComputeQuota().GetMaxVcpus(),
			MaxMemoryMB:   req.GetComputeQuota().GetMaxMemoryMb(),
		}
	}

	if req.GetNetworkQuota() != nil {
		createReq.NetworkQuota = &tenant.NetworkQuota{
			MaxBridges:       req.GetNetworkQuota().GetMaxBridges(),
			MaxPorts:         req.GetNetworkQuota().GetMaxPorts(),
			MaxBandwidthMbps: req.GetNetworkQuota().GetMaxBandwidthMbps(),
		}
	}

	if req.GetStorageQuota() != nil {
		createReq.StorageQuota = &tenant.StorageQuota{
			MaxVolumesGB: req.GetStorageQuota().GetMaxVolumesGb(),
			MaxSnapshots: req.GetStorageQuota().GetMaxSnapshots(),
		}
	}

	entity, err := s.manager.CreateTenant(ctx, createReq)
	if err != nil {
		s.logger.Error("failed to create tenant", "name", req.GetName(), "error", err)
		return nil, s.toGRPCError(err)
	}

	s.logger.Info("tenant created", "id", entity.ID, "name", entity.Name)

	return &platformv1.CreateTenantResponse{
		Status: &platformv1.Status{
			Success: true,
			Message: "tenant created successfully",
		},
		Tenant: s.entityToTenantPb(entity),
	}, nil
}

// CreateInitialAdminInvitation mints the invitation whose accepter becomes
// the named tenant's owner. Only the system tenant may call it: a tenant
// admin naming their own tenant would otherwise mint themselves an owner.
// The caller check runs before any argument check.
func (s *TenantGRPCServer) CreateInitialAdminInvitation(
	ctx context.Context,
	req *platformv1.CreateInitialAdminInvitationRequest,
) (*platformv1.CreateInitialAdminInvitationResponse, error) {
	if err := s.authorizeSystemTenant(ctx, "CreateInitialAdminInvitation"); err != nil {
		return nil, err
	}
	if s.initialAdmin == nil {
		return nil, status.Error(codes.FailedPrecondition, "initial-admin invitations not available")
	}
	if req.GetTenantId() == "" {
		return nil, status.Error(codes.InvalidArgument, "tenant_id is required")
	}
	if req.GetEmail() == "" {
		return nil, status.Error(codes.InvalidArgument, "email is required")
	}
	// An owner invitation names an existing tenant: a link for a tenant
	// that does not exist could never be redeemed (#2362).
	if s.manager == nil {
		return nil, status.Error(codes.FailedPrecondition, "tenant manager not available")
	}
	if _, err := s.manager.GetTenant(ctx, req.GetTenantId()); err != nil {
		return nil, s.toGRPCError(err)
	}
	inviterID, err := s.resolveInviterID(ctx)
	if err != nil {
		return nil, err
	}

	createReq := &platformservice.CreateInvitationRequest{
		TenantID:    req.GetTenantId(),
		Email:       req.GetEmail(),
		Role:        platformservice.DefaultTenantOwnerRole,
		InvitedByID: inviterID,
	}
	if secs := req.GetExpiresInSeconds(); secs > 0 {
		createReq.ExpiresIn = time.Duration(secs) * time.Second
	}
	inv, err := s.initialAdmin.CreateInitialAdmin(ctx, createReq)
	if err != nil {
		code := invitationErrorCode(err)
		if code == codes.Internal {
			s.logger.Error("failed to create initial-admin invitation", "tenant", req.GetTenantId(), "error", err)
		}
		return nil, status.Error(code, err.Error())
	}
	s.logger.Info("initial-admin invitation created", "tenant", inv.TenantID, "id", inv.ID)
	return &platformv1.CreateInitialAdminInvitationResponse{
		Invitation: invitationToProto(inv),
	}, nil
}

// resolveInviterID returns the canonical IAM user id of the verified
// caller. A decimal subject is already that id; a login name or
// certificate email is looked up through the wired IAM-backed resolver.
// The caller is refused FailedPrecondition when no resolver is wired, no
// IAM user matches, or the IAM user's id is not a positive decimal.
func (s *TenantGRPCServer) resolveInviterID(ctx context.Context) (uint64, error) {
	if id, ok := callerUserID(ctx); ok {
		return id, nil
	}
	if s.inviters == nil {
		return 0, status.Error(codes.FailedPrecondition, "the caller has no user id to record as the inviter")
	}
	for _, email := range callerEmails(ctx) {
		user, err := s.inviters.GetByEmail(ctx, email)
		if err != nil {
			var notFound platformservice.ErrUserNotFound
			if errors.As(err, &notFound) {
				continue
			}
			var unusable ErrInviterIDNotUsable
			if errors.As(err, &unusable) {
				return 0, status.Error(codes.FailedPrecondition, unusable.Error())
			}
			s.logger.Error("failed to resolve the inviter", "error", err)
			return 0, status.Error(codes.Internal, "failed to resolve the inviter")
		}
		if user != nil && user.ID != 0 {
			return user.ID, nil
		}
	}
	return 0, status.Error(codes.FailedPrecondition, "the caller is not a stored IAM user to record as the inviter")
}

// UpdateTenant updates tenant metadata.
func (s *TenantGRPCServer) UpdateTenant(
	ctx context.Context,
	req *platformv1.UpdateTenantRequest,
) (*platformv1.UpdateTenantResponse, error) {
	ctx = withOperationMethod(ctx, "/platform.v1.TenantService/UpdateTenant")
	if s.manager == nil {
		return nil, status.Error(codes.FailedPrecondition, "tenant manager not initialized")
	}

	if req.GetTenantId() == "" {
		return nil, status.Error(codes.InvalidArgument, "tenant_id is required")
	}
	if err := s.authorizeTenant(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}

	updateReq := &tenant.UpdateTenantRequest{
		Labels:      req.GetLabels(),
		Annotations: req.GetAnnotations(),
	}

	if req.GetDisplayName() != "" {
		displayName := req.GetDisplayName()
		updateReq.DisplayName = &displayName
	}

	entity, err := s.manager.UpdateTenant(ctx, req.GetTenantId(), updateReq)
	if err != nil {
		s.logger.Error("failed to update tenant", "tenant_id", req.GetTenantId(), "error", err)
		return nil, s.toGRPCError(err)
	}

	s.logger.Info("tenant updated", "id", entity.ID)

	return &platformv1.UpdateTenantResponse{
		Status: &platformv1.Status{
			Success: true,
			Message: "tenant updated successfully",
		},
		Tenant: s.entityToTenantPb(entity),
	}, nil
}

// DeleteTenant deletes a tenant and all its resources.
func (s *TenantGRPCServer) DeleteTenant(
	ctx context.Context,
	req *platformv1.DeleteTenantRequest,
) (*platformv1.DeleteTenantResponse, error) {
	ctx = withOperationMethod(ctx, "/platform.v1.TenantService/DeleteTenant")
	if s.manager == nil {
		return nil, status.Error(codes.FailedPrecondition, "tenant manager not initialized")
	}

	if req.GetTenantId() == "" {
		return nil, status.Error(codes.InvalidArgument, "tenant_id is required")
	}
	if err := s.authorizeTenant(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}

	err := s.manager.DeleteTenant(ctx, req.GetTenantId())
	if err != nil {
		s.logger.Error("failed to delete tenant", "tenant_id", req.GetTenantId(), "error", err)
		return nil, s.toGRPCError(err)
	}

	s.logger.Info("tenant deleted", "id", req.GetTenantId())

	return &platformv1.DeleteTenantResponse{
		Status: &platformv1.Status{
			Success: true,
			Message: "tenant deleted successfully",
		},
	}, nil
}

// =============================================================================
// Tenant Lifecycle Operations
// =============================================================================

// SuspendTenant suspends a tenant (blocks traffic).
func (s *TenantGRPCServer) SuspendTenant(
	ctx context.Context,
	req *platformv1.SuspendTenantRequest,
) (*platformv1.SuspendTenantResponse, error) {
	ctx = withOperationMethod(ctx, "/platform.v1.TenantService/SuspendTenant")
	if s.manager == nil {
		return nil, status.Error(codes.FailedPrecondition, "tenant manager not initialized")
	}

	if req.GetTenantId() == "" {
		return nil, status.Error(codes.InvalidArgument, "tenant_id is required")
	}
	if err := s.authorizeTenant(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}

	err := s.manager.SuspendTenant(ctx, req.GetTenantId())
	if err != nil {
		s.logger.Error("failed to suspend tenant", "tenant_id", req.GetTenantId(), "error", err)
		return nil, s.toGRPCError(err)
	}

	s.logger.Info("tenant suspended", "id", req.GetTenantId())

	return &platformv1.SuspendTenantResponse{
		Status: &platformv1.Status{
			Success: true,
			Message: "tenant suspended successfully",
		},
	}, nil
}

// ResumeTenant resumes a suspended tenant.
func (s *TenantGRPCServer) ResumeTenant(
	ctx context.Context,
	req *platformv1.ResumeTenantRequest,
) (*platformv1.ResumeTenantResponse, error) {
	ctx = withOperationMethod(ctx, "/platform.v1.TenantService/ResumeTenant")
	if s.manager == nil {
		return nil, status.Error(codes.FailedPrecondition, "tenant manager not initialized")
	}

	if req.GetTenantId() == "" {
		return nil, status.Error(codes.InvalidArgument, "tenant_id is required")
	}
	if err := s.authorizeTenant(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}

	err := s.manager.ResumeTenant(ctx, req.GetTenantId())
	if err != nil {
		s.logger.Error("failed to resume tenant", "tenant_id", req.GetTenantId(), "error", err)
		return nil, s.toGRPCError(err)
	}

	s.logger.Info("tenant resumed", "id", req.GetTenantId())

	return &platformv1.ResumeTenantResponse{
		Status: &platformv1.Status{
			Success: true,
			Message: "tenant resumed successfully",
		},
	}, nil
}

// =============================================================================
// Quota Management
// =============================================================================

// GetQuotas returns tenant quotas.
func (s *TenantGRPCServer) GetQuotas(
	ctx context.Context,
	req *platformv1.GetQuotasRequest,
) (*platformv1.GetQuotasResponse, error) {
	ctx = withOperationMethod(ctx, "/platform.v1.TenantService/GetQuotas")
	if s.manager == nil {
		return nil, status.Error(codes.FailedPrecondition, "tenant manager not initialized")
	}

	if req.GetTenantId() == "" {
		return nil, status.Error(codes.InvalidArgument, "tenant_id is required")
	}
	if err := s.authorizeTenant(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}

	quotas, err := s.manager.GetQuotas(ctx, req.GetTenantId())
	if err != nil {
		s.logger.Error("failed to get quotas", "tenant_id", req.GetTenantId(), "error", err)
		return nil, s.toGRPCError(err)
	}

	return &platformv1.GetQuotasResponse{
		TenantId: req.GetTenantId(),
		Compute: &platformv1.ComputeQuota{
			MaxVms:        quotas.Compute.MaxVMs,
			MaxContainers: quotas.Compute.MaxContainers,
			MaxVcpus:      quotas.Compute.MaxVCPUs,
			MaxMemoryMb:   quotas.Compute.MaxMemoryMB,
		},
		Network: &platformv1.NetworkQuota{
			MaxBridges:       quotas.Network.MaxBridges,
			MaxPorts:         quotas.Network.MaxPorts,
			MaxBandwidthMbps: quotas.Network.MaxBandwidthMbps,
		},
		Storage: &platformv1.StorageQuota{
			MaxVolumesGb: quotas.Storage.MaxVolumesGB,
			MaxSnapshots: quotas.Storage.MaxSnapshots,
		},
	}, nil
}

// UpdateQuotas updates tenant quotas.
func (s *TenantGRPCServer) UpdateQuotas(
	ctx context.Context,
	req *platformv1.UpdateQuotasRequest,
) (*platformv1.UpdateQuotasResponse, error) {
	ctx = withOperationMethod(ctx, "/platform.v1.TenantService/UpdateQuotas")
	if s.manager == nil {
		return nil, status.Error(codes.FailedPrecondition, "tenant manager not initialized")
	}

	if req.GetTenantId() == "" {
		return nil, status.Error(codes.InvalidArgument, "tenant_id is required")
	}
	if err := s.authorizeTenant(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}

	// Start from the tenant's current quotas so a section the request
	// leaves out keeps its limits, and a limit the wire does not carry
	// (MaxDiskGB) is never zeroed.
	quotas, err := s.manager.GetQuotas(ctx, req.GetTenantId())
	if err != nil {
		s.logger.Error("failed to read quotas for update", "tenant_id", req.GetTenantId(), "error", err)
		return nil, s.toGRPCError(err)
	}

	if compute := req.GetCompute(); compute != nil {
		quotas.Compute.MaxVMs = compute.GetMaxVms()
		quotas.Compute.MaxContainers = compute.GetMaxContainers()
		quotas.Compute.MaxVCPUs = compute.GetMaxVcpus()
		quotas.Compute.MaxMemoryMB = compute.GetMaxMemoryMb()
	}

	if network := req.GetNetwork(); network != nil {
		quotas.Network.MaxBridges = network.GetMaxBridges()
		quotas.Network.MaxPorts = network.GetMaxPorts()
		quotas.Network.MaxBandwidthMbps = network.GetMaxBandwidthMbps()
	}

	if storage := req.GetStorage(); storage != nil {
		quotas.Storage.MaxVolumesGB = storage.GetMaxVolumesGb()
		quotas.Storage.MaxSnapshots = storage.GetMaxSnapshots()
	}

	if err := s.manager.UpdateQuotas(ctx, req.GetTenantId(), quotas); err != nil {
		s.logger.Error("failed to update quotas", "tenant_id", req.GetTenantId(), "error", err)
		return nil, s.toGRPCError(err)
	}

	s.logger.Info("quotas updated", "tenant_id", req.GetTenantId())

	return &platformv1.UpdateQuotasResponse{
		Status: &platformv1.Status{
			Success: true,
			Message: "quotas updated successfully",
		},
	}, nil
}

// GetUsage returns tenant resource usage.
func (s *TenantGRPCServer) GetUsage(
	ctx context.Context,
	req *platformv1.GetUsageRequest,
) (*platformv1.GetUsageResponse, error) {
	ctx = withOperationMethod(ctx, "/platform.v1.TenantService/GetUsage")
	if s.manager == nil {
		return nil, status.Error(codes.FailedPrecondition, "tenant manager not initialized")
	}

	if req.GetTenantId() == "" {
		return nil, status.Error(codes.InvalidArgument, "tenant_id is required")
	}
	if err := s.authorizeTenant(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}

	usage, err := s.manager.GetUsage(ctx, req.GetTenantId())
	if err != nil {
		s.logger.Error("failed to get usage", "tenant_id", req.GetTenantId(), "error", err)
		return nil, s.toGRPCError(err)
	}

	return &platformv1.GetUsageResponse{
		Usage: &platformv1.TenantUsage{
			TenantId:      req.GetTenantId(),
			Vms:           usage.VMs,
			Containers:    usage.Containers,
			Vcpus:         usage.VCPUs,
			MemoryMb:      usage.MemoryMB,
			DiskGb:        usage.DiskGB,
			Bridges:       usage.Bridges,
			Ports:         usage.Ports,
			BandwidthMbps: usage.BandwidthMbps,
			Volumes:       usage.Volumes,
			Snapshots:     usage.Snapshots,
			Timestamp:     timestamppb.New(usage.Timestamp),
		},
	}, nil
}

// CheckQuota checks if a resource request can be fulfilled.
func (s *TenantGRPCServer) CheckQuota(
	ctx context.Context,
	req *platformv1.CheckQuotaRequest,
) (*platformv1.CheckQuotaResponse, error) {
	ctx = withOperationMethod(ctx, "/platform.v1.TenantService/CheckQuota")
	if s.manager == nil {
		return nil, status.Error(codes.FailedPrecondition, "tenant manager not initialized")
	}

	if req.GetTenantId() == "" {
		return nil, status.Error(codes.InvalidArgument, "tenant_id is required")
	}
	if err := s.authorizeTenant(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}

	if req.GetResource() == "" {
		return nil, status.Error(codes.InvalidArgument, "resource is required")
	}

	if req.GetAmount() <= 0 {
		return nil, status.Error(codes.InvalidArgument, "amount must be positive")
	}

	resourceType := quota.ResourceType(req.GetResource())
	if !resourceType.IsValid() {
		return nil, status.Error(codes.InvalidArgument, "invalid resource type: "+req.GetResource())
	}

	err := s.manager.CheckQuota(ctx, req.GetTenantId(), resourceType, req.GetAmount())
	// Only a quota refusal is an answer; any other failure, such as an
	// unknown tenant, is an error the caller must see.
	if err != nil && !tenant.IsQuotaExceeded(err) {
		return nil, s.toGRPCError(err)
	}

	response := &platformv1.CheckQuotaResponse{
		TenantId: req.GetTenantId(),
		Resource: req.GetResource(),
		Amount:   req.GetAmount(),
	}

	if err != nil {
		response.Available = false
		response.Message = err.Error()
	} else {
		response.Available = true
		response.Message = "quota available"
	}

	return response, nil
}

// =============================================================================
// State Synchronization
// =============================================================================

// Sync synchronizes tenant manager state with external systems.
func (s *TenantGRPCServer) Sync(
	ctx context.Context,
	req *platformv1.SyncTenantsRequest,
) (*platformv1.SyncTenantsResponse, error) {
	ctx = withOperationMethod(ctx, "/platform.v1.TenantService/Sync")
	if s.manager == nil {
		return nil, status.Error(codes.FailedPrecondition, "tenant manager not initialized")
	}
	if err := s.authorizeSystemTenant(ctx, "Sync"); err != nil {
		return nil, err
	}

	err := s.manager.Sync(ctx)
	if err != nil {
		s.logger.Error("failed to sync tenant manager", "error", err)
		return &platformv1.SyncTenantsResponse{
			Status: &platformv1.Status{
				Success: false,
				Message: "sync completed with errors: " + err.Error(),
			},
		}, nil
	}

	return &platformv1.SyncTenantsResponse{
		Status: &platformv1.Status{
			Success: true,
			Message: "sync completed successfully",
		},
	}, nil
}

// =============================================================================
// DEK Management
// =============================================================================

// RotateTenantDEK rotates the DEK for a tenant.
func (s *TenantGRPCServer) RotateTenantDEK(
	ctx context.Context,
	req *platformv1.RotateTenantDEKRequest,
) (*platformv1.RotateTenantDEKResponse, error) {
	ctx = withOperationMethod(ctx, "/platform.v1.TenantService/RotateTenantDEK")
	if s.manager == nil {
		return nil, status.Error(codes.FailedPrecondition, "tenant manager not initialized")
	}

	if req.GetTenantId() == "" {
		return nil, status.Error(codes.InvalidArgument, "tenant_id is required")
	}
	if err := s.authorizeTenant(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}

	result, err := s.manager.RotateTenantDEKWithOptions(ctx, req.GetTenantId(), req.GetBackground())
	if err != nil {
		s.logger.Error("failed to rotate tenant DEK", "tenant_id", req.GetTenantId(), "error", err)
		return nil, s.toGRPCError(err)
	}

	s.logger.Info("tenant DEK rotated", "tenant_id", req.GetTenantId(), "new_version", result.NewVersion)

	return &platformv1.RotateTenantDEKResponse{
		TenantId:   result.TenantID,
		OldVersion: result.OldVersion,
		NewVersion: result.NewVersion,
		Timestamp:  timestamppb.New(result.Timestamp),
	}, nil
}

// GetTenantDEKStatus gets the DEK status for a tenant.
func (s *TenantGRPCServer) GetTenantDEKStatus(
	ctx context.Context,
	req *platformv1.GetTenantDEKStatusRequest,
) (*platformv1.GetTenantDEKStatusResponse, error) {
	ctx = withOperationMethod(ctx, "/platform.v1.TenantService/GetTenantDEKStatus")
	if s.manager == nil {
		return nil, status.Error(codes.FailedPrecondition, "tenant manager not initialized")
	}

	if req.GetTenantId() == "" {
		return nil, status.Error(codes.InvalidArgument, "tenant_id is required")
	}
	if err := s.authorizeTenant(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}

	dekStatus, err := s.manager.GetTenantDEKStatus(ctx, req.GetTenantId())
	if err != nil {
		s.logger.Error("failed to get tenant DEK status", "tenant_id", req.GetTenantId(), "error", err)
		return nil, s.toGRPCError(err)
	}

	response := &platformv1.GetTenantDEKStatusResponse{
		DekStatus: &platformv1.TenantDEKStatus{
			TenantId:       req.GetTenantId(),
			Path:           dekStatus.Path,
			Version:        dekStatus.Version,
			Algorithm:      dekStatus.Algorithm,
			Status:         dekStatus.Status,
			IsDefault:      dekStatus.IsDefault,
			CreatedAt:      timestamppb.New(dekStatus.CreatedAt),
			RotatedAt:      timestamppb.New(dekStatus.RotatedAt),
			UsageCount:     dekStatus.UsageCount,
			BytesUsed:      dekStatus.BytesUsed,
			MaxUsageCount:  dekStatus.MaxUsageCount,
			MaxBytesUsed:   dekStatus.MaxBytesUsed,
			WarningPercent: dekStatus.WarningPercent,
			UsagePercent:   dekStatus.UsagePercent,
			NeedsRotation:  dekStatus.NeedsRotation,
		},
	}

	if dekStatus.ReencryptProgress != nil {
		response.DekStatus.ReencryptProgress = &platformv1.DEKReencryptionProgress{
			InProgress:          dekStatus.ReencryptProgress.InProgress,
			TotalKeys:           dekStatus.ReencryptProgress.TotalKeys,
			ProcessedKeys:       dekStatus.ReencryptProgress.ProcessedKeys,
			FailedKeys:          dekStatus.ReencryptProgress.FailedKeys,
			StartedAt:           timestamppb.New(dekStatus.ReencryptProgress.StartedAt),
			EstimatedCompletion: timestamppb.New(dekStatus.ReencryptProgress.EstimatedCompletion),
		}
	}

	return response, nil
}

// =============================================================================
// Per-Tenant Barrier Operations (added 2026-04-28)
// =============================================================================

// InitTenantBarrier explicitly initializes a per-tenant barrier with the
// deterministic init credential. The tenant must already exist. A request
// for Shamir sharing (non-zero threshold or shares) is refused: the manager
// cannot apply it and no share would come back to the caller.
func (s *TenantGRPCServer) InitTenantBarrier(
	ctx context.Context,
	req *platformv1.InitTenantBarrierRequest,
) (*platformv1.InitTenantBarrierResponse, error) {
	ctx = withOperationMethod(ctx, "/platform.v1.TenantService/InitTenantBarrier")
	if s.manager == nil {
		return nil, status.Error(codes.FailedPrecondition, "tenant manager not initialized")
	}
	if req.GetTenantId() == "" {
		return nil, status.Error(codes.InvalidArgument, "tenant_id is required")
	}
	if err := s.authorizeTenant(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}
	if req.GetThreshold() != 0 || req.GetShares() != 0 {
		shamir := ErrTenantBarrierShamirUnsupported{Threshold: req.GetThreshold(), Shares: req.GetShares()}
		return nil, status.Error(codes.InvalidArgument, shamir.Error())
	}

	if err := s.manager.InitTenantBarrier(ctx, req.GetTenantId()); err != nil {
		s.logger.Error("failed to init tenant barrier", "tenant_id", req.GetTenantId(), "error", err)
		return nil, s.toGRPCError(err)
	}

	s.logger.Info("tenant barrier initialized", "tenant_id", req.GetTenantId())

	return &platformv1.InitTenantBarrierResponse{
		Status: &platformv1.Status{Success: true, Message: "tenant barrier initialized"},
	}, nil
}

// UnsealTenantBarrier unseals a per-tenant barrier with the provided key
// material. An empty key is refused (InvalidArgument).
func (s *TenantGRPCServer) UnsealTenantBarrier(
	ctx context.Context,
	req *platformv1.UnsealTenantBarrierRequest,
) (*platformv1.UnsealTenantBarrierResponse, error) {
	ctx = withOperationMethod(ctx, "/platform.v1.TenantService/UnsealTenantBarrier")
	if s.manager == nil {
		return nil, status.Error(codes.FailedPrecondition, "tenant manager not initialized")
	}
	if req.GetTenantId() == "" {
		return nil, status.Error(codes.InvalidArgument, "tenant_id is required")
	}
	if err := s.authorizeTenant(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}

	if err := s.manager.UnsealTenantBarrier(ctx, req.GetTenantId(), req.GetKey()); err != nil {
		s.logger.Error("failed to unseal tenant barrier", "tenant_id", req.GetTenantId(), "error", err)
		return nil, s.toGRPCError(err)
	}

	s.logger.Info("tenant barrier unsealed", "tenant_id", req.GetTenantId())

	return &platformv1.UnsealTenantBarrierResponse{
		Status: &platformv1.Status{Success: true, Message: "tenant barrier unsealed"},
	}, nil
}

// SealTenantBarrier seals a per-tenant barrier. Subsequent reads/writes
// against the tenant namespace fail until unsealed again.
func (s *TenantGRPCServer) SealTenantBarrier(
	ctx context.Context,
	req *platformv1.SealTenantBarrierRequest,
) (*platformv1.SealTenantBarrierResponse, error) {
	ctx = withOperationMethod(ctx, "/platform.v1.TenantService/SealTenantBarrier")
	if s.manager == nil {
		return nil, status.Error(codes.FailedPrecondition, "tenant manager not initialized")
	}
	if req.GetTenantId() == "" {
		return nil, status.Error(codes.InvalidArgument, "tenant_id is required")
	}
	if err := s.authorizeTenant(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}

	if err := s.manager.SealTenantBarrier(ctx, req.GetTenantId()); err != nil {
		s.logger.Error("failed to seal tenant barrier", "tenant_id", req.GetTenantId(), "error", err)
		return nil, s.toGRPCError(err)
	}

	s.logger.Info("tenant barrier sealed", "tenant_id", req.GetTenantId())

	return &platformv1.SealTenantBarrierResponse{
		Status: &platformv1.Status{Success: true, Message: "tenant barrier sealed"},
	}, nil
}

// GetTenantBarrierStatus reports the current sealed/initialized state and
// active strategy metadata of a per-tenant barrier. Uninitialized barriers
// return Sealed=true, Initialized=false rather than erroring.
func (s *TenantGRPCServer) GetTenantBarrierStatus(
	ctx context.Context,
	req *platformv1.GetTenantBarrierStatusRequest,
) (*platformv1.GetTenantBarrierStatusResponse, error) {
	ctx = withOperationMethod(ctx, "/platform.v1.TenantService/GetTenantBarrierStatus")
	if s.manager == nil {
		return nil, status.Error(codes.FailedPrecondition, "tenant manager not initialized")
	}
	if req.GetTenantId() == "" {
		return nil, status.Error(codes.InvalidArgument, "tenant_id is required")
	}
	if err := s.authorizeTenant(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}

	st, err := s.manager.TenantBarrierStatus(ctx, req.GetTenantId())
	if err != nil {
		s.logger.Error("failed to get tenant barrier status", "tenant_id", req.GetTenantId(), "error", err)
		return nil, s.toGRPCError(err)
	}

	return &platformv1.GetTenantBarrierStatusResponse{
		BarrierStatus: &platformv1.TenantBarrierStatus{
			TenantId:       st.TenantID,
			Sealed:         st.Sealed,
			Initialized:    st.Initialized,
			Strategy:       st.Strategy,
			HardwareBacked: st.HardwareBacked,
		},
	}, nil
}

// =============================================================================
// Helper Methods
// =============================================================================

// entityToTenantPb converts a TenantEntity to protobuf Tenant.
func (s *TenantGRPCServer) entityToTenantPb(entity *tenant.TenantEntity) *platformv1.Tenant {
	if entity == nil {
		return nil
	}

	return &platformv1.Tenant{
		Id:          entity.ID,
		Name:        entity.Name,
		DisplayName: entity.DisplayName,
		State:       s.tenantStateToPb(entity.State),
		DekPath:     entity.DEKPath,
		// Still emitted for clients that read the pre-DekPath field; dropping it
		// would silently break them ahead of the coordinated proto removal.
		DekHandle: entity.DEKHandle(), //nolint:staticcheck // SA1019: deliberate wire compatibility.
		ComputeQuota: &platformv1.ComputeQuota{
			MaxVms:        entity.ComputeQuota.MaxVMs,
			MaxContainers: entity.ComputeQuota.MaxContainers,
			MaxVcpus:      entity.ComputeQuota.MaxVCPUs,
			MaxMemoryMb:   entity.ComputeQuota.MaxMemoryMB,
		},
		NetworkQuota: &platformv1.NetworkQuota{
			MaxBridges:       entity.NetworkQuota.MaxBridges,
			MaxPorts:         entity.NetworkQuota.MaxPorts,
			MaxBandwidthMbps: entity.NetworkQuota.MaxBandwidthMbps,
		},
		StorageQuota: &platformv1.StorageQuota{
			MaxVolumesGb: entity.StorageQuota.MaxVolumesGB,
			MaxSnapshots: entity.StorageQuota.MaxSnapshots,
		},
		Labels:      entity.Labels,
		Annotations: entity.Annotations,
		CreatedAt:   timestamppb.New(entity.CreatedAt),
		UpdatedAt:   timestamppb.New(entity.UpdatedAt),
	}
}

// tenantStateToPb converts tenant.State to protobuf TenantState.
func (s *TenantGRPCServer) tenantStateToPb(state tenant.State) platformv1.TenantState {
	switch state {
	case tenant.StateCreated:
		return platformv1.TenantState_TENANT_STATE_PENDING
	case tenant.StateActive:
		return platformv1.TenantState_TENANT_STATE_ACTIVE
	case tenant.StateSuspended:
		return platformv1.TenantState_TENANT_STATE_SUSPENDED
	case tenant.StateDeleting:
		return platformv1.TenantState_TENANT_STATE_DELETING
	case tenant.StateDeleted:
		return platformv1.TenantState_TENANT_STATE_DELETED
	default:
		return platformv1.TenantState_TENANT_STATE_UNSPECIFIED
	}
}

// toGRPCError converts tenant package errors to gRPC status errors.
func (s *TenantGRPCServer) toGRPCError(err error) error {
	if err == nil {
		return nil
	}

	// Check for specific error types and map to appropriate gRPC codes
	var tenantNotFound tenant.ErrTenantNotFound
	if errors.As(err, &tenantNotFound) {
		return status.Error(codes.NotFound, err.Error())
	}

	var tenantExists tenant.ErrTenantExists
	if errors.As(err, &tenantExists) {
		return status.Error(codes.AlreadyExists, err.Error())
	}

	var invalidRequest tenant.ErrInvalidRequest
	if errors.As(err, &invalidRequest) {
		return status.Error(codes.InvalidArgument, err.Error())
	}

	var invalidState tenant.ErrInvalidState
	if errors.As(err, &invalidState) {
		return status.Error(codes.FailedPrecondition, err.Error())
	}

	var invalidTransition tenant.ErrInvalidTransition
	if errors.As(err, &invalidTransition) {
		return status.Error(codes.FailedPrecondition, err.Error())
	}

	var storageFailed tenant.ErrStorageFailed
	if errors.As(err, &storageFailed) {
		return status.Error(codes.Internal, err.Error())
	}

	var quotaExceeded tenant.ErrQuotaExceeded
	if errors.As(err, &quotaExceeded) {
		return status.Error(codes.ResourceExhausted, err.Error())
	}

	var dekFailed tenant.ErrDEKOperationFailed
	if errors.As(err, &dekFailed) {
		return status.Error(codes.Internal, err.Error())
	}

	var configValidation tenant.ErrConfigValidation
	if errors.As(err, &configValidation) {
		return status.Error(codes.InvalidArgument, err.Error())
	}

	// Default to internal error for unknown error types
	return status.Error(codes.Internal, err.Error())
}
