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
	"strings"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	platformservice "github.com/jeremyhahn/go-trusted-platform/pkg/platform/service"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// InvitationGRPCService implements the Invitation gRPC service for
// managing tenant membership invitations including creation, acceptance,
// revocation, and lifecycle management.
//
// The service delegates to a platformservice.InvitationServicer when one
// is wired in. When the servicer is nil, every method returns
// codes.Unimplemented preserving the legacy stub behaviour for
// deployments that have not yet wired the invitation backend.
type InvitationGRPCService struct {
	platformv1.UnimplementedInvitationServiceServer

	logger *logging.Logger
	svc    platformservice.InvitationServicer

	// inviters resolves a login-email caller subject to its IAM user id
	// (#2362); nil leaves only numeric subjects resolvable.
	inviters inviterResolver
}

// SetInviterResolver wires the IAM lookup that turns a non-numeric caller
// subject into the user id recorded as the inviter or revoker.
func (s *InvitationGRPCService) SetInviterResolver(r inviterResolver) {
	s.inviters = r
}

// callerActorID returns the verified caller's IAM user id: a decimal
// subject is that id; a login email is resolved through the wired resolver.
func (s *InvitationGRPCService) callerActorID(ctx context.Context) (uint64, error) {
	if id, ok := callerUserID(ctx); ok {
		return id, nil
	}
	if s.inviters != nil {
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
				return 0, status.Error(codes.Internal, "invitation: failed to resolve the caller")
			}
			if user != nil && user.ID != 0 {
				return user.ID, nil
			}
		}
	}
	return 0, status.Error(codes.PermissionDenied, "invitation: the caller is not a known IAM user")
}

// verifiedActor is the user recorded as the inviter or revoker: always the
// verified caller, never a request value. A request value naming another
// user is refused with PermissionDenied. Only the local Unix-socket
// operator (no tenant binding, admitted by peer credentials, no IAM user)
// may name the actor itself, as the CLI does.
func (s *InvitationGRPCService) verifiedActor(ctx context.Context, requested uint64, field string) (uint64, error) {
	if _, bound := callerTenant(ctx); !bound {
		if _, ok := callerUserID(ctx); !ok {
			if err := admitUnboundCaller(ctx); err != nil {
				return 0, err
			}
			return requested, nil
		}
	}
	id, err := s.callerActorID(ctx)
	if err != nil {
		return 0, err
	}
	if requested != 0 && requested != id {
		return 0, status.Errorf(codes.PermissionDenied, "invitation: %s is not the caller", field)
	}
	return id, nil
}

// NewInvitationGRPCService creates a new Invitation gRPC service instance.
// Pass a nil svc to retain the legacy "Unimplemented" stub behaviour.
func NewInvitationGRPCService(logger *logging.Logger, svc platformservice.InvitationServicer) *InvitationGRPCService {
	return &InvitationGRPCService{
		logger: logger,
		svc:    svc,
	}
}

// Service returns the underlying InvitationServicer or nil when the
// service is operating as a stub. Used by the daemon to share the same
// backing implementation with MCP/Unix/QUIC surfaces.
func (s *InvitationGRPCService) Service() platformservice.InvitationServicer {
	return s.svc
}

// SetService injects the InvitationServicer after construction. The
// daemon uses this to share the same servicer instance with the MCP
// service provider so behaviour is identical across protocols.
func (s *InvitationGRPCService) SetService(svc platformservice.InvitationServicer) {
	s.svc = svc
}

// Status fields use Success(bool)+Message(string) per the platformv1.Status
// proto contract.

// invitationNotImplemented returns the standard error for unimplemented operations.
func (s *InvitationGRPCService) invitationNotImplemented(method string) error {
	return status.Errorf(codes.Unimplemented, "invitation: %s not implemented", method)
}

// toGRPCError maps an invitation service error to a gRPC status, in the
// classes the REST handler answers with: a missing invitation is NotFound
// (404), a bad request InvalidArgument (400), an address already in the
// tenant AlreadyExists (409), and an invitation in the wrong state
// FailedPrecondition (REST 400 on accept, 409 on revoke). Anything else is
// logged and answered Internal.
func (s *InvitationGRPCService) toGRPCError(operation string, err error) error {
	code := invitationErrorCode(err)
	if code == codes.Internal {
		s.logger.Error(err, "invitation grpc: operation failed", "operation", operation)
	}
	return status.Error(code, err.Error())
}

// invitationErrorCode classifies a typed invitation service error.
func invitationErrorCode(err error) codes.Code {
	var (
		notFound      platformservice.ErrInvitationNotFound
		invalid       platformservice.ErrInvalidInvitation
		registered    platformservice.ErrEmailAlreadyRegistered
		expired       platformservice.ErrInvitationExpired
		accepted      platformservice.ErrInvitationAlreadyAccepted
		revoked       platformservice.ErrInvitationRevoked
		alreadyRevoke platformservice.ErrInvitationAlreadyRevoked
		badStatus     platformservice.ErrInvalidInvitationStatus
	)
	switch {
	case errors.As(err, &notFound):
		return codes.NotFound
	case errors.As(err, &invalid):
		return codes.InvalidArgument
	case errors.As(err, &registered):
		return codes.AlreadyExists
	case errors.As(err, &expired),
		errors.As(err, &accepted),
		errors.As(err, &revoked),
		errors.As(err, &alreadyRevoke),
		errors.As(err, &badStatus):
		return codes.FailedPrecondition
	default:
		return codes.Internal
	}
}

// invitationToProto converts the persistence entity into the proto wire
// representation. Returns nil when inv is nil so callers can short-circuit
// safely.
func invitationToProto(inv *entities.Invitation) *platformv1.Invitation {
	if inv == nil {
		return nil
	}
	out := &platformv1.Invitation{
		Id:          inv.ID,
		Token:       inv.Token,
		TenantId:    inv.TenantID,
		Email:       inv.Email,
		Role:        inv.Role,
		Status:      invitationStatusToProto(inv.Status),
		InvitedById: inv.InvitedByID,
		ExpiresAt:   timestamppb.New(inv.ExpiresAt),
		CreatedAt:   timestamppb.New(inv.CreatedAt),
		UpdatedAt:   timestamppb.New(inv.UpdatedAt),
	}
	if inv.AcceptedAt != nil {
		out.AcceptedAt = timestamppb.New(*inv.AcceptedAt)
	}
	return out
}

// invitationStatusToProto maps the domain invitation status to the
// proto enum. Map-based dispatch keeps lookup O(1).
var invitationStatusToProtoMap = map[entities.InvitationStatus]platformv1.InvitationStatus{
	entities.InvitationStatusPending:  platformv1.InvitationStatus_INVITATION_STATUS_PENDING,
	entities.InvitationStatusAccepted: platformv1.InvitationStatus_INVITATION_STATUS_ACCEPTED,
	entities.InvitationStatusExpired:  platformv1.InvitationStatus_INVITATION_STATUS_EXPIRED,
	entities.InvitationStatusRevoked:  platformv1.InvitationStatus_INVITATION_STATUS_REVOKED,
}

func invitationStatusToProto(s entities.InvitationStatus) platformv1.InvitationStatus {
	if v, ok := invitationStatusToProtoMap[s]; ok {
		return v
	}
	return platformv1.InvitationStatus_INVITATION_STATUS_UNSPECIFIED
}

// CreateInvitation creates a new invitation for a user to join a tenant.
func (s *InvitationGRPCService) CreateInvitation(
	ctx context.Context,
	req *platformv1.CreateInvitationRequest,
) (*platformv1.CreateInvitationResponse, error) {
	if s.svc == nil {
		return nil, s.invitationNotImplemented("CreateInvitation")
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "invitation: request is required")
	}
	if err := authorizeIAMTenant(ctx, req.TenantId); err != nil {
		return nil, err
	}
	inviterID, err := s.verifiedActor(ctx, req.InvitedById, "invited_by_id")
	if err != nil {
		return nil, err
	}
	createReq := &platformservice.CreateInvitationRequest{
		TenantID:    req.TenantId,
		Email:       req.Email,
		Role:        req.Role,
		InvitedByID: inviterID,
	}
	if req.ExpiresInSeconds > 0 {
		createReq.ExpiresIn = time.Duration(req.ExpiresInSeconds) * time.Second
	}
	inv, err := s.svc.Create(ctx, createReq)
	if err != nil {
		return nil, s.toGRPCError("CreateInvitation", err)
	}
	return &platformv1.CreateInvitationResponse{
		Invitation: invitationToProto(inv),
		Timestamp:  timestamppb.Now(),
	}, nil
}

// GetInvitation retrieves an invitation by its ID.
func (s *InvitationGRPCService) GetInvitation(
	ctx context.Context,
	req *platformv1.GetInvitationRequest,
) (*platformv1.GetInvitationResponse, error) {
	if s.svc == nil {
		return nil, s.invitationNotImplemented("GetInvitation")
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "invitation: request is required")
	}
	inv, err := s.svc.GetByID(ctx, req.InvitationId)
	if err != nil {
		return nil, s.toGRPCError("GetInvitation", err)
	}
	// Own-tenant rule, as CreateInvitation and ListInvitations apply it.
	if inv != nil {
		if err := authorizeIAMTenant(ctx, inv.TenantID); err != nil {
			return nil, err
		}
	}
	return &platformv1.GetInvitationResponse{
		Invitation: invitationToProto(inv),
		Timestamp:  timestamppb.Now(),
	}, nil
}

// GetInvitationByToken retrieves an invitation by its secure token.
func (s *InvitationGRPCService) GetInvitationByToken(
	ctx context.Context,
	req *platformv1.GetInvitationByTokenRequest,
) (*platformv1.GetInvitationResponse, error) {
	if s.svc == nil {
		return nil, s.invitationNotImplemented("GetInvitationByToken")
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "invitation: request is required")
	}
	inv, err := s.svc.GetByToken(ctx, req.Token)
	if err != nil {
		return nil, s.toGRPCError("GetInvitationByToken", err)
	}
	return &platformv1.GetInvitationResponse{
		Invitation: invitationToProto(inv),
		Timestamp:  timestamppb.Now(),
	}, nil
}

// ListInvitations returns invitations for a tenant with optional filtering.
func (s *InvitationGRPCService) ListInvitations(
	ctx context.Context,
	req *platformv1.ListInvitationsRequest,
) (*platformv1.ListInvitationsResponse, error) {
	if s.svc == nil {
		return nil, s.invitationNotImplemented("ListInvitations")
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "invitation: request is required")
	}
	if err := authorizeIAMTenant(ctx, req.TenantId); err != nil {
		return nil, err
	}
	var (
		invs []*entities.Invitation
		err  error
	)
	if req.PendingOnly {
		invs, err = s.svc.ListPendingByTenant(ctx, req.TenantId)
	} else {
		invs, err = s.svc.ListByTenant(ctx, req.TenantId)
	}
	if err != nil {
		return nil, s.toGRPCError("ListInvitations", err)
	}
	out := make([]*platformv1.Invitation, 0, len(invs))
	for _, inv := range invs {
		// Apply optional status / email filters in-process to keep the
		// servicer interface small. status_filter == UNSPECIFIED disables
		// the filter.
		if req.StatusFilter != platformv1.InvitationStatus_INVITATION_STATUS_UNSPECIFIED &&
			invitationStatusToProto(inv.Status) != req.StatusFilter {
			continue
		}
		if req.EmailFilter != "" && !containsFold(inv.Email, req.EmailFilter) {
			continue
		}
		out = append(out, invitationToProto(inv))
	}
	return &platformv1.ListInvitationsResponse{
		Invitations: out,
		Total:       int64(len(out)),
		Timestamp:   timestamppb.Now(),
	}, nil
}

// RevokeInvitation revokes a pending invitation.
func (s *InvitationGRPCService) RevokeInvitation(
	ctx context.Context,
	req *platformv1.RevokeInvitationRequest,
) (*platformv1.RevokeInvitationResponse, error) {
	if s.svc == nil {
		return nil, s.invitationNotImplemented("RevokeInvitation")
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "invitation: request is required")
	}
	// Own-tenant rule, as CreateInvitation and ListInvitations apply it.
	inv, err := s.svc.GetByID(ctx, req.InvitationId)
	if err != nil {
		return nil, s.toGRPCError("RevokeInvitation", err)
	}
	if inv != nil {
		if err := authorizeIAMTenant(ctx, inv.TenantID); err != nil {
			return nil, err
		}
	}
	revokerID, err := s.verifiedActor(ctx, req.RevokerId, "revoker_id")
	if err != nil {
		return nil, err
	}
	if err := s.svc.Revoke(ctx, req.InvitationId, revokerID); err != nil {
		return nil, s.toGRPCError("RevokeInvitation", err)
	}
	return &platformv1.RevokeInvitationResponse{
		Status: &platformv1.Status{
			Success: true,
			Message: "invitation revoked",
		},
		Timestamp: timestamppb.Now(),
	}, nil
}

// AcceptInvitation marks an invitation as accepted.
func (s *InvitationGRPCService) AcceptInvitation(
	ctx context.Context,
	req *platformv1.AcceptInvitationRequest,
) (*platformv1.AcceptInvitationResponse, error) {
	if s.svc == nil {
		return nil, s.invitationNotImplemented("AcceptInvitation")
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "invitation: request is required")
	}
	if err := s.svc.Accept(ctx, req.Token, req.UserId); err != nil {
		return nil, s.toGRPCError("AcceptInvitation", err)
	}
	inv, err := s.svc.GetByToken(ctx, req.Token)
	if err != nil {
		// Accept succeeded but read-back failed; return success without
		// the updated invitation rather than masking the original outcome.
		return &platformv1.AcceptInvitationResponse{
			Status: &platformv1.Status{
				Success: true,
				Message: "invitation accepted",
			},
			Timestamp: timestamppb.Now(),
		}, nil
	}
	return &platformv1.AcceptInvitationResponse{
		Status: &platformv1.Status{
			Success: true,
			Message: "invitation accepted",
		},
		Invitation: invitationToProto(inv),
		Timestamp:  timestamppb.Now(),
	}, nil
}

// DeleteInvitation permanently removes an invitation.
func (s *InvitationGRPCService) DeleteInvitation(
	ctx context.Context,
	req *platformv1.DeleteInvitationRequest,
) (*platformv1.DeleteInvitationResponse, error) {
	if s.svc == nil {
		return nil, s.invitationNotImplemented("DeleteInvitation")
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "invitation: request is required")
	}
	// Own-tenant rule, as CreateInvitation and ListInvitations apply it.
	inv, err := s.svc.GetByID(ctx, req.InvitationId)
	if err != nil {
		return nil, s.toGRPCError("DeleteInvitation", err)
	}
	if inv != nil {
		if err := authorizeIAMTenant(ctx, inv.TenantID); err != nil {
			return nil, err
		}
	}
	if err := s.svc.Delete(ctx, req.InvitationId); err != nil {
		return nil, s.toGRPCError("DeleteInvitation", err)
	}
	return &platformv1.DeleteInvitationResponse{
		Status: &platformv1.Status{
			Success: true,
			Message: "invitation deleted",
		},
		Timestamp: timestamppb.Now(),
	}, nil
}

// containsFold reports whether needle is a case-insensitive substring of
// haystack. An empty needle matches everything.
func containsFold(haystack, needle string) bool {
	if needle == "" {
		return true
	}
	return strings.Contains(strings.ToLower(haystack), strings.ToLower(needle))
}
