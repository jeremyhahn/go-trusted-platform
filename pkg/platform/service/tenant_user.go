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

package service

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant"
)

// TenantManager defines the minimal interface for tenant operations.
// This interface is satisfied by the tenant.Manager struct.
type TenantManager interface {
	// CreateTenant creates a new tenant.
	CreateTenant(ctx context.Context, req *tenant.CreateTenantRequest) (*tenant.TenantEntity, error)
	// GetTenant retrieves a tenant by ID.
	GetTenant(ctx context.Context, id string) (*tenant.TenantEntity, error)
	// DeleteTenant deletes a tenant by ID.
	DeleteTenant(ctx context.Context, id string) error
}

// TenantUserServicer defines the interface for orchestrating user registration
// with tenant management.
type TenantUserServicer interface {
	// RegisterNewUser creates a new tenant and sets user as owner.
	RegisterNewUser(ctx context.Context, user *entities.User) (*RegisterResult, error)

	// RegisterInvitedUser validates invitation and joins user to existing tenant.
	RegisterInvitedUser(ctx context.Context, user *entities.User, invitationToken string) (*RegisterResult, error)

	// GetUserTenant returns the tenant for a user.
	GetUserTenant(ctx context.Context, userID uint64) (*tenant.TenantEntity, error)

	// Workspace returns the ID of the workspace the user with the given
	// email owns or joined. A browser login's session lands there.
	Workspace(ctx context.Context, email string) (string, error)

	// IsTenantOwner checks if user owns the tenant.
	IsTenantOwner(ctx context.Context, userID uint64) (bool, error)

	// TransferOwnership transfers tenant ownership to another user.
	TransferOwnership(ctx context.Context, currentOwnerID, newOwnerID uint64) error

	// IssueToken generates a JWT token for the user with tenant claims.
	IssueToken(ctx context.Context, user *entities.User) (string, error)

	// SetIAMMirror installs the QuicBaaS IAM mirror used by
	// RegisterNewUser to surface newly-registered users into
	// /api/v1/iam/users. Implementations that don't support mirroring
	// (test doubles) may no-op; the interface bump is the only way
	// to wire the mirror without leaking the concrete type through
	// the service registry.
	SetIAMMirror(m IAMUserMirror)
}

// RegisterResult contains the result of a user registration operation.
type RegisterResult struct {
	// User is the registered user entity.
	User *entities.User
	// Tenant is the tenant the user belongs to.
	Tenant *tenant.TenantEntity
	// IsNewTenant indicates whether a new tenant was created.
	IsNewTenant bool
	// Token is an optional JWT token with tenant_id claim.
	// May be empty if token issuance is handled elsewhere.
	Token string
}

// TokenIssuer defines the interface for JWT token generation.
// This abstracts the JWT service to allow for different implementations.
type TokenIssuer interface {
	// IssueToken creates a JWT with user and tenant claims.
	IssueToken(ctx context.Context, userID uint64, tenantID string, roles []string) (string, error)
}

// IAMUserMirror is the narrow surface TenantUserService uses to
// mirror a newly-registered user into the QuicBaaS IAM tenant. The
// platform's authoritative user record lives in the platform store
// (WebAuthn credentials + tenant ownership flag); the IAM tenant
// surfaces the same identity for /iam/users, role assignment, group
// membership, and the WebUI's permission gates.
//
// Implementations are expected to be idempotent — registering the
// same email twice should not produce duplicate IAM rows. A mirror
// failure is fatal to registration and is rolled back: the saved
// platform user is deleted (and a self-registered tenant removed), so a
// user the IAM surface cannot see is never registered. An invited user
// is deleted only while the redemption still owns the record; one another
// redemption may have committed is kept.
type IAMUserMirror interface {
	MirrorUser(ctx context.Context, tenantID, email, displayName string, roles []string) error
	// MirrorInvitedUser mirrors like MirrorUser and returns an undo that
	// removes only what this call wrote: the IAM user when this call
	// created it, otherwise only the roles this call newly assigned. A
	// pre-existing identity is never deleted.
	MirrorInvitedUser(ctx context.Context, tenantID, email, displayName string, roles []string) (undo func(context.Context) error, err error)
}

// TenantUserService implements TenantUserServicer.
type TenantUserService struct {
	logger            *logging.Logger
	userService       UserServicer
	invitationService InvitationServicer
	tenantManager     TenantManager
	tokenIssuer       TokenIssuer
	iamMirror         IAMUserMirror

	// In-flight invitation redemptions by normalized email.
	redeemMu  sync.Mutex
	redeeming map[string]struct{}
}

// TenantUserServiceConfig holds configuration for TenantUserService.
type TenantUserServiceConfig struct {
	Logger            *logging.Logger
	UserService       UserServicer
	InvitationService InvitationServicer
	TenantManager     TenantManager
	TokenIssuer       TokenIssuer
	// IAMMirror, when non-nil, is called after a successful platform-
	// store save to mirror the user into the QuicBaaS IAM tenant. This
	// is what makes /api/v1/iam/users surface freshly-registered users.
	IAMMirror IAMUserMirror
}

// NewTenantUserService creates a new TenantUserService.
func NewTenantUserService(config *TenantUserServiceConfig) TenantUserServicer {
	return &TenantUserService{
		logger:            config.Logger,
		userService:       config.UserService,
		invitationService: config.InvitationService,
		tenantManager:     config.TenantManager,
		tokenIssuer:       config.TokenIssuer,
		iamMirror:         config.IAMMirror,
	}
}

// SetIAMMirror installs the IAM mirror after construction. The
// service registry wires this when the IAM client becomes available
// — registration ordering means the QuicBaaS IAM client may be set
// up after the TenantUserService.
func (s *TenantUserService) SetIAMMirror(m IAMUserMirror) {
	s.iamMirror = m
}

// claimRedemption claims the invitation redemption of email. The user ID
// derives from the email, so a claim held from the first lookup to the
// return keeps two redemptions of one email from interleaving saves,
// mirrors, Accepts and rollbacks; the second is refused (#2362). Both
// RegisterNewUser and RegisterInvitedUser take it, so a self-registration
// and a redemption of one email exclude each other too. The claim is
// in-process and does not span platformd instances: across instances, a
// redemption whose Accept fails keeps the records, which may be another
// instance's committed registration (see RegisterInvitedUser).
func (s *TenantUserService) claimRedemption(email string) (release func(), ok bool) {
	key := strings.ToLower(strings.TrimSpace(email))
	s.redeemMu.Lock()
	defer s.redeemMu.Unlock()
	if s.redeeming == nil {
		s.redeeming = make(map[string]struct{})
	}
	if _, busy := s.redeeming[key]; busy {
		return nil, false
	}
	s.redeeming[key] = struct{}{}
	return func() {
		s.redeemMu.Lock()
		defer s.redeemMu.Unlock()
		delete(s.redeeming, key)
	}, true
}

// unacceptedRedemption reports whether existing is the user an earlier
// redemption of this invitation saved before its Accept failed.
// Provenance is the invitation ID the redemption persisted on the user
// (User.InvitationID), not the email, tenant and creation time: several
// pending invitations can name one email, and each of them matches those.
// The redemption is unfinished while that invitation is still pending;
// once it is accepted no retry passes. A user with no originating
// invitation (self-registered, or saved before the ID was recorded) and
// a different pending invitation for the same account never pass (#2362).
func (s *TenantUserService) unacceptedRedemption(ctx context.Context, existing *entities.User, token string) bool {
	if existing.TenantID == "" || existing.InvitationID == 0 {
		return false
	}
	inv, err := s.invitationService.GetByToken(ctx, token)
	if err != nil || inv == nil {
		return false
	}
	return inv.Status == entities.InvitationStatusPending &&
		existing.InvitationID == inv.ID &&
		inv.Email == existing.Email &&
		inv.TenantID == existing.TenantID &&
		!existing.CreatedAt.Before(inv.CreatedAt)
}

// ownsSavedUser reports whether the user this redemption saved is still
// its own record, so the IAM mirror-failure compensation may delete it
// (#2362). Another platformd sharing the stores can save the same
// email-derived ID and accept the invitation while this call's mirror is
// outstanding; deleting then would remove that daemon's committed user.
// The record is this call's only while the invitation is still pending
// and the stored user carries this invitation's ID and the instant this
// call stamped. Every failed read or differing value answers false, so an
// ambiguous answer keeps the record. A redemption that commits between
// this check and the Delete is not excluded: closing that window needs a
// conditional delete the store does not offer.
func (s *TenantUserService) ownsSavedUser(
	ctx context.Context, userID uint64, token string, invitationID uint64, savedAt time.Time,
) bool {
	inv, err := s.invitationService.GetByToken(ctx, token)
	if err != nil || inv == nil || inv.Status != entities.InvitationStatusPending {
		return false
	}
	stored, err := s.userService.Get(ctx, userID)
	if err != nil || stored == nil {
		return false
	}
	return stored.InvitationID == invitationID && stored.CreatedAt.Equal(savedAt)
}

// RegisterNewUser creates a new tenant and registers the user as the owner.
// Steps:
// 0. Claim the email; a concurrent registration or redemption of it is refused
// 1. Generate a tenant UUID
// 2. Create the tenant via TenantManager
// 3. Set user.TenantID and user.IsTenantOwner = true
// 4. Save the user
// 5. Return the RegisterResult with IsNewTenant = true
// Implements rollback if user save fails after tenant creation.
func (s *TenantUserService) RegisterNewUser(
	ctx context.Context,
	user *entities.User,
) (*RegisterResult, error) {
	if user == nil {
		return nil, ErrInvalidUserInput{Reason: "user is required"}
	}
	// A self-registration takes the same per-email claim as a redemption, so
	// the two flows never interleave on one email-derived user ID and
	// neither's rollback removes the other's user (#2362).
	release, ok := s.claimRedemption(user.Email)
	if !ok {
		return nil, ErrInvitationRedemptionInProgress{Email: user.Email}
	}
	defer release()

	s.logger.Info("registering new user with tenant creation",
		"email", user.Email,
	)

	// Check if user already exists
	existingUser, err := s.userService.GetByEmail(ctx, user.Email)
	if err == nil && existingUser != nil {
		return nil, ErrUserAlreadyExists{Email: user.Email}
	}

	// Generate tenant UUID
	tenantID := uuid.New().String()

	// Create tenant via TenantManager
	tenantRequest := &tenant.CreateTenantRequest{
		Name:        tenantID,
		DisplayName: user.DisplayName,
		Labels: map[string]string{
			"owner_email": user.Email,
		},
	}

	tenantEntity, err := s.tenantManager.CreateTenant(ctx, tenantRequest)
	if err != nil {
		s.logger.Error(err, "failed to create tenant")
		return nil, ErrTenantCreationFailed{Cause: err}
	}

	// Use the tenant ID returned by the manager (it may be different from our generated one)
	tenantID = tenantEntity.ID

	// Configure user as tenant owner. First user in a tenant gets
	// the "admin" role automatically — this is how the WebUI knows
	// they have permission to manage other users without making them
	// re-elevate themselves. The role is granted alongside
	// IsTenantOwner so a JWT carrying either signal can authorize
	// admin operations.
	now := time.Now().UTC()
	user.TenantID = tenantID
	user.IsTenantOwner = true
	user.CreatedAt = now
	user.UpdatedAt = now
	user.AddRole(entities.NewRole(DefaultTenantOwnerRole))

	// Save the user
	if err := s.userService.Save(ctx, user); err != nil {
		s.logger.Error(err, "failed to save user, rolling back tenant creation",
			"tenant_id", tenantID,
		)
		s.rollbackTenant(ctx, tenantID)
		return nil, ErrUserSaveFailed{Cause: err}
	}

	// Mirror the owner into the QuicBaaS IAM tenant so /api/v1/iam/users
	// surfaces them and the per-user role / group / policy paths have an
	// entity to operate on. The owner's mirror is part of registration, not
	// best-effort: an owner the IAM surface cannot see is rolled back the
	// same way the tenant is (#641).
	if s.iamMirror != nil {
		if err := s.iamMirror.MirrorUser(ctx, tenantID, user.Email, user.DisplayName, iamMirrorRoles(user)); err != nil {
			s.logger.Error(err, "failed to mirror new owner into IAM tenant, rolling back registration",
				"user_id", user.ID,
				"email", user.Email,
				"tenant_id", tenantID,
			)
			if delErr := s.userService.Delete(ctx, user.ID); delErr != nil {
				s.logger.Error(delErr, "failed to delete user after IAM mirror failure",
					"user_id", user.ID,
				)
			}
			s.rollbackTenant(ctx, tenantID)
			return nil, ErrIAMMirrorFailed{Email: user.Email, TenantID: tenantID, Cause: err}
		}
	}

	s.logger.Info("new user registered with tenant",
		"user_id", user.ID,
		"email", user.Email,
		"tenant_id", tenantID,
		"is_owner", true,
		"role", DefaultTenantOwnerRole,
	)

	return &RegisterResult{
		User:        user,
		Tenant:      tenantEntity,
		IsNewTenant: true,
	}, nil
}

// rollbackTenant deletes a tenant created by a registration that then failed.
// A cleanup failure is logged, not returned: the caller is already returning
// the error that caused the rollback.
func (s *TenantUserService) rollbackTenant(ctx context.Context, tenantID string) {
	if err := s.tenantManager.DeleteTenant(ctx, tenantID); err != nil {
		s.logger.Error(err, "failed to clean up tenant after failed registration",
			"tenant_id", tenantID,
		)
	}
}

// rollbackTimeout bounds the compensation of a failed registration.
const rollbackTimeout = 30 * time.Second

// rollbackContext returns the context the compensation of a failed
// registration runs on: it keeps the request's values but not its
// cancellation, and is bounded by rollbackTimeout, so a request canceled after
// the IAM write still removes what it wrote, and a hung store or IAM call
// cannot hold the request forever (#2362).
func rollbackContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
}

// iamMirrorRoles is the IAM role set a platform user is mirrored with: the
// tenant owner gets DefaultTenantOwnerRole, every other user none.
func iamMirrorRoles(user *entities.User) []string {
	if user.IsTenantOwner {
		return []string{DefaultTenantOwnerRole}
	}
	return nil
}

// invitedMirrorRoles is the IAM role set of an invited user: the ownership
// role iamMirrorRoles derives, plus the role the validated invitation grants,
// so an ordinary invitation for a listed IAM role does not create a roleless
// IAM user (#2362).
func invitedMirrorRoles(user *entities.User, invitationRole string) []string {
	roles := iamMirrorRoles(user)
	if invitationRole != "" && !slices.Contains(roles, invitationRole) {
		roles = append(roles, invitationRole)
	}
	return roles
}

// DefaultTenantOwnerRole is the role granted automatically to the
// first user in a freshly-created tenant. "admin" matches the role
// name the IAM authorization middleware checks for full-tenant
// admin operations.
const DefaultTenantOwnerRole = "admin"

// RegisterInvitedUser registers a user from an invitation, joining an existing tenant.
// Steps:
//  0. Claim the redemption for the email; a concurrent one is refused
//  1. Get invitation by token
//  2. Verify invitation is pending and not expired
//  3. Get tenant via tenantManager
//  4. Set user.TenantID = invitation.TenantID
//  5. Set user.IsTenantOwner = false
//  6. Add role from invitation to user
//  7. Save the user, then mirror it into IAM; a mirror failure deletes the
//     saved user only while this call still owns it (ownsSavedUser), else keeps it
//  8. Accept the invitation; a refusal keeps the saved user and the IAM mirror for a retry
//  9. Return the RegisterResult with IsNewTenant = false
func (s *TenantUserService) RegisterInvitedUser(
	ctx context.Context,
	user *entities.User,
	invitationToken string,
) (*RegisterResult, error) {
	if user == nil {
		return nil, ErrInvalidUserInput{Reason: "user is required"}
	}

	if invitationToken == "" {
		return nil, ErrInvitationRequired{}
	}

	// Claim the redemption for the email before the first lookup: a
	// concurrent redemption of the same email is refused and writes
	// nothing, so it can never roll back this one's records (#2362).
	release, ok := s.claimRedemption(user.Email)
	if !ok {
		return nil, ErrInvitationRedemptionInProgress{Email: user.Email}
	}
	defer release()

	s.logger.Info("registering invited user",
		"email", user.Email,
	)

	// Check if user already exists. A user an earlier redemption of this
	// invitation saved before its Accept failed is the retry's own record;
	// any other existing user is refused.
	existingUser, err := s.userService.GetByEmail(ctx, user.Email)
	if err == nil && existingUser != nil && !s.unacceptedRedemption(ctx, existingUser, invitationToken) {
		return nil, ErrUserAlreadyExists{Email: user.Email}
	}

	// Get invitation by token
	invitation, err := s.invitationService.GetByToken(ctx, invitationToken)
	if err != nil {
		s.logger.Debug("invitation not found", "token", invitationToken)
		return nil, ErrInvitationNotFound{Token: invitationToken}
	}

	// Verify email matches invitation
	if invitation.Email != user.Email {
		s.logger.Warn("invitation email mismatch",
			"invitation_email", invitation.Email,
			"user_email", user.Email,
		)
		return nil, ErrInvalidInvitation{Reason: "email does not match invitation"}
	}

	// Verify invitation is pending
	if invitation.Status != entities.InvitationStatusPending {
		switch invitation.Status {
		case entities.InvitationStatusAccepted:
			return nil, ErrInvitationAlreadyAccepted{Token: invitationToken}
		case entities.InvitationStatusRevoked:
			return nil, ErrInvitationRevoked{Token: invitationToken}
		case entities.InvitationStatusExpired:
			return nil, ErrInvitationExpired{Token: invitationToken}
		default:
			return nil, ErrInvalidInvitation{Reason: "unexpected invitation status"}
		}
	}

	// One reading of the clock decides expiry and stamps the user, so the
	// two can never disagree about when the redemption happened.
	now := time.Now().UTC()

	// Verify invitation is not expired
	if invitation.IsExpired(now) {
		return nil, ErrInvitationExpired{Token: invitationToken}
	}

	// Get tenant via tenantManager
	tenantEntity, err := s.tenantManager.GetTenant(ctx, invitation.TenantID)
	if err != nil {
		s.logger.Error(err, "failed to get tenant for invitation",
			"tenant_id", invitation.TenantID,
		)
		return nil, ErrTenantNotFound{ID: invitation.TenantID}
	}

	// Configure user with invitation details.
	//
	// Ownership comes from the INVITATION, never from the redeemer (#158).
	// The system admin decides at creation time whether a link provisions a
	// tenant's first administrator; this was previously hardcoded false, so
	// the owner-enrollment half of the ruling could not be expressed at all.
	// Reading it from the invitation rather than from the request body is
	// what keeps a redeemer from asking to be the owner — the same reasoning
	// that made #171 read the tenant from the verified session rather than
	// from a caller-supplied field.
	user.TenantID = invitation.TenantID
	user.InvitationID = invitation.ID
	user.IsTenantOwner = invitation.InitialAdmin
	user.CreatedAt = now
	user.UpdatedAt = now

	// Add role from invitation to user
	if invitation.Role != "" {
		role := entities.NewRole(invitation.Role)
		if !user.HasRole(invitation.Role) {
			user.AddRole(role)
		}
	}

	// Save the user
	if err := s.userService.Save(ctx, user); err != nil {
		s.logger.Error(err, "failed to save invited user",
			"email", user.Email,
			"tenant_id", invitation.TenantID,
		)
		return nil, ErrUserSaveFailed{Cause: err}
	}

	// Mirror the invited user into the QuicBaaS IAM tenant, as
	// RegisterNewUser does for a self-registered owner: an invited user
	// the IAM surface cannot see is not registered (#2362). The IAM roles
	// are the invitation's role, plus the owner role for an owner
	// invitation, so an ordinary invitee keeps the access it was invited
	// with. A mirror failure leaves the invitation pending and deletes the
	// saved user only while this redemption can still prove it owns the
	// record (ownsSavedUser); any other answer keeps it, since another
	// daemon may have committed the same user meanwhile. An Accept
	// refusal undoes nothing: another redemption may have committed the
	// same records.
	if s.iamMirror != nil {
		var err error
		_, err = s.iamMirror.MirrorInvitedUser(ctx, invitation.TenantID, user.Email, user.DisplayName, invitedMirrorRoles(user, invitation.Role))
		if err != nil {
			s.logger.Error(err, "failed to mirror invited user into IAM tenant, rolling back registration",
				"user_id", user.ID,
				"email", user.Email,
				"tenant_id", invitation.TenantID,
			)
			rbCtx, cancel := rollbackContext(ctx)
			if s.ownsSavedUser(rbCtx, user.ID, invitationToken, invitation.ID, now) {
				if delErr := s.userService.Delete(rbCtx, user.ID); delErr != nil {
					s.logger.Error(delErr, "failed to delete invited user after IAM mirror failure",
						"user_id", user.ID,
					)
				}
			} else {
				s.logger.Warn("kept the saved invited user after IAM mirror failure: this redemption cannot prove it still owns the record",
					"user_id", user.ID,
					"email", user.Email,
					"tenant_id", invitation.TenantID,
				)
			}
			cancel()
			return nil, ErrIAMMirrorFailed{Email: user.Email, TenantID: invitation.TenantID, Cause: err}
		}
	}

	// Accept the invitation (pass user ID for audit tracking)
	if err := s.invitationService.Accept(ctx, invitationToken, user.ID); err != nil {
		s.logger.Error(err, "failed to accept invitation after user save",
			"email", user.Email,
			"tenant_id", invitation.TenantID,
		)
		// Accept is the step a concurrent redemption, possibly on another
		// platformd sharing the stores, can win, and no answer tells
		// whether it did. The saved user and the IAM identity may be its
		// committed registration, so nothing is rolled back: the error is
		// returned and a retry of the invitation completes the redemption
		// over the kept user (unacceptedRedemption, #2362).
		return nil, err
	}

	s.logger.Info("invited user registered",
		"user_id", user.ID,
		"email", user.Email,
		"tenant_id", invitation.TenantID,
		"role", invitation.Role,
		"is_owner", false,
	)

	return &RegisterResult{
		User:        user,
		Tenant:      tenantEntity,
		IsNewTenant: false,
	}, nil
}

// GetUserTenant returns the tenant for a user.
func (s *TenantUserService) GetUserTenant(ctx context.Context, userID uint64) (*tenant.TenantEntity, error) {
	s.logger.Debug("getting tenant for user",
		"user_id", userID,
	)

	// Get user
	user, err := s.userService.Get(ctx, userID)
	if err != nil {
		s.logger.Debug("user not found",
			"user_id", userID,
		)
		return nil, ErrUserNotFound{ID: userID}
	}

	if user.TenantID == "" {
		return nil, ErrUserNotInTenant{UserID: userID}
	}

	// Get tenant by user.TenantID
	tenantEntity, err := s.tenantManager.GetTenant(ctx, user.TenantID)
	if err != nil {
		s.logger.Error(err, "failed to get tenant for user",
			"user_id", userID,
			"tenant_id", user.TenantID,
		)
		return nil, ErrTenantNotFound{ID: user.TenantID}
	}

	return tenantEntity, nil
}

// Workspace returns the ID of the user's workspace: the tenant
// RegisterNewUser created for them or RegisterInvitedUser joined them to.
// A browser login lands its session there (#662).
//
// The user is found by email because that is what the backbone names an
// authenticated principal by. The workspace must still exist in the
// tenant manager (the go-quicbaas IAM tenant service on the daemon), so a
// deleted workspace is refused rather than handed to a session.
//
// A user whose originating invitation was never accepted (an Accept that
// failed after the user was saved, #2362) has no workspace until the
// redemption completes: it is refused with ErrRedemptionUnfinished. Users
// with no originating invitation are unaffected. A passkey login with the
// credential the redemption registered completes it first through
// ResumeRedemption (#2490).
func (s *TenantUserService) Workspace(ctx context.Context, email string) (string, error) {
	if email == "" {
		return "", ErrInvalidEmail{Email: email}
	}
	user, err := s.userService.GetByEmail(ctx, email)
	if err != nil || user == nil {
		return "", ErrUserNotFound{Email: email}
	}
	if user.TenantID == "" {
		return "", ErrUserNotInTenant{UserID: user.ID}
	}
	if user.InvitationID != 0 {
		inv, err := s.invitationService.GetByID(ctx, user.InvitationID)
		if err != nil || inv == nil {
			return "", ErrRedemptionUnfinished{Email: email, InvitationID: user.InvitationID}
		}
		if inv.Status != entities.InvitationStatusAccepted {
			return "", ErrRedemptionUnfinished{Email: email, InvitationID: user.InvitationID, Status: inv.Status}
		}
	}
	workspace, err := s.tenantManager.GetTenant(ctx, user.TenantID)
	if err != nil || workspace == nil {
		return "", ErrTenantNotFound{ID: user.TenantID}
	}
	return workspace.ID, nil
}

// ResumeRedemption completes an invitation redemption whose Accept failed
// after the passkey ceremony (owner ruling Q2 (b), #2490). go-xkms consumed
// that ceremony, so the invitee cannot register again; a login whose
// assertion verified credentialID resumes the Accept instead, but only when
// the saved user recorded that very credential (User.InvitationCredentialID)
// and its originating invitation is still pending, unexpired and names the
// user's email and workspace.
//
// Every other case resumes nothing and returns nil, so Workspace's
// ErrRedemptionUnfinished refusal stays in force and the login fails closed.
// A concurrent registration or redemption of the email is refused with
// ErrInvitationRedemptionInProgress, and an Accept error is returned.
// InvitationCredentialID is saved before registration mirrors the user into
// IAM, so the idempotent IAM mirror (invitedMirrorRoles) is retried before
// Accept; a mirror error returns ErrIAMMirrorFailed, accepts nothing and
// keeps the user, so the login fails closed and a later one retries. Once
// accepted, the recorded credential is cleared; a failure to save that is
// logged, not returned, since the invitation is already accepted.
func (s *TenantUserService) ResumeRedemption(ctx context.Context, email, credentialID string) error {
	if email == "" || credentialID == "" {
		return nil
	}
	release, ok := s.claimRedemption(email)
	if !ok {
		return ErrInvitationRedemptionInProgress{Email: email}
	}
	defer release()

	user, err := s.userService.GetByEmail(ctx, email)
	if err != nil || user == nil || user.InvitationID == 0 || user.InvitationCredentialID == "" {
		return nil
	}
	if user.InvitationCredentialID != credentialID {
		return nil
	}
	inv, err := s.invitationService.GetByID(ctx, user.InvitationID)
	if err != nil || inv == nil {
		return nil
	}
	if inv.Status != entities.InvitationStatusPending ||
		inv.IsExpired(time.Now().UTC()) ||
		inv.Email != user.Email ||
		inv.TenantID != user.TenantID {
		return nil
	}
	// InvitationCredentialID is saved before registration mirrors the user
	// into IAM, so its presence does not prove the mirror ran. Retry the
	// idempotent mirror before Accept; on failure the login fails closed and
	// keeps the user so a later login retries.
	if s.iamMirror != nil {
		if _, err := s.iamMirror.MirrorInvitedUser(ctx, inv.TenantID, user.Email, user.DisplayName, invitedMirrorRoles(user, inv.Role)); err != nil {
			s.logger.Error(err, "failed to mirror invited user into IAM tenant before resuming accept",
				"user_id", user.ID,
				"tenant_id", inv.TenantID,
			)
			return ErrIAMMirrorFailed{Email: user.Email, TenantID: inv.TenantID, Cause: err}
		}
	}
	if err := s.invitationService.Accept(ctx, inv.Token, user.ID); err != nil {
		s.logger.Error(err, "failed to resume invitation accept on login",
			"user_id", user.ID,
			"tenant_id", user.TenantID,
		)
		return err
	}
	user.InvitationCredentialID = ""
	if err := s.userService.Save(ctx, user); err != nil {
		s.logger.Error(err, "invitation accepted on login, but clearing the recorded credential failed",
			"user_id", user.ID,
		)
	}
	s.logger.Info("invitation redemption resumed on login",
		"user_id", user.ID,
		"tenant_id", user.TenantID,
	)
	return nil
}

// IsTenantOwner checks if a user owns the tenant.
func (s *TenantUserService) IsTenantOwner(ctx context.Context, userID uint64) (bool, error) {
	s.logger.Debug("checking if user is tenant owner",
		"user_id", userID,
	)

	// Get user
	user, err := s.userService.Get(ctx, userID)
	if err != nil {
		s.logger.Debug("user not found",
			"user_id", userID,
		)
		return false, ErrUserNotFound{ID: userID}
	}

	return user.IsTenantOwner, nil
}

// TransferOwnership transfers tenant ownership from the current owner to a new owner.
// Both users must be in the same tenant, and the current owner must actually own the tenant.
// Implements rollback if new owner save fails after current owner update.
func (s *TenantUserService) TransferOwnership(ctx context.Context, currentOwnerID, newOwnerID uint64) error {
	s.logger.Debug("transferring tenant ownership",
		"current_owner_id", currentOwnerID,
		"new_owner_id", newOwnerID,
	)

	// Validate IDs are different
	if currentOwnerID == newOwnerID {
		return ErrInvalidUserInput{Reason: "current owner and new owner cannot be the same user"}
	}

	// Get current owner
	currentOwner, err := s.userService.Get(ctx, currentOwnerID)
	if err != nil {
		s.logger.Debug("current owner not found",
			"user_id", currentOwnerID,
		)
		return ErrUserNotFound{ID: currentOwnerID}
	}

	// Verify current owner actually owns the tenant
	if !currentOwner.IsTenantOwner {
		return ErrNotTenantOwner{UserID: currentOwnerID}
	}

	// Get new owner
	newOwner, err := s.userService.Get(ctx, newOwnerID)
	if err != nil {
		s.logger.Debug("new owner not found",
			"user_id", newOwnerID,
		)
		return ErrUserNotFound{ID: newOwnerID}
	}

	// Verify new owner is in the same tenant
	if newOwner.TenantID != currentOwner.TenantID {
		return ErrUserNotInTenant{
			UserID:   newOwnerID,
			TenantID: currentOwner.TenantID,
		}
	}

	// Update both users' IsTenantOwner flag
	currentOwner.IsTenantOwner = false
	currentOwner.UpdatedAt = time.Now().UTC()

	newOwner.IsTenantOwner = true
	newOwner.UpdatedAt = time.Now().UTC()

	// Save current owner first
	if err := s.userService.Save(ctx, currentOwner); err != nil {
		s.logger.Error(err, "failed to update current owner",
			"user_id", currentOwnerID,
		)
		return ErrUserSaveFailed{Cause: err}
	}

	// Save new owner
	if err := s.userService.Save(ctx, newOwner); err != nil {
		s.logger.Error(err, "failed to update new owner, rolling back current owner",
			"user_id", newOwnerID,
		)

		// Rollback: restore current owner's ownership
		currentOwner.IsTenantOwner = true
		currentOwner.UpdatedAt = time.Now().UTC()
		if rollbackErr := s.userService.Save(ctx, currentOwner); rollbackErr != nil {
			s.logger.Error(rollbackErr, "failed to rollback current owner ownership",
				"user_id", currentOwnerID,
			)
		}

		return ErrUserSaveFailed{Cause: err}
	}

	s.logger.Info("tenant ownership transferred",
		"tenant_id", currentOwner.TenantID,
		"previous_owner_id", currentOwnerID,
		"new_owner_id", newOwnerID,
	)

	return nil
}

// IssueToken generates a JWT token for the user with tenant claims.
// This delegates to the configured TokenIssuer implementation.
func (s *TenantUserService) IssueToken(
	ctx context.Context,
	user *entities.User,
) (string, error) {
	if s.tokenIssuer == nil {
		s.logger.Warn("token issuer not configured, returning empty token")
		return "", nil
	}

	// Token roles come from IAM bindings only (SPEC row 114). Ownership is
	// not synthesized into a role; the issuer still derives the
	// is_tenant_owner claim from the stored user record.
	roles := make([]string, 0, len(user.Roles))
	for _, role := range user.Roles {
		roles = append(roles, role.Name)
	}

	token, err := s.tokenIssuer.IssueToken(ctx, user.ID, user.TenantID, roles)
	if err != nil {
		s.logger.Error(err, "failed to issue token")
		return "", ErrTokenIssueFailed{Cause: err}
	}

	return token, nil
}

// ErrTenantNotFound is returned when a tenant cannot be found.
type ErrTenantNotFound struct {
	ID   string
	Name string
}

func (e ErrTenantNotFound) Error() string {
	if e.Name != "" {
		return fmt.Sprintf("tenant not found: name=%s", e.Name)
	}
	if e.ID != "" {
		return fmt.Sprintf("tenant not found: id=%s", e.ID)
	}
	return "tenant not found"
}

// ErrUserNotInTenant is returned when a user is not a member of a tenant.
type ErrUserNotInTenant struct {
	UserID   uint64
	TenantID string
}

func (e ErrUserNotInTenant) Error() string {
	if e.TenantID != "" {
		return fmt.Sprintf("user not in tenant: user_id=%d, tenant_id=%s", e.UserID, e.TenantID)
	}
	return fmt.Sprintf("user not in tenant: user_id=%d", e.UserID)
}

// ErrInvitationRequired is returned when an invitation token is required but not provided.
type ErrInvitationRequired struct{}

func (e ErrInvitationRequired) Error() string {
	return "invitation token is required"
}

// ErrInvitationRedemptionInProgress is returned when another registration or
// invitation redemption of the same email is still running; the caller may
// retry once it finishes.
type ErrInvitationRedemptionInProgress struct {
	Email string
}

func (e ErrInvitationRedemptionInProgress) Error() string {
	return fmt.Sprintf("a registration for %s is already in progress; retry", e.Email)
}

// ErrRedemptionUnfinished is returned by Workspace for a user whose
// originating invitation was never accepted: the user was saved but the
// redemption did not complete, so it has no workspace to land in. Status is
// empty when the invitation could not be read.
type ErrRedemptionUnfinished struct {
	Email        string
	InvitationID uint64
	Status       entities.InvitationStatus
}

func (e ErrRedemptionUnfinished) Error() string {
	return fmt.Sprintf("invitation redemption for %s is unfinished: invitation %d is %s", e.Email, e.InvitationID, e.Status)
}

// ErrInvalidUserInput is returned when user input is invalid.
type ErrInvalidUserInput struct {
	Reason string
}

func (e ErrInvalidUserInput) Error() string {
	return fmt.Sprintf("invalid user input: %s", e.Reason)
}
