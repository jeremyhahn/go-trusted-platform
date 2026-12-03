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

package invitation

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/gorilla/mux"
	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	iammw "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware/iam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware/tenant"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/internal/protorest"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// Handlers serves /api/v1/invitations.
type Handlers struct {
	logger     *logging.Logger
	server     platformv1.InvitationServiceServer
	respWriter response.HttpWriter
	users      UserResolver
}

// NewHandlers wires the supplied server.
func NewHandlers(
	logger *logging.Logger,
	server platformv1.InvitationServiceServer,
	respWriter response.HttpWriter,
) *Handlers {
	return &Handlers{logger: logger, server: server, respWriter: respWriter}
}

// UserResolver looks a user up by email in a tenant. The IAM client the
// webservice already holds satisfies it.
type UserResolver interface {
	GetUserByEmail(ctx context.Context, tenantID, email string) (*iamsdk.User, error)
}

// WithUserResolver wires the lookup that turns a session whose subject is
// a login name or email into the stored user id.
func (h *Handlers) WithUserResolver(users UserResolver) *Handlers {
	h.users = users
	return h
}

// sessionUserID returns the canonical user id of the verified session: a
// decimal subject is that id; a login-name or email subject is looked up
// by the session's email (then the subject itself) in the session's
// tenant, as TenantGRPCServer.resolveInviterID does. It is 0 with no
// error when no session is present, no resolver is wired, or no user
// matches; a lookup failure other than not-found is returned.
func (h *Handlers) sessionUserID(r *http.Request) (uint64, error) {
	if id := resolveUserID(r); id != 0 {
		return id, nil
	}
	session, ok := iammw.GetSessionFromContext(r.Context())
	if !ok || session == nil || h.users == nil {
		return 0, nil
	}
	seen := map[string]bool{}
	for _, email := range []string{session.Email(), session.UserID()} {
		if email == "" || seen[email] || !strings.Contains(email, "@") {
			continue
		}
		seen[email] = true
		user, err := h.users.GetUserByEmail(r.Context(), session.TenantID(), email)
		if err != nil {
			if sdkerrors.IsNotFound(err) {
				continue
			}
			return 0, fmt.Errorf("invitation: resolve the session user: %w", err)
		}
		if user == nil {
			continue
		}
		if id, parseErr := strconv.ParseUint(user.ID, 10, 64); parseErr == nil && id != 0 {
			return id, nil
		}
	}
	return 0, nil
}

func (h *Handlers) ensure(w http.ResponseWriter, r *http.Request) bool {
	if h.server == nil {
		protorest.WriteError(w, r, h.respWriter, &protorest.ErrServiceUnavailable{Service: "invitation"})
		return false
	}
	return true
}

func (h *Handlers) parseID(w http.ResponseWriter, r *http.Request) (uint64, bool) {
	raw := mux.Vars(r)["id"]
	v, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		h.respWriter.Error400(w, r, &protorest.ErrInvalidQuery{Name: "id", Value: raw, Cause: err})
		return 0, false
	}
	return v, true
}

// resolveTenantID returns the tenant the request acts on, taken from the
// VERIFIED session the authenticating middleware published.
//
// It used to base64-decode the request's JWT payload without verifying it,
// falling back to a `jwt`/`token` cookie and then to a `tenant_id` query
// parameter (#171). On a route that authenticates, that decoder was a second
// verification path that could disagree with the guard; on this router, which
// did not authenticate at all until #165, it meant the tenant was whatever an
// anonymous caller wrote into a cookie. The decoder is deleted rather than
// corrected: a locally-correct copy is still a second path, and a second path
// drifts from the seam.
//
// The tenant middleware's context value is still honoured first, because it
// is populated from the same verified identity and is what a tenant-scoped
// mount supplies.
func resolveTenantID(r *http.Request) string {
	if id := tenant.GetTenantID(r.Context()); id != "" {
		return id
	}
	if session, ok := iammw.GetSessionFromContext(r.Context()); ok && session != nil {
		return session.TenantID()
	}
	return ""
}

// resolveUserID returns the inviter's user id from the VERIFIED session.
//
// This carried the same unverified decode as resolveTenantID, and the
// consequence was worse: the value is recorded as WHO ISSUED the invitation,
// so an anonymous caller chose not only the tenant but the name the record
// was created under. That makes the audit trail attacker-authored rather than
// merely attacker-triggered — it would attribute the invitation to a real,
// innocent user id with nothing to distinguish it from a genuine one.
//
// Returns 0 when the session carries no numeric user id, which the service
// treats as "unattributed" — the same as before, but now unattributed
// honestly rather than attributed falsely.
func resolveUserID(r *http.Request) uint64 {
	session, ok := iammw.GetSessionFromContext(r.Context())
	if !ok || session == nil {
		return 0
	}
	id, err := strconv.ParseUint(session.UserID(), 10, 64)
	if err != nil {
		return 0
	}
	return id
}

// ListInvitations handles GET /api/v1/invitations.
//
// The underlying gRPC service requires a tenant_id, and it comes from the
// verified session (resolveTenantID). The `tenant_id` query-parameter
// fallback this used to carry is gone with the decoders it accompanied: a
// caller-supplied tenant on a tenant-scoped read is the same defect in a
// different carrier, and since #165 the route requires an authenticated
// admin, so there is no credential-less caller left for it to serve.
// invitationStatusFromQuery maps the status query parameter to an
// InvitationStatus. Empty is UNSPECIFIED (no filter); the short names the
// JS SDK sends (pending, accepted, expired, revoked) match in any case, as
// does the full INVITATION_STATUS_* proto name. Anything else is an
// *ErrInvalidQuery, so an unknown status is a 400 rather than an
// unfiltered list.
func invitationStatusFromQuery(raw string) (platformv1.InvitationStatus, error) {
	if raw == "" {
		return platformv1.InvitationStatus_INVITATION_STATUS_UNSPECIFIED, nil
	}
	name := strings.ToUpper(raw)
	if !strings.HasPrefix(name, "INVITATION_STATUS_") {
		name = "INVITATION_STATUS_" + name
	}
	if v, ok := platformv1.InvitationStatus_value[name]; ok &&
		v != int32(platformv1.InvitationStatus_INVITATION_STATUS_UNSPECIFIED) {
		return platformv1.InvitationStatus(v), nil
	}
	return platformv1.InvitationStatus_INVITATION_STATUS_UNSPECIFIED, &protorest.ErrInvalidQuery{
		Name:  "status",
		Value: raw,
		Cause: errors.New("want one of pending, accepted, expired or revoked"),
	}
}

func (h *Handlers) ListInvitations(w http.ResponseWriter, r *http.Request) {
	if !h.ensure(w, r) {
		return
	}
	statusFilter, err := invitationStatusFromQuery(r.URL.Query().Get("status"))
	if err != nil {
		h.respWriter.Error400(w, r, err)
		return
	}
	pendingOnly, err := protorest.QueryBool(r, "pending_only")
	if err != nil {
		h.respWriter.Error400(w, r, err)
		return
	}
	tenantID := resolveTenantID(r)
	req := &platformv1.ListInvitationsRequest{
		TenantId:     tenantID,
		StatusFilter: statusFilter,
		EmailFilter:  r.URL.Query().Get("email"),
		PendingOnly:  pendingOnly,
	}
	resp, err := h.server.ListInvitations(r.Context(), req)
	if err != nil {
		protorest.WriteError(w, r, h.respWriter, err)
		return
	}
	protorest.WriteSuccess(w, r, h.respWriter, resp)
}

// CreateInvitation handles POST /api/v1/invitations.
func (h *Handlers) CreateInvitation(w http.ResponseWriter, r *http.Request) {
	if !h.ensure(w, r) {
		return
	}
	req := &platformv1.CreateInvitationRequest{}
	if err := protorest.DecodeRequest(r, req); err != nil {
		h.respWriter.Error400(w, r, err)
		return
	}
	// Default tenant_id and inviter ID from the authenticated session
	// so the WebUI doesn't have to thread JWT claims into its form.
	tenantID := resolveTenantID(r)
	if req.TenantId == "" {
		req.TenantId = tenantID
	} else if tenantID != "" && req.TenantId != tenantID {
		// An explicit tenant_id must match the verified session's tenant.
		h.respWriter.Error403(w, r, errors.New("invitation: tenant_id is not the caller's tenant"), nil)
		return
	}
	if req.InvitedById == 0 {
		inviterID, err := h.sessionUserID(r)
		if err != nil {
			protorest.WriteError(w, r, h.respWriter, status.Error(codes.Internal, err.Error()))
			return
		}
		req.InvitedById = inviterID
	}
	resp, err := h.server.CreateInvitation(r.Context(), req)
	if err != nil {
		protorest.WriteError(w, r, h.respWriter, err)
		return
	}
	protorest.WriteSuccessStatus(w, r, h.respWriter, http.StatusCreated, resp)
}

// GetInvitation handles GET /api/v1/invitations/{id}.
func (h *Handlers) GetInvitation(w http.ResponseWriter, r *http.Request) {
	if !h.ensure(w, r) {
		return
	}
	id, ok := h.parseID(w, r)
	if !ok {
		return
	}
	resp, err := h.server.GetInvitation(r.Context(), &platformv1.GetInvitationRequest{InvitationId: id})
	if err != nil {
		protorest.WriteError(w, r, h.respWriter, err)
		return
	}
	// A session tenant reads only its own tenant's invitations.
	if tenantID := resolveTenantID(r); tenantID != "" && resp.GetInvitation().GetTenantId() != tenantID {
		protorest.WriteError(w, r, h.respWriter, status.Error(codes.PermissionDenied, "invitation: not in the caller's tenant"))
		return
	}
	protorest.WriteSuccess(w, r, h.respWriter, resp)
}

// DeleteInvitation handles DELETE /api/v1/invitations/{id}.
func (h *Handlers) DeleteInvitation(w http.ResponseWriter, r *http.Request) {
	if !h.ensure(w, r) {
		return
	}
	id, ok := h.parseID(w, r)
	if !ok {
		return
	}
	if !h.invitationInCallerTenant(w, r, id) {
		return
	}
	resp, err := h.server.DeleteInvitation(r.Context(), &platformv1.DeleteInvitationRequest{InvitationId: id})
	if err != nil {
		protorest.WriteError(w, r, h.respWriter, err)
		return
	}
	protorest.WriteSuccess(w, r, h.respWriter, resp)
}

// RevokeInvitation handles POST /api/v1/invitations/{id}/revoke.
func (h *Handlers) RevokeInvitation(w http.ResponseWriter, r *http.Request) {
	if !h.ensure(w, r) {
		return
	}
	id, ok := h.parseID(w, r)
	if !ok {
		return
	}
	if !h.invitationInCallerTenant(w, r, id) {
		return
	}
	req := &platformv1.RevokeInvitationRequest{}
	if err := protorest.DecodeRequest(r, req); err != nil {
		h.respWriter.Error400(w, r, err)
		return
	}
	req.InvitationId = id
	// The revoker is the verified session's user, as CreateInvitation takes
	// its inviter from it: the browser and the JS SDK send no revoker_id, and
	// the service refuses a zero revoker. A body value never outranks the
	// session; without a session the body's revoker_id stands. A session
	// whose user does not resolve to a user ID revokes nothing, and the
	// service refuses a revoker the user store does not hold.
	if session, ok := iammw.GetSessionFromContext(r.Context()); ok && session != nil {
		userID, err := h.sessionUserID(r)
		if err != nil {
			protorest.WriteError(w, r, h.respWriter, status.Error(codes.Internal, err.Error()))
			return
		}
		if userID == 0 {
			h.respWriter.Error403(w, r, errors.New("invitation: the session's user is not a known user"), nil)
			return
		}
		req.RevokerId = userID
	}
	resp, err := h.server.RevokeInvitation(r.Context(), req)
	if err != nil {
		protorest.WriteError(w, r, h.respWriter, err)
		return
	}
	protorest.WriteSuccess(w, r, h.respWriter, resp)
}

// GetInvitationByToken handles GET /api/v1/invitations/token/{token}.
func (h *Handlers) GetInvitationByToken(w http.ResponseWriter, r *http.Request) {
	if !h.ensure(w, r) {
		return
	}
	resp, err := h.server.GetInvitationByToken(r.Context(), &platformv1.GetInvitationByTokenRequest{Token: mux.Vars(r)["token"]})
	if err != nil {
		protorest.WriteError(w, r, h.respWriter, err)
		return
	}
	protorest.WriteSuccess(w, r, h.respWriter, resp)
}

// AcceptInvitation handles POST /api/v1/invitations/accept.
func (h *Handlers) AcceptInvitation(w http.ResponseWriter, r *http.Request) {
	if !h.ensure(w, r) {
		return
	}
	req := &platformv1.AcceptInvitationRequest{}
	if err := protorest.DecodeRequest(r, req); err != nil {
		h.respWriter.Error400(w, r, err)
		return
	}
	resp, err := h.server.AcceptInvitation(r.Context(), req)
	if err != nil {
		protorest.WriteError(w, r, h.respWriter, err)
		return
	}
	protorest.WriteSuccess(w, r, h.respWriter, resp)
}

// errInvitationOutsideTenant is the 403 cause when a session tenant names
// another tenant's invitation.
type errInvitationOutsideTenant struct{}

func (errInvitationOutsideTenant) Error() string {
	return "invitation: not in the caller's tenant"
}

// invitationInCallerTenant reports whether the caller may act on invitation
// id. A session tenant acts only on its own tenant's invitations, as
// GetInvitation's rule does (#2056): the invitation is loaded and a tenant
// mismatch answers 403 before any revoke or delete. With no session tenant
// the check is skipped. On false the response has been written.
func (h *Handlers) invitationInCallerTenant(w http.ResponseWriter, r *http.Request, id uint64) bool {
	tenantID := resolveTenantID(r)
	if tenantID == "" {
		return true
	}
	resp, err := h.server.GetInvitation(r.Context(), &platformv1.GetInvitationRequest{InvitationId: id})
	if err != nil {
		protorest.WriteError(w, r, h.respWriter, err)
		return false
	}
	if resp.GetInvitation().GetTenantId() != tenantID {
		h.respWriter.Error403(w, r, errInvitationOutsideTenant{}, nil)
		return false
	}
	return true
}
