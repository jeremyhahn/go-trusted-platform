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
	"fmt"
	"strconv"

	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"

	platformservice "github.com/jeremyhahn/go-trusted-platform/pkg/platform/service"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
	restiam "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/iam"
)

// ErrInviterIDNotUsable reports an IAM user whose canonical id is not a
// positive decimal, so it cannot be recorded as an invitation's inviter.
type ErrInviterIDNotUsable struct {
	ID string
}

func (e ErrInviterIDNotUsable) Error() string {
	return fmt.Sprintf("the inviter's IAM user id %q is not a positive decimal and cannot be recorded as the inviter", e.ID)
}

// iamInviterResolver reads IAM, not the platform-local user store, so the unclaimed /init admin and IAM-only system administrators resolve (#2362).
type iamInviterResolver struct {
	client   restiam.IAMClient
	tenantID string
	// callerTenant looks the inviter up in the caller's bound tenant when
	// there is one, with tenantID as the fallback.
	callerTenant bool
}

func newIAMInviterResolver(client restiam.IAMClient, tenantID string) *iamInviterResolver {
	return &iamInviterResolver{client: client, tenantID: tenantID}
}

// newCallerTenantInviterResolver resolves the inviter in the caller's own
// tenant, so a workspace administrator who exists only in that tenant
// resolves; an unbound caller (the Unix operator) is looked up in
// fallbackTenantID.
func newCallerTenantInviterResolver(client restiam.IAMClient, fallbackTenantID string) *iamInviterResolver {
	return &iamInviterResolver{client: client, tenantID: fallbackTenantID, callerTenant: true}
}

// GetByEmail looks the login email up in the resolver's IAM tenant (the
// caller's bound tenant for a caller-tenant resolver). An IAM
// not-found answers platformservice.ErrUserNotFound so the caller tries the
// next name; an id that is not a positive decimal answers
// ErrInviterIDNotUsable.
func (r *iamInviterResolver) GetByEmail(ctx context.Context, email string) (*entities.User, error) {
	tenantID := r.tenantID
	if r.callerTenant {
		if bound, ok := callerTenant(ctx); ok && bound != "" {
			tenantID = bound
		}
	}
	user, err := r.client.GetUserByEmail(ctx, tenantID, email)
	if err != nil {
		if sdkerrors.IsNotFound(err) {
			return nil, platformservice.ErrUserNotFound{Email: email}
		}
		return nil, fmt.Errorf("resolve the inviter in IAM: %w", err)
	}
	if user == nil {
		return nil, platformservice.ErrUserNotFound{Email: email}
	}
	id, parseErr := strconv.ParseUint(user.ID, 10, 64)
	if parseErr != nil || id == 0 {
		return nil, ErrInviterIDNotUsable{ID: user.ID}
	}
	return &entities.User{ID: id, Email: user.Email}, nil
}

// KnownUser reports whether userID is an IAM user in tenantID or, failing
// that, in the platform tenant, where the unclaimed /init admin and
// IAM-only system administrators live (#1965). It satisfies
// platformservice.InvitationRevokerVerifier.
func (r *iamInviterResolver) KnownUser(ctx context.Context, tenantID string, userID uint64) (bool, error) {
	if userID == 0 {
		return false, nil
	}
	id := strconv.FormatUint(userID, 10)
	tenants := []string{tenantID}
	if r.tenantID != "" && r.tenantID != tenantID {
		tenants = append(tenants, r.tenantID)
	}
	for _, tenant := range tenants {
		if tenant == "" {
			continue
		}
		user, err := r.client.GetUser(ctx, tenant, id)
		if err != nil {
			if sdkerrors.IsNotFound(err) {
				continue
			}
			return false, fmt.Errorf("verify the revoker in IAM: %w", err)
		}
		if user != nil {
			return true, nil
		}
	}
	return false, nil
}
