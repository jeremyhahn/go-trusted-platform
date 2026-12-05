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

package quicbaas

import (
	"context"
	"fmt"
	"sort"
	"time"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"

	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
)

// qrdbInvitationPageSize bounds one PageByIndex read.
const qrdbInvitationPageSize = 1000

// QRDBInvitationDAO serves datastore.InvitationDAO from the qrdb facade
// (#2525): the lookups the raw-key InvitationDAO answers by scanning every
// invitation are index queries on the entity's qrdb index tags (#2413).
type QRDBInvitationDAO struct {
	*QRDBGenericDAO[*entities.Invitation]
}

var _ datastore.InvitationDAO = (*QRDBInvitationDAO)(nil)

// NewQRDBInvitationDAO builds the invitation DAO over a qrdb KV store. The
// upstream DAO registers the Invitation index tags on the store.
func NewQRDBInvitationDAO(store quicbaassdk.QRDBKVStore) (*QRDBInvitationDAO, error) {
	dao, err := NewQRDBGenericDAO(store, entityTypeInvitation, func() *entities.Invitation {
		return &entities.Invitation{}
	})
	if err != nil {
		return nil, err
	}
	return &QRDBInvitationDAO{QRDBGenericDAO: dao}, nil
}

// Save stores ExpiresAt in UTC so that the ExpiresAt index orders by time.
func (d *QRDBInvitationDAO) Save(ctx context.Context, invitation *entities.Invitation) error {
	if invitation != nil {
		invitation.ExpiresAt = invitation.ExpiresAt.UTC()
	}
	return d.QRDBGenericDAO.Save(ctx, invitation)
}

// GetByToken returns the invitation whose Token index holds token.
func (d *QRDBInvitationDAO) GetByToken(ctx context.Context, token string) (*entities.Invitation, error) {
	return d.queryOne(ctx, "Token", token)
}

// GetByEmail returns the invitation for email; the Email index folds case.
func (d *QRDBInvitationDAO) GetByEmail(ctx context.Context, email string) (*entities.Invitation, error) {
	return d.queryOne(ctx, "Email", email)
}

func (d *QRDBInvitationDAO) queryOne(ctx context.Context, field, value string) (*entities.Invitation, error) {
	invitation, err := d.dao.QueryOneByIndex(ctx, field, value)
	if err != nil {
		if quicbaassdk.IsDAONotFound(err) {
			return nil, ErrNotFoundByIndex{EntityType: entityTypeInvitation, IndexField: field, Value: value}
		}
		return nil, fmt.Errorf("qrdb invitation dao: query %s: %w", field, err)
	}
	return invitation, nil
}

// GetByTenant returns every invitation of tenantID, ordered by ID. It reads
// only the tenant's TenantID index entries.
func (d *QRDBInvitationDAO) GetByTenant(ctx context.Context, tenantID string) ([]*entities.Invitation, error) {
	var invitations []*entities.Invitation
	for page := 1; ; page++ {
		result, err := d.dao.PageByIndex(ctx, "TenantID", tenantID, quicbaassdk.QRDBPageQuery{
			Page:     page,
			PageSize: qrdbInvitationPageSize,
		})
		if err != nil {
			return nil, fmt.Errorf("qrdb invitation dao: page TenantID: %w", err)
		}
		for _, invitation := range result.Entities {
			// The index is the filter; the check guards against a stale entry.
			if invitation != nil && invitation.TenantID == tenantID {
				invitations = append(invitations, invitation)
			}
		}
		if len(result.Entities) < qrdbInvitationPageSize || page*qrdbInvitationPageSize >= result.Total {
			break
		}
	}
	sort.Slice(invitations, func(i, j int) bool { return invitations[i].ID < invitations[j].ID })
	return invitations, nil
}

// GetPendingByTenant returns the tenant's pending invitations.
func (d *QRDBInvitationDAO) GetPendingByTenant(ctx context.Context, tenantID string) ([]*entities.Invitation, error) {
	all, err := d.GetByTenant(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	var pending []*entities.Invitation
	for _, invitation := range all {
		if invitation.Status == entities.InvitationStatusPending {
			pending = append(pending, invitation)
		}
	}
	return pending, nil
}

// ExpiredBefore returns the invitations whose ExpiresAt is before before,
// ordered by ID.
//
// The ExpiresAt index holds the RFC 3339 text of a UTC time, so its order is
// time order down to the second; a fractional part does not sort against
// whole seconds ("05Z" > "05.5Z"). The scan therefore ends at the next
// whole second after before and the result is filtered exactly.
func (d *QRDBInvitationDAO) ExpiredBefore(ctx context.Context, before time.Time) ([]*entities.Invitation, error) {
	before = before.UTC()
	end := before.Truncate(time.Second).Add(time.Second).Format(time.RFC3339)
	found, err := d.dao.ScanByIndex(ctx, "ExpiresAt", "", end)
	if err != nil {
		return nil, fmt.Errorf("qrdb invitation dao: scan ExpiresAt: %w", err)
	}
	var expired []*entities.Invitation
	for _, invitation := range found {
		if invitation != nil && invitation.ExpiresAt.Before(before) {
			expired = append(expired, invitation)
		}
	}
	sort.Slice(expired, func(i, j int) bool { return expired[i].ID < expired[j].ID })
	return expired, nil
}
