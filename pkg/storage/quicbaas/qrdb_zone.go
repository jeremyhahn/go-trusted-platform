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

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"

	dnsdao "github.com/jeremyhahn/go-trusted-platform/pkg/dns/dao"
	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
)

// QRDBZoneDAO serves DNS zones from the qrdb facade. Zone names are unique
// across the whole platform, not per tenant: a DNS apex is delegated
// globally, so two tenants cannot both be authoritative for the same zone.
// The Name index is therefore a plain unique, case-insensitive index and the
// TenantID index scopes the tenant lookups.
type QRDBZoneDAO struct {
	*QRDBGenericDAO[*entities.Zone]
}

var _ dnsdao.ZoneDAO = (*QRDBZoneDAO)(nil)

// NewQRDBZoneDAO builds the zone DAO on the qrdb facade.
func NewQRDBZoneDAO(store quicbaassdk.QRDBKVStore) (*QRDBZoneDAO, error) {
	dao, err := NewQRDBGenericDAO(store, entityTypeZone, func() *entities.Zone { return &entities.Zone{} })
	if err != nil {
		return nil, err
	}
	return &QRDBZoneDAO{QRDBGenericDAO: dao}, nil
}

// GetByName returns the zone with the given name, compared case-insensitively.
// It is the system-scope lookup: it reads every tenant's zones.
func (d *QRDBZoneDAO) GetByName(ctx context.Context, name string) (*entities.Zone, error) {
	zone, err := d.dao.QueryOneByIndex(ctx, "Name", name)
	if err != nil {
		if quicbaassdk.IsDAONotFound(err) {
			return nil, zoneNotFoundByName(name)
		}
		return nil, fmt.Errorf("qrdb zone dao: get by name: %w", err)
	}
	return zone, nil
}

// GetByNameForTenant returns the zone with the given name only when it belongs
// to tenantID. Another tenant's zone is reported with the same not-found error
// as a missing zone, so its existence does not leak.
func (d *QRDBZoneDAO) GetByNameForTenant(ctx context.Context, tenantID, name string) (*entities.Zone, error) {
	zone, err := d.GetByName(ctx, name)
	if err != nil {
		return nil, err
	}
	if zone.TenantID != tenantID {
		return nil, zoneNotFoundByName(name)
	}
	return zone, nil
}

// ListByTenant returns one page of tenantID's zones.
func (d *QRDBZoneDAO) ListByTenant(ctx context.Context, tenantID string, query quicbaassdk.QRDBPageQuery) (quicbaassdk.QRDBPageResult[*entities.Zone], error) {
	res, err := d.dao.PageByIndex(ctx, "TenantID", tenantID, query)
	if err != nil {
		return res, fmt.Errorf("qrdb zone dao: list by tenant: %w", err)
	}
	return res, nil
}

func zoneNotFoundByName(name string) error {
	return ErrNotFoundByIndex{EntityType: entityTypeZone, IndexField: "Name", Value: name}
}
