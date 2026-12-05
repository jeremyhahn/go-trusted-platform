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
	"strings"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"

	devicedao "github.com/jeremyhahn/go-trusted-platform/pkg/device/dao"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
)

// qrdbDeviceScanPageSize is the page size of the cross-tenant profile scans.
const qrdbDeviceScanPageSize = 1000

// qrdbNotFoundByIndex maps the upstream not-found of an index lookup to
// ErrNotFoundByIndex, the error the raw-key DAOs return; other errors pass.
func qrdbNotFoundByIndex(err error, entityType, field, value string) error {
	if quicbaassdk.IsDAONotFound(err) {
		return ErrNotFoundByIndex{EntityType: entityType, IndexField: field, Value: value}
	}
	return err
}

// QRDBDeviceDAO is the device DAO on the qrdb facade: Serial (unique),
// Hostname (case-insensitive), Model and TenantID are qrdb indexes.
type QRDBDeviceDAO struct {
	*QRDBGenericDAO[*entities.Device]
}

var _ devicedao.DeviceDAO = (*QRDBDeviceDAO)(nil)

// NewQRDBDeviceDAO builds the qrdb device DAO over store.
func NewQRDBDeviceDAO(store quicbaassdk.QRDBKVStore) (*QRDBDeviceDAO, error) {
	dao, err := NewQRDBGenericDAO(store, entityTypeDevice, func() *entities.Device { return &entities.Device{} })
	if err != nil {
		return nil, err
	}
	return &QRDBDeviceDAO{QRDBGenericDAO: dao}, nil
}

// FindBySerial reads the unique Serial index.
func (d *QRDBDeviceDAO) FindBySerial(ctx context.Context, serial string) (*entities.Device, error) {
	device, err := d.dao.QueryOneByIndex(ctx, "Serial", serial)
	if err != nil {
		return nil, qrdbNotFoundByIndex(err, entityTypeDevice, "Serial", serial)
	}
	return device, nil
}

// FindByHostname reads the case-insensitive Hostname index.
func (d *QRDBDeviceDAO) FindByHostname(ctx context.Context, hostname string) (*entities.Device, error) {
	device, err := d.dao.QueryOneByIndex(ctx, "Hostname", hostname)
	if err != nil {
		return nil, qrdbNotFoundByIndex(err, entityTypeDevice, "Hostname", hostname)
	}
	return device, nil
}

// GetByModel returns every device of model from the Model index.
func (d *QRDBDeviceDAO) GetByModel(ctx context.Context, model string) ([]*entities.Device, error) {
	return d.dao.QueryByIndex(ctx, "Model", model)
}

// ListByTenant returns one page of tenantID's devices from the TenantID index.
func (d *QRDBDeviceDAO) ListByTenant(ctx context.Context, tenantID string, query quicbaassdk.QRDBPageQuery) (quicbaassdk.QRDBPageResult[*entities.Device], error) {
	return d.dao.PageByIndex(ctx, "TenantID", tenantID, query)
}

// QRDBDeviceProfileDAO is the device profile DAO on the qrdb facade. Model
// and TenantID are qrdb indexes. The boot-time resolutions (MAC and serial
// prefix, EK serial, DICE id, exact MAC, match rules) run across all tenants
// by design, so they scan the facade with the raw DAO's predicates.
type QRDBDeviceProfileDAO struct {
	*QRDBGenericDAO[*entities.DeviceProfile]
}

var _ devicedao.DeviceProfileDAO = (*QRDBDeviceProfileDAO)(nil)

// NewQRDBDeviceProfileDAO builds the qrdb device profile DAO over store.
func NewQRDBDeviceProfileDAO(store quicbaassdk.QRDBKVStore) (*QRDBDeviceProfileDAO, error) {
	dao, err := NewQRDBGenericDAO(store, entityTypeDeviceProfile, func() *entities.DeviceProfile { return &entities.DeviceProfile{} })
	if err != nil {
		return nil, err
	}
	return &QRDBDeviceProfileDAO{QRDBGenericDAO: dao}, nil
}

// GetByModel reads the Model index.
func (d *QRDBDeviceProfileDAO) GetByModel(ctx context.Context, model string) (*entities.DeviceProfile, error) {
	profile, err := d.dao.QueryOneByIndex(ctx, "Model", model)
	if err != nil {
		return nil, qrdbNotFoundByIndex(err, entityTypeDeviceProfile, "Model", model)
	}
	return profile, nil
}

// findFirst returns the first profile in ID order that match accepts, or
// ErrNotFoundByIndex{field, value}.
func (d *QRDBDeviceProfileDAO) findFirst(ctx context.Context, field, value string, match func(*entities.DeviceProfile) bool) (*entities.DeviceProfile, error) {
	var found *entities.DeviceProfile
	err := d.ForEachPage(ctx, datastore.PageQuery{Page: 1, PageSize: qrdbDeviceScanPageSize}, func(res datastore.PageResult[*entities.DeviceProfile]) error {
		for _, profile := range res.Entities {
			if match(profile) {
				found = profile
				return datastore.ErrStopIteration
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if found == nil {
		return nil, ErrNotFoundByIndex{EntityType: entityTypeDeviceProfile, IndexField: field, Value: value}
	}
	return found, nil
}

// FindByMACPrefix finds the first profile whose MatchRules.MACPrefix
// prefixes macAddr, case-insensitively.
func (d *QRDBDeviceProfileDAO) FindByMACPrefix(ctx context.Context, macAddr string) (*entities.DeviceProfile, error) {
	if macAddr == "" {
		return nil, ErrNotFoundByIndex{EntityType: entityTypeDeviceProfile, IndexField: "MACPrefix", Value: macAddr}
	}
	macAddr = strings.ToLower(macAddr)
	return d.findFirst(ctx, "MACPrefix", macAddr, func(p *entities.DeviceProfile) bool {
		if p.MatchRules == nil || p.MatchRules.MACPrefix == "" {
			return false
		}
		return strings.HasPrefix(macAddr, strings.ToLower(p.MatchRules.MACPrefix))
	})
}

// FindBySerialPrefix finds the first profile whose MatchRules.SerialPrefix
// prefixes serial, case-insensitively.
func (d *QRDBDeviceProfileDAO) FindBySerialPrefix(ctx context.Context, serial string) (*entities.DeviceProfile, error) {
	if serial == "" {
		return nil, ErrNotFoundByIndex{EntityType: entityTypeDeviceProfile, IndexField: "SerialPrefix", Value: serial}
	}
	serial = strings.ToUpper(serial)
	return d.findFirst(ctx, "SerialPrefix", serial, func(p *entities.DeviceProfile) bool {
		if p.MatchRules == nil || p.MatchRules.SerialPrefix == "" {
			return false
		}
		return strings.HasPrefix(serial, strings.ToUpper(p.MatchRules.SerialPrefix))
	})
}

// FindMatchingProfile finds the first profile whose match rules accept the
// device characteristics.
func (d *QRDBDeviceProfileDAO) FindMatchingProfile(ctx context.Context, macAddr, serial, model string) (*entities.DeviceProfile, error) {
	macAddr = strings.ToLower(macAddr)
	serial = strings.ToUpper(serial)
	return d.findFirst(ctx, "MatchRules", "no match", func(p *entities.DeviceProfile) bool {
		return p.MatchRules != nil && normalizedMatchRules(p.MatchRules).Matches(macAddr, serial, model)
	})
}

// FindByEKSerial finds a profile by EK certificate serial, case-insensitively.
func (d *QRDBDeviceProfileDAO) FindByEKSerial(ctx context.Context, ekSerial string) (*entities.DeviceProfile, error) {
	if ekSerial == "" {
		return nil, ErrNotFoundByIndex{EntityType: entityTypeDeviceProfile, IndexField: "EKSerial", Value: ekSerial}
	}
	return d.findFirst(ctx, "EKSerial", ekSerial, func(p *entities.DeviceProfile) bool {
		return strings.EqualFold(p.EKSerial, ekSerial)
	})
}

// FindByDICEDeviceID finds a profile by DICE device id, case-insensitively.
func (d *QRDBDeviceProfileDAO) FindByDICEDeviceID(ctx context.Context, diceDeviceID string) (*entities.DeviceProfile, error) {
	if diceDeviceID == "" {
		return nil, ErrNotFoundByIndex{EntityType: entityTypeDeviceProfile, IndexField: "DICEDeviceID", Value: diceDeviceID}
	}
	return d.findFirst(ctx, "DICEDeviceID", diceDeviceID, func(p *entities.DeviceProfile) bool {
		return strings.EqualFold(p.DICEDeviceID, diceDeviceID)
	})
}

// FindByExactMAC finds a profile by MAC address, case-insensitively.
func (d *QRDBDeviceProfileDAO) FindByExactMAC(ctx context.Context, mac string) (*entities.DeviceProfile, error) {
	if mac == "" {
		return nil, ErrNotFoundByIndex{EntityType: entityTypeDeviceProfile, IndexField: "MACAddress", Value: mac}
	}
	return d.findFirst(ctx, "MACAddress", mac, func(p *entities.DeviceProfile) bool {
		return strings.EqualFold(p.MACAddress, mac)
	})
}

// FindConfigForDevice resolves a profile by EK serial, then exact MAC, then
// the MAC prefix match rules, across all tenants.
func (d *QRDBDeviceProfileDAO) FindConfigForDevice(ctx context.Context, ekSerial, mac string) (*entities.DeviceProfile, error) {
	if ekSerial != "" {
		if profile, err := d.FindByEKSerial(ctx, ekSerial); err == nil {
			return profile, nil
		}
	}
	if mac != "" {
		if profile, err := d.FindByExactMAC(ctx, mac); err == nil {
			return profile, nil
		}
		if profile, err := d.FindMatchingProfile(ctx, mac, "", ""); err == nil {
			return profile, nil
		}
	}
	return nil, ErrNotFoundByIndex{EntityType: entityTypeDeviceProfile, IndexField: "ConfigForDevice", Value: "no match"}
}

// QRDBDeviceTemplateDAO is the device template DAO on the qrdb facade.
// TenantID is a qrdb index. FindByName pages one tenant's templates and
// matches Name in memory: the pinned store refuses compound indexes, so the
// (TenantID, Name) unique index waits on the go-quicbaas bump.
type QRDBDeviceTemplateDAO struct {
	*QRDBGenericDAO[*entities.DeviceTemplate]
}

var _ devicedao.DeviceTemplateDAO = (*QRDBDeviceTemplateDAO)(nil)

// NewQRDBDeviceTemplateDAO builds the qrdb device template DAO over store.
func NewQRDBDeviceTemplateDAO(store quicbaassdk.QRDBKVStore) (*QRDBDeviceTemplateDAO, error) {
	dao, err := NewQRDBGenericDAO(store, entityTypeDeviceTemplate, func() *entities.DeviceTemplate { return &entities.DeviceTemplate{} })
	if err != nil {
		return nil, err
	}
	return &QRDBDeviceTemplateDAO{QRDBGenericDAO: dao}, nil
}

// FindByName finds tenantID's template called name; another tenant's
// template of the same name is never returned.
func (d *QRDBDeviceTemplateDAO) FindByName(ctx context.Context, tenantID, name string) (*entities.DeviceTemplate, error) {
	query := quicbaassdk.QRDBPageQuery{Page: 1, PageSize: qrdbDeviceScanPageSize}
	for {
		res, err := d.dao.PageByIndex(ctx, "TenantID", tenantID, query)
		if err != nil {
			return nil, err
		}
		for _, template := range res.Entities {
			if template.Name == name && template.TenantID == tenantID {
				return template, nil
			}
		}
		if !res.HasMore || len(res.Entities) == 0 {
			break
		}
		query.Page++
	}
	return nil, ErrNotFoundByIndex{EntityType: entityTypeDeviceTemplate, IndexField: "Name", Value: name}
}
