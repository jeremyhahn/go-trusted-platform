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

package eab

import (
	"context"
	"fmt"
	"strconv"
	"time"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
)

// qrdbIndexPageSize is the page size FindByTenantID walks the TenantID index
// with.
const qrdbIndexPageSize = 500

// QRDBDAO stores EAB credentials as a qrdb entity: the #2525 facade serves
// the GenericDAO CRUD, and the upstream SDK DAO over the same store serves
// the index reads (unique KeyID, TenantID, ExpiresAt).
//
// Same-KeyID exclusion rests on the unique KeyID index: SaveIfAbsent keys on
// the entity ID, and the pinned store has no PutIfAbsent.
type QRDBDAO struct {
	*quicbaas.QRDBGenericDAO[*EABCredential]
	index  quicbaassdk.QRDBGenericDAO[*EABCredential]
	logger *logging.Logger
}

// NewQRDBDAO builds the EAB credential DAO on a qrdb data store.
func NewQRDBDAO(store quicbaassdk.QRDBKVStore, logger *logging.Logger) (*QRDBDAO, error) {
	newEntity := func() *EABCredential { return &EABCredential{} }
	facade, err := quicbaas.NewQRDBGenericDAO[*EABCredential](store, entityTypeEABCredential, newEntity)
	if err != nil {
		return nil, err
	}
	index, err := quicbaassdk.NewDAO(store, entityTypeEABCredential, newEntity)
	if err != nil {
		return nil, fmt.Errorf("eab qrdb dao: index dao: %w", err)
	}
	if logger == nil {
		logger = logging.DefaultLogger()
	}
	return &QRDBDAO{QRDBGenericDAO: facade, index: index, logger: logger}, nil
}

// FindByKeyID reads the credential through the unique KeyID index.
func (d *QRDBDAO) FindByKeyID(ctx context.Context, keyID string) (*EABCredential, error) {
	cred, err := d.index.QueryOneByIndex(ctx, "KeyID", keyID)
	if err != nil {
		if quicbaassdk.IsDAONotFound(err) {
			return nil, quicbaas.ErrNotFoundByIndex{EntityType: entityTypeEABCredential, IndexField: "KeyID", Value: keyID}
		}
		return nil, err
	}
	return cred, nil
}

// FindByProfileID scans every credential: ProfileID carries no index and the
// interface passes no tenant to scope the scan to, so it stays the scan
// QuicBaaSDAO does.
func (d *QRDBDAO) FindByProfileID(ctx context.Context, profileID uint64) ([]*EABCredential, error) {
	var credentials []*EABCredential
	err := d.ForEachPage(ctx, datastore.PageQuery{Page: 1, PageSize: 1000}, func(result datastore.PageResult[*EABCredential]) error {
		for _, cred := range result.Entities {
			if cred.ProfileID == profileID {
				credentials = append(credentials, cred)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return credentials, nil
}

// FindByTenantID pages through the TenantID index only: no other tenant's
// record is read.
func (d *QRDBDAO) FindByTenantID(ctx context.Context, tenantID string) ([]*EABCredential, error) {
	var credentials []*EABCredential
	for page := 1; ; page++ {
		result, err := d.index.PageByIndex(ctx, "TenantID", tenantID, quicbaassdk.QRDBPageQuery{Page: page, PageSize: qrdbIndexPageSize})
		if err != nil {
			return nil, err
		}
		for _, cred := range result.Entities {
			if cred.TenantID == tenantID {
				credentials = append(credentials, cred)
			}
		}
		if !result.HasMore || len(result.Entities) == 0 {
			return credentials, nil
		}
	}
}

// FindExpired scans the ExpiresAt index over ["1", before): 0 means "never
// expires" and is outside the range. The index compares values as strings,
// which orders Unix seconds correctly while every value has 10 digits
// (2001-09-09 to 2286-11-20).
func (d *QRDBDAO) FindExpired(ctx context.Context, before time.Time) ([]*EABCredential, error) {
	beforeUnix := before.Unix()
	found, err := d.index.ScanByIndex(ctx, "ExpiresAt", "1", strconv.FormatInt(beforeUnix, 10))
	if err != nil {
		return nil, err
	}
	credentials := make([]*EABCredential, 0, len(found))
	for _, cred := range found {
		if cred.ExpiresAt > 0 && cred.ExpiresAt < beforeUnix {
			credentials = append(credentials, cred)
		}
	}
	return credentials, nil
}

// DeleteExpired deletes the credentials FindExpired returns.
func (d *QRDBDAO) DeleteExpired(ctx context.Context, before time.Time) (int, error) {
	expired, err := d.FindExpired(ctx, before)
	if err != nil {
		return 0, err
	}
	deleted := 0
	for _, cred := range expired {
		if err := d.Delete(ctx, cred); err != nil {
			d.logger.Warn("Failed to delete expired credential", "id", cred.ID, "error", err)
			continue
		}
		deleted++
	}
	return deleted, nil
}

// Ensure QRDBDAO implements DAO interface.
var _ DAO = (*QRDBDAO)(nil)
