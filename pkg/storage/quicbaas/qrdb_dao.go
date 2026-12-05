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
	"errors"
	"fmt"
	"strings"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"

	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
)

// QRDBGenericDAO is a datastore.GenericDAO backed by the go-qrdb DAO that the
// go-quicbaas SDK re-exports (quicbaassdk.NewDAO). Entities are stored with
// the qrdb JSON codec at the key "{entityType}/{id}". Page and Count use the
// qrdb DAO's prefix scan; nothing lists keys.
type QRDBGenericDAO[E entities.KeyValueEntity] struct {
	dao        quicbaassdk.QRDBGenericDAO[E]
	entityType string
}

var _ datastore.GenericDAO[entities.KeyValueEntity] = (*QRDBGenericDAO[entities.KeyValueEntity])(nil)

// NewQRDBGenericDAO builds an untenanted qrdb-backed DAO for entityType.
func NewQRDBGenericDAO[E entities.KeyValueEntity](
	store quicbaassdk.QRDBKVStore,
	entityType string,
	newEntity func() E,
) (*QRDBGenericDAO[E], error) {
	if store == nil {
		return nil, fmt.Errorf("qrdb generic dao: store cannot be nil")
	}
	dao, err := quicbaassdk.NewDAO(store, entityType, newEntity)
	if err != nil {
		return nil, fmt.Errorf("qrdb generic dao %q: %w", entityType, err)
	}
	return &QRDBGenericDAO[E]{dao: dao, entityType: entityType}, nil
}

// NewTenantQRDBGenericDAO builds a qrdb-backed DAO whose entity type is
// "{tenantID}/{entityType}", so its keys are "{tenantID}/{entityType}/{id}"
// and its scans use the prefix "{tenantID}/{entityType}/". A tenant ID that is
// empty or contains "/" is refused: with no separator inside the tenant ID,
// one tenant's prefix can never be a prefix of another tenant's keys.
func NewTenantQRDBGenericDAO[E entities.KeyValueEntity](
	store quicbaassdk.QRDBKVStore,
	tenantID string,
	entityType string,
	newEntity func() E,
) (*QRDBGenericDAO[E], error) {
	if tenantID == "" {
		return nil, fmt.Errorf("qrdb generic dao %q: tenant ID is required", entityType)
	}
	if strings.Contains(tenantID, "/") {
		return nil, fmt.Errorf("qrdb generic dao %q: tenant ID %q must not contain '/'", entityType, tenantID)
	}
	if entityType == "" {
		return nil, fmt.Errorf("qrdb generic dao: entity type is required")
	}
	return NewQRDBGenericDAO(store, tenantID+"/"+entityType, newEntity)
}

// qrdbNotFoundError reports a missing entity so that errors.As finds
// ErrNotFound, errors.Is finds datastore.ErrRecordNotFound, and
// quicbaassdk.IsDAONotFound finds the qrdb NotFoundError it wraps.
type qrdbNotFoundError struct {
	notFound ErrNotFound
	cause    error
}

func (e qrdbNotFoundError) Error() string { return e.notFound.Error() }

func (e qrdbNotFoundError) Unwrap() []error {
	return []error{e.notFound, datastore.ErrRecordNotFound, e.cause}
}

// Save persists an entity; an entity with ID 0 gets a generated ID.
func (d *QRDBGenericDAO[E]) Save(ctx context.Context, entity E) error {
	return d.dao.Save(ctx, entity)
}

// Get returns the entity with the given ID, or an error matching ErrNotFound,
// datastore.ErrRecordNotFound and quicbaassdk.IsDAONotFound when it is absent.
func (d *QRDBGenericDAO[E]) Get(ctx context.Context, id uint64) (E, error) {
	entity, err := d.dao.Get(ctx, id)
	if err != nil {
		var zero E
		if quicbaassdk.IsDAONotFound(err) {
			return zero, qrdbNotFoundError{
				notFound: ErrNotFound{EntityType: d.entityType, ID: id},
				cause:    err,
			}
		}
		return zero, err
	}
	return entity, nil
}

// Delete removes an entity; deleting a missing entity is not an error.
func (d *QRDBGenericDAO[E]) Delete(ctx context.Context, entity E) error {
	return d.dao.Delete(ctx, entity)
}

// Count returns the number of stored entities of this type.
func (d *QRDBGenericDAO[E]) Count(ctx context.Context) (int, error) {
	return d.dao.Count(ctx)
}

// Page returns one page of entities in storage-key order.
func (d *QRDBGenericDAO[E]) Page(ctx context.Context, query datastore.PageQuery) (datastore.PageResult[E], error) {
	res, err := d.dao.Page(ctx, quicbaassdk.QRDBPageQuery{
		Page:      query.Page,
		PageSize:  query.PageSize,
		SortOrder: query.SortOrder,
	})
	if err != nil {
		return datastore.PageResult[E]{}, err
	}
	return datastore.PageResult[E]{
		Entities: res.Entities,
		Page:     res.Page,
		PageSize: res.PageSize,
		Total:    res.Total,
		HasMore:  res.HasMore,
	}, nil
}

// ForEachPage calls fn for each page from query.Page on. fn returning
// datastore.ErrStopIteration stops the walk without an error.
func (d *QRDBGenericDAO[E]) ForEachPage(ctx context.Context, query datastore.PageQuery, fn datastore.PagerFunc[E]) error {
	if query.Page < 1 {
		query.Page = 1
	}
	for {
		res, err := d.Page(ctx, query)
		if err != nil {
			return err
		}
		if err := fn(res); err != nil {
			if errors.Is(err, datastore.ErrStopIteration) {
				return nil
			}
			return err
		}
		if !res.HasMore {
			return nil
		}
		query.Page++
	}
}
