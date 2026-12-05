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

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
)

// atomicWriteUnsupportedText is the message of go-qrdb's
// dao.ErrAtomicWriteUnsupported. The sentinel is not re-exported through the
// quicbaas SDK and this package may not import go-qrdb directly, so the
// refusal is recognised by its text.
const atomicWriteUnsupportedText = "dao: underlying store does not support atomic conditional writes"

// createOnceDAO wraps a qrdb GenericDAO so that a Save of an entity whose ID
// is not stored yet is a SaveIfAbsent: the ACME handlers upstream call Save
// for creates, and this turns each create into the guarded write. A Save of
// an entity already stored stays a plain (non-atomic) update.
type createOnceDAO[E trustedca.DAOEntity] struct {
	trustedca.GenericDAO[E]
	entityType string
}

func newCreateOnceDAO[E trustedca.DAOEntity](inner trustedca.GenericDAO[E], entityType string) *createOnceDAO[E] {
	return &createOnceDAO[E]{GenericDAO: inner, entityType: entityType}
}

// Save creates the entity through SaveIfAbsent when its ID is not stored, and
// returns ACMECreateConflictError when another writer created that ID first.
// An entity already stored is updated through the inner Save.
func (d *createOnceDAO[E]) Save(ctx context.Context, entity E) error {
	if entity.EntityID() != 0 {
		_, err := d.GenericDAO.Get(ctx, entity.EntityID())
		switch {
		case err == nil:
			return d.GenericDAO.Save(ctx, entity)
		case !quicbaassdk.IsDAONotFound(err):
			return err
		}
	}
	// ID 0 is never stored: the qrdb DAO's SaveIfAbsent assigns the ID
	// with the DAO's own generator, exactly as its Save does.
	stored, err := d.SaveIfAbsent(ctx, entity)
	if err != nil {
		return err
	}
	if !stored {
		return ACMECreateConflictError{EntityType: d.entityType, ID: entity.EntityID()}
	}
	return nil
}

// SaveIfAbsent passes through to the qrdb DAO, mapping its atomic-write
// refusal to AtomicWriteUnsupportedError.
func (d *createOnceDAO[E]) SaveIfAbsent(ctx context.Context, entity E) (bool, error) {
	stored, err := d.GenericDAO.SaveIfAbsent(ctx, entity)
	if err != nil && err.Error() == atomicWriteUnsupportedText {
		return false, AtomicWriteUnsupportedError{EntityType: d.entityType}
	}
	return stored, err
}
