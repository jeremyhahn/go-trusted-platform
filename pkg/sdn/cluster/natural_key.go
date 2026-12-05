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

package cluster

// checkNaturalKey compares the natural ID stored in a record with the natural
// ID the caller asked for. Bridges, ports and flows are stored under the FNV-1a
// hash of their natural ID (hashString) and storage has no collision check, so
// two natural IDs can share one storage key. Every by-ID read compares the
// stored ID before the record is used, so a colliding ID never reads, updates
// or deletes another entity's record.
//
// TODO(#2735): replace with qrdb GetByNaturalKey/VerifyNaturalKey once go-quicbaas is bumped (#2417).
func checkNaturalKey(entityType, requested, stored string) error {
	if requested == stored {
		return nil
	}
	return ErrNaturalKeyCollision{
		EntityType:  entityType,
		RequestedID: requested,
		StoredID:    stored,
	}
}
