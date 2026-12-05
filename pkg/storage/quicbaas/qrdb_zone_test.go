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
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"

	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
)

// zoneQRDBDAO builds a QRDBZoneDAO over store or fails the test.
func zoneQRDBDAO(t *testing.T, store quicbaassdk.QRDBKVStore) *QRDBZoneDAO {
	t.Helper()
	dao, err := NewQRDBZoneDAO(store)
	if err != nil && strings.Contains(err.Error(), "IndexServicer must not be nil") {
		// The pinned embedded store (go-quicbaas DataStore) has no index
		// service, so no DAO of an indexed entity can be built on it. The
		// factory never serves this DAO there (qrdbFacadeReady is false).
		t.Skipf("blocker: the pinned qrdb store has no index service: %v", err)
	}
	if err != nil {
		t.Fatalf("new qrdb zone dao: %v", err)
	}
	return dao
}

// zoneQRDBSave saves a zone with the given ID, name and tenant.
func zoneQRDBSave(t *testing.T, dao *QRDBZoneDAO, id uint64, name, tenant string) *entities.Zone {
	t.Helper()
	zone := &entities.Zone{ID: id, Name: name, TenantID: tenant, TTL: 300}
	if err := dao.Save(context.Background(), zone); err != nil {
		t.Fatalf("save zone %q: %v", name, err)
	}
	return zone
}

// zoneQRDBIsNotFound reports whether err is the by-name not-found error.
func zoneQRDBIsNotFound(err error) bool {
	var nf ErrNotFoundByIndex
	return errors.As(err, &nf) && nf.EntityType == entityTypeZone && nf.IndexField == "Name"
}

// A zone written at its raw key before the DAO exists is found by name: the
// index is backfilled for rows that already exist.
func TestQRDBZoneDAO_GetByName_ReadsZonePutBeforeDAO(t *testing.T) {
	ctx := context.Background()
	store := startRealQRDBStore(t)
	zone := &entities.Zone{ID: 4101, Name: "backfill.example.com.", TenantID: "tenant-a", TTL: 300}
	data, err := json.Marshal(zone)
	if err != nil {
		t.Fatalf("marshal zone: %v", err)
	}
	if err := store.Put(ctx, entityTypeZone+"/"+strconv.FormatUint(zone.ID, 10), data); err != nil {
		t.Fatalf("put zone: %v", err)
	}

	dao := zoneQRDBDAO(t, store)
	got, err := dao.GetByName(ctx, zone.Name)
	if err != nil {
		t.Fatalf("GetByName of a zone put before the DAO: %v (qrdb index has no backfill)", err)
	}
	if got.ID != zone.ID || got.TenantID != zone.TenantID {
		t.Fatalf("GetByName = %+v, want ID %d tenant %q", got, zone.ID, zone.TenantID)
	}
}

func TestQRDBZoneDAO_GetByName_CaseInsensitive(t *testing.T) {
	ctx := context.Background()
	dao := zoneQRDBDAO(t, startRealQRDBStore(t))
	zoneQRDBSave(t, dao, 4201, "case.example.com.", "tenant-a")

	got, err := dao.GetByName(ctx, "CASE.Example.COM.")
	if err != nil {
		t.Fatalf("GetByName in another case: %v", err)
	}
	if got.ID != 4201 {
		t.Fatalf("GetByName ID = %d, want 4201", got.ID)
	}

	if _, err := dao.GetByName(ctx, "missing.example.com."); !zoneQRDBIsNotFound(err) {
		t.Fatalf("GetByName of a missing zone = %v, want ErrNotFoundByIndex", err)
	}
}

// Zone names are unique across the platform: another tenant, or the same name
// in another case, cannot save a second zone with the name.
func TestQRDBZoneDAO_Save_RefusesDuplicateNameAcrossTenants(t *testing.T) {
	ctx := context.Background()
	dao := zoneQRDBDAO(t, startRealQRDBStore(t))
	zoneQRDBSave(t, dao, 4301, "unique.example.com.", "tenant-a")

	dup := &entities.Zone{ID: 4302, Name: "unique.example.com.", TenantID: "tenant-b", TTL: 300}
	if err := dao.Save(ctx, dup); err == nil {
		t.Fatalf("Save of a duplicate name in another tenant succeeded")
	}
	dupCase := &entities.Zone{ID: 4303, Name: "UNIQUE.example.com.", TenantID: "tenant-a", TTL: 300}
	if err := dao.Save(ctx, dupCase); err == nil {
		t.Fatalf("Save of a duplicate name in another case succeeded")
	}

	got, err := dao.GetByName(ctx, "unique.example.com.")
	if err != nil {
		t.Fatalf("GetByName after refused duplicates: %v", err)
	}
	if got.ID != 4301 || got.TenantID != "tenant-a" {
		t.Fatalf("GetByName = ID %d tenant %q, want 4301 tenant-a", got.ID, got.TenantID)
	}
}

// Tenant B can neither get nor list tenant A's zone.
func TestQRDBZoneDAO_TenantScopedLookups(t *testing.T) {
	ctx := context.Background()
	dao := zoneQRDBDAO(t, startRealQRDBStore(t))
	zoneQRDBSave(t, dao, 4401, "a.example.com.", "tenant-a")
	zoneQRDBSave(t, dao, 4402, "b.example.com.", "tenant-b")

	got, err := dao.GetByNameForTenant(ctx, "tenant-a", "a.example.com.")
	if err != nil || got.ID != 4401 {
		t.Fatalf("GetByNameForTenant(own) = %v, %v; want zone 4401", got, err)
	}
	if _, err := dao.GetByNameForTenant(ctx, "tenant-b", "a.example.com."); !zoneQRDBIsNotFound(err) {
		t.Fatalf("GetByNameForTenant(other tenant) = %v, want ErrNotFoundByIndex", err)
	}
	_, missingErr := dao.GetByNameForTenant(ctx, "tenant-b", "none.example.com.")
	_, foreignErr := dao.GetByNameForTenant(ctx, "tenant-b", "a.example.com.")
	if missingErr == nil || foreignErr == nil || missingErr.Error() != foreignErr.Error() {
		t.Fatalf("foreign zone error %v differs from missing zone error %v", foreignErr, missingErr)
	}

	page, err := dao.ListByTenant(ctx, "tenant-b", quicbaassdk.QRDBPageQuery{Page: 1, PageSize: 10})
	if err != nil {
		t.Fatalf("ListByTenant: %v", err)
	}
	if len(page.Entities) != 1 || page.Entities[0].ID != 4402 {
		ids := make([]uint64, 0, len(page.Entities))
		for _, z := range page.Entities {
			ids = append(ids, z.ID)
		}
		t.Fatalf("ListByTenant(tenant-b) IDs = %v, want [4402]", ids)
	}
}
