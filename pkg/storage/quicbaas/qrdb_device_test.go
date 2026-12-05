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

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
)

// devicePutJSON stores entity as JSON at "<entityType>/<id>", the facade key,
// without going through a DAO.
func devicePutJSON(t *testing.T, store quicbaassdk.QRDBKVStore, entityType string, id uint64, entity any) {
	t.Helper()
	data, err := json.Marshal(entity)
	if err != nil {
		t.Fatalf("marshal %s/%d: %v", entityType, id, err)
	}
	if err := store.Put(context.Background(), entityType+"/"+strconv.FormatUint(id, 10), data); err != nil {
		t.Fatalf("put %s/%d: %v", entityType, id, err)
	}
}

func deviceRequireNotFound(t *testing.T, err error) {
	t.Helper()
	var nf ErrNotFoundByIndex
	if !errors.As(err, &nf) {
		t.Fatalf("want ErrNotFoundByIndex, got %v", err)
	}
}

// deviceNoIndexServicer is the error the pinned embedded data store
// (go-quicbaas sdk/go v0.12.0-alpha) returns when a DAO registers its
// single-field indexes: its qrdb transport has no index servicer wired.
const deviceNoIndexServicer = "IndexServicer must not be nil"

// deviceSkipWithoutIndexServicer skips the test when the store cannot
// register indexes (the pinned-SDK blocker) and fails on any other error.
func deviceSkipWithoutIndexServicer(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	if strings.Contains(err.Error(), deviceNoIndexServicer) {
		t.Skipf("blocked at the pinned SDK: the embedded data store cannot register qrdb indexes: %v", err)
	}
	t.Fatal(err)
}

// The pinned embedded data store refuses index registration, so no indexed
// DAO can be built on it. When the go-quicbaas bump wires an index servicer
// this test fails: delete it and the skips above then run for real.
func TestQRDBDevice_PinnedStoreHasNoIndexServicer(t *testing.T) {
	store := startRealQRDBStore(t)
	for name, build := range map[string]func() error{
		"device":   func() error { _, err := NewQRDBDeviceDAO(store); return err },
		"profile":  func() error { _, err := NewQRDBDeviceProfileDAO(store); return err },
		"template": func() error { _, err := NewQRDBDeviceTemplateDAO(store); return err },
	} {
		err := build()
		if err == nil || !strings.Contains(err.Error(), deviceNoIndexServicer) {
			t.Fatalf("%s: want the %q blocker, got %v; the store now registers indexes, remove this test", name, deviceNoIndexServicer, err)
		}
	}
}

// Rows written before the DAO was built are found through the indexes.
func TestQRDBDevice_ReadBackOfExistingRows(t *testing.T) {
	ctx := context.Background()
	store := startRealQRDBStore(t)

	devicePutJSON(t, store, entityTypeDevice, 11, &entities.Device{ID: 11, TenantID: "ta", Serial: "SN-11", Hostname: "node-11.example", Model: "rpi5"})
	devicePutJSON(t, store, entityTypeDeviceProfile, 21, &entities.DeviceProfile{ID: 21, TenantID: "ta", Name: "p", Model: "rpi5"})
	devicePutJSON(t, store, entityTypeDeviceTemplate, 31, &entities.DeviceTemplate{ID: 31, TenantID: "ta", Name: "base"})

	devices, err := NewQRDBDeviceDAO(store)
	deviceSkipWithoutIndexServicer(t, err)
	profiles, err := NewQRDBDeviceProfileDAO(store)
	deviceSkipWithoutIndexServicer(t, err)
	templates, err := NewQRDBDeviceTemplateDAO(store)
	deviceSkipWithoutIndexServicer(t, err)

	if d, err := devices.FindBySerial(ctx, "SN-11"); err != nil || d.ID != 11 {
		t.Fatalf("FindBySerial: %v %v", d, err)
	}
	if d, err := devices.FindByHostname(ctx, "node-11.example"); err != nil || d.ID != 11 {
		t.Fatalf("FindByHostname: %v %v", d, err)
	}
	if ds, err := devices.GetByModel(ctx, "rpi5"); err != nil || len(ds) != 1 || ds[0].ID != 11 {
		t.Fatalf("device GetByModel: %v %v", ds, err)
	}
	if p, err := profiles.GetByModel(ctx, "rpi5"); err != nil || p.ID != 21 {
		t.Fatalf("profile GetByModel: %v %v", p, err)
	}
	if tm, err := templates.FindByName(ctx, "ta", "base"); err != nil || tm.ID != 31 {
		t.Fatalf("template FindByName: %v %v", tm, err)
	}

	_, err = devices.FindBySerial(ctx, "missing")
	deviceRequireNotFound(t, err)
	_, err = profiles.GetByModel(ctx, "missing")
	deviceRequireNotFound(t, err)
	_, err = templates.FindByName(ctx, "ta", "missing")
	deviceRequireNotFound(t, err)
}

// The same template name in two tenants resolves inside the asked tenant.
func TestQRDBDevice_TemplateTenantIsolation(t *testing.T) {
	ctx := context.Background()
	templates, err := NewQRDBDeviceTemplateDAO(startRealQRDBStore(t))
	deviceSkipWithoutIndexServicer(t, err)
	for _, tm := range []*entities.DeviceTemplate{
		{ID: 1, TenantID: "tenant-a", Name: "shared"},
		{ID: 2, TenantID: "tenant-b", Name: "shared"},
		{ID: 3, TenantID: "tenant-b", Name: "only-b"},
	} {
		if err := templates.Save(ctx, tm); err != nil {
			t.Fatalf("save template %d: %v", tm.ID, err)
		}
	}
	if tm, err := templates.FindByName(ctx, "tenant-a", "shared"); err != nil || tm.ID != 1 {
		t.Fatalf("tenant-a shared: %v %v", tm, err)
	}
	if tm, err := templates.FindByName(ctx, "tenant-b", "shared"); err != nil || tm.ID != 2 {
		t.Fatalf("tenant-b shared: %v %v", tm, err)
	}
	_, err = templates.FindByName(ctx, "tenant-a", "only-b")
	deviceRequireNotFound(t, err)
}

// A second device with an existing Serial is refused by the unique index.
func TestQRDBDevice_DuplicateSerialRefused(t *testing.T) {
	ctx := context.Background()
	devices, err := NewQRDBDeviceDAO(startRealQRDBStore(t))
	deviceSkipWithoutIndexServicer(t, err)
	if err := devices.Save(ctx, &entities.Device{ID: 1, TenantID: "ta", Serial: "DUP"}); err != nil {
		t.Fatalf("save first: %v", err)
	}
	if err := devices.Save(ctx, &entities.Device{ID: 2, TenantID: "ta", Serial: "DUP"}); err == nil {
		t.Fatal("second device with the same Serial was saved")
	}
	if d, err := devices.FindBySerial(ctx, "DUP"); err != nil || d.ID != 1 {
		t.Fatalf("FindBySerial after refused save: %v %v", d, err)
	}
}

// Hostname lookups ignore case.
func TestQRDBDevice_HostnameCaseInsensitive(t *testing.T) {
	ctx := context.Background()
	devices, err := NewQRDBDeviceDAO(startRealQRDBStore(t))
	deviceSkipWithoutIndexServicer(t, err)
	if err := devices.Save(ctx, &entities.Device{ID: 5, TenantID: "ta", Serial: "S5", Hostname: "Node-5.Example"}); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"node-5.example", "NODE-5.EXAMPLE", "Node-5.Example"} {
		if d, err := devices.FindByHostname(ctx, h); err != nil || d.ID != 5 {
			t.Fatalf("FindByHostname(%q): %v %v", h, d, err)
		}
	}
}

// ListByTenant pages one tenant's devices in a stable order.
func TestQRDBDevice_ListByTenantStablePaging(t *testing.T) {
	ctx := context.Background()
	devices, err := NewQRDBDeviceDAO(startRealQRDBStore(t))
	deviceSkipWithoutIndexServicer(t, err)
	for id := uint64(1); id <= 7; id++ {
		tenant := "ta"
		if id%3 == 0 {
			tenant = "tb"
		}
		if err := devices.Save(ctx, &entities.Device{ID: id, TenantID: tenant, Serial: "S" + strconv.FormatUint(id, 10)}); err != nil {
			t.Fatal(err)
		}
	}
	walk := func() []uint64 {
		var ids []uint64
		query := quicbaassdk.QRDBPageQuery{Page: 1, PageSize: 2}
		for {
			res, err := devices.ListByTenant(ctx, "ta", query)
			if err != nil {
				t.Fatalf("ListByTenant page %d: %v", query.Page, err)
			}
			for _, d := range res.Entities {
				if d.TenantID != "ta" {
					t.Fatalf("device %d of tenant %q listed for ta", d.ID, d.TenantID)
				}
				ids = append(ids, d.ID)
			}
			if !res.HasMore || len(res.Entities) == 0 {
				return ids
			}
			query.Page++
		}
	}
	first := walk()
	if len(first) != 5 {
		t.Fatalf("want 5 ta devices, got %v", first)
	}
	seen := map[uint64]bool{}
	for _, id := range first {
		if seen[id] {
			t.Fatalf("device %d listed twice: %v", id, first)
		}
		seen[id] = true
	}
	for i := 0; i < 3; i++ {
		again := walk()
		if len(again) != len(first) {
			t.Fatalf("unstable paging: %v then %v", first, again)
		}
		for j := range first {
			if again[j] != first[j] {
				t.Fatalf("unstable paging: %v then %v", first, again)
			}
		}
	}
}
