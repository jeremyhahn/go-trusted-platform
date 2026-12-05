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
	"time"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"

	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
)

// iamNoIndexServicer is the error the pinned embedded store (go-quicbaas
// sdk/go v0.12.0-alpha) returns when a DAO registers index tags: its
// embedded qrdb transport is built without an IndexServicer, and
// QRDBEmbeddedServicers has no field to supply one.
const iamNoIndexServicer = "IndexServicer must not be nil"

func iamIndexesUnsupported(err error) bool {
	return err != nil && strings.Contains(err.Error(), iamNoIndexServicer)
}

// iamInvitationDAO builds the DAO over store. On the pinned store index
// registration fails, and the test is skipped with that reason;
// TestQRDBIAMIndexes_PinnedStoreRefusesIndexRegistration fails as soon as
// an SDK bump fixes it, so the skips cannot outlive the blocker.
func iamInvitationDAO(t *testing.T, store quicbaassdk.QRDBKVStore) *QRDBInvitationDAO {
	t.Helper()
	dao, err := NewQRDBInvitationDAO(store)
	if iamIndexesUnsupported(err) {
		t.Skipf("blocked (#2413): the embedded store cannot register qrdb indexes: %v", err)
	}
	if err != nil {
		t.Fatalf("new qrdb invitation dao: %v", err)
	}
	return dao
}

// The pinned embedded store refuses index registration, so no DAO of an
// entity with index tags can be built on it. When this test fails, the SDK
// has an index service: delete this test and the skip in iamInvitationDAO
// and iamTaggedDAO, and the real-store tests below run.
func TestQRDBIAMIndexes_PinnedStoreRefusesIndexRegistration(t *testing.T) {
	store := startRealQRDBStore(t)
	_, err := NewQRDBInvitationDAO(store)
	if !iamIndexesUnsupported(err) {
		t.Fatalf("NewQRDBInvitationDAO on the embedded store: err = %v, want %q; the store registers indexes now, remove the #2413 skips", err, iamNoIndexServicer)
	}
	_, err = NewQRDBGenericDAO(store, entityTypeUser, func() *entities.User { return &entities.User{} })
	if !iamIndexesUnsupported(err) {
		t.Fatalf("User DAO on the embedded store: err = %v, want %q", err, iamNoIndexServicer)
	}
}

func iamTaggedDAO[E entities.KeyValueEntity](t *testing.T, store quicbaassdk.QRDBKVStore, entityType string, newEntity func() E) *QRDBGenericDAO[E] {
	t.Helper()
	dao, err := NewQRDBGenericDAO(store, entityType, newEntity)
	if iamIndexesUnsupported(err) {
		t.Skipf("blocked (#2413): the embedded store cannot register qrdb indexes: %v", err)
	}
	if err != nil {
		t.Fatalf("%s dao: %v", entityType, err)
	}
	return dao
}

func iamInvitation(id uint64, tenantID, token, email string, status entities.InvitationStatus, expires time.Time) *entities.Invitation {
	return &entities.Invitation{
		ID:        id,
		Token:     token,
		TenantID:  tenantID,
		Email:     email,
		Role:      "user",
		Status:    status,
		ExpiresAt: expires,
	}
}

func iamSave(t *testing.T, dao *QRDBInvitationDAO, invitations ...*entities.Invitation) {
	t.Helper()
	for _, inv := range invitations {
		if err := dao.Save(context.Background(), inv); err != nil {
			t.Fatalf("save invitation %d: %v", inv.ID, err)
		}
	}
}

func iamIDs(invitations []*entities.Invitation) []uint64 {
	ids := make([]uint64, 0, len(invitations))
	for _, inv := range invitations {
		ids = append(ids, inv.ID)
	}
	return ids
}

func iamEqualIDs(t *testing.T, what string, got []*entities.Invitation, want ...uint64) {
	t.Helper()
	ids := iamIDs(got)
	if len(ids) != len(want) {
		t.Fatalf("%s: got ids %v, want %v", what, ids, want)
	}
	for i := range want {
		if ids[i] != want[i] {
			t.Fatalf("%s: got ids %v, want %v", what, ids, want)
		}
	}
}

// A row written at the facade key before the DAO is built is found through
// the Token and Email indexes: building the DAO indexes existing rows.
func TestQRDBInvitationDAO_IndexesRowsWrittenBeforeTheDAO(t *testing.T) {
	store := startRealQRDBStore(t)
	inv := iamInvitation(7, "tenant-a", "tok-before", "Before@Example.com", entities.InvitationStatusPending, time.Now().UTC().Add(time.Hour))
	data, err := json.Marshal(inv)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	mustPut(t, store, entityTypeInvitation+"/"+strconv.FormatUint(inv.ID, 10), string(data))

	dao := iamInvitationDAO(t, store)
	ctx := context.Background()
	got, err := dao.GetByToken(ctx, "tok-before")
	if err != nil {
		t.Fatalf("GetByToken of a row written before the DAO: %v", err)
	}
	if got.ID != 7 {
		t.Fatalf("GetByToken id = %d, want 7", got.ID)
	}
	got, err = dao.GetByEmail(ctx, "Before@Example.com")
	if err != nil {
		t.Fatalf("GetByEmail of a row written before the DAO: %v", err)
	}
	if got.ID != 7 {
		t.Fatalf("GetByEmail id = %d, want 7", got.ID)
	}
}

func TestQRDBInvitationDAO_NotFoundIsErrNotFoundByIndex(t *testing.T) {
	dao := iamInvitationDAO(t, startRealQRDBStore(t))
	ctx := context.Background()
	for field, lookup := range map[string]func(context.Context, string) (*entities.Invitation, error){
		"Token": dao.GetByToken,
		"Email": dao.GetByEmail,
	} {
		_, err := lookup(ctx, "missing")
		var nf ErrNotFoundByIndex
		if !errors.As(err, &nf) {
			t.Fatalf("%s lookup of a missing value: err = %v, want ErrNotFoundByIndex", field, err)
		}
		if nf.EntityType != entityTypeInvitation || nf.IndexField != field || nf.Value != "missing" {
			t.Fatalf("%s lookup: not-found = %+v", field, nf)
		}
	}
}

func TestQRDBInvitationDAO_GetByEmailIgnoresCase(t *testing.T) {
	dao := iamInvitationDAO(t, startRealQRDBStore(t))
	iamSave(t, dao, iamInvitation(1, "tenant-a", "tok-1", "Alice@Example.COM", entities.InvitationStatusPending, time.Now().Add(time.Hour)))
	got, err := dao.GetByEmail(context.Background(), "alice@example.com")
	if err != nil {
		t.Fatalf("GetByEmail lower case: %v", err)
	}
	if got.ID != 1 || got.Email != "Alice@Example.COM" {
		t.Fatalf("GetByEmail = id %d email %q", got.ID, got.Email)
	}
}

func TestQRDBInvitationDAO_TenantLookupsStayInTheTenant(t *testing.T) {
	dao := iamInvitationDAO(t, startRealQRDBStore(t))
	exp := time.Now().Add(time.Hour)
	iamSave(t, dao,
		iamInvitation(3, "tenant-a", "tok-a3", "a3@example.com", entities.InvitationStatusAccepted, exp),
		iamInvitation(1, "tenant-a", "tok-a1", "a1@example.com", entities.InvitationStatusPending, exp),
		iamInvitation(2, "tenant-b", "tok-b2", "b2@example.com", entities.InvitationStatusPending, exp),
		iamInvitation(4, "tenant-a", "tok-a4", "a4@example.com", entities.InvitationStatusPending, exp),
		iamInvitation(5, "tenant-b", "tok-b5", "b5@example.com", entities.InvitationStatusAccepted, exp),
	)
	ctx := context.Background()
	all, err := dao.GetByTenant(ctx, "tenant-a")
	if err != nil {
		t.Fatalf("GetByTenant: %v", err)
	}
	iamEqualIDs(t, "GetByTenant(tenant-a)", all, 1, 3, 4)
	pending, err := dao.GetPendingByTenant(ctx, "tenant-a")
	if err != nil {
		t.Fatalf("GetPendingByTenant: %v", err)
	}
	iamEqualIDs(t, "GetPendingByTenant(tenant-a)", pending, 1, 4)
	none, err := dao.GetByTenant(ctx, "tenant-c")
	if err != nil {
		t.Fatalf("GetByTenant(tenant-c): %v", err)
	}
	iamEqualIDs(t, "GetByTenant(tenant-c)", none)
}

func TestQRDBInvitationDAO_DuplicateTokenIsRefused(t *testing.T) {
	dao := iamInvitationDAO(t, startRealQRDBStore(t))
	exp := time.Now().Add(time.Hour)
	iamSave(t, dao, iamInvitation(1, "tenant-a", "tok-dup", "one@example.com", entities.InvitationStatusPending, exp))
	err := dao.Save(context.Background(), iamInvitation(2, "tenant-b", "tok-dup", "two@example.com", entities.InvitationStatusPending, exp))
	if err == nil {
		t.Fatal("a second invitation with the same Token was saved")
	}
	got, err := dao.GetByToken(context.Background(), "tok-dup")
	if err != nil {
		t.Fatalf("GetByToken after the refused save: %v", err)
	}
	if got.ID != 1 {
		t.Fatalf("GetByToken id = %d, want 1", got.ID)
	}
}

func TestQRDBInvitationDAO_ExpiredBeforeReturnsOnlyExpiredRows(t *testing.T) {
	dao := iamInvitationDAO(t, startRealQRDBStore(t))
	now := time.Date(2026, 12, 5, 10, 30, 15, 500_000_000, time.UTC)
	iamSave(t, dao,
		iamInvitation(1, "tenant-a", "tok-1", "1@example.com", entities.InvitationStatusPending, now.Add(-48*time.Hour)),
		iamInvitation(2, "tenant-a", "tok-2", "2@example.com", entities.InvitationStatusPending, now.Add(time.Hour)),
		// Same second as now, earlier fraction: expired.
		iamInvitation(3, "tenant-b", "tok-3", "3@example.com", entities.InvitationStatusPending, now.Add(-250*time.Millisecond)),
		// Same second as now, later fraction: not expired.
		iamInvitation(4, "tenant-b", "tok-4", "4@example.com", entities.InvitationStatusPending, now.Add(250*time.Millisecond)),
		// Whole second just before now, in another zone: stored as UTC.
		iamInvitation(5, "tenant-b", "tok-5", "5@example.com", entities.InvitationStatusPending, now.Truncate(time.Second).In(time.FixedZone("x", 5*3600))),
		iamInvitation(6, "tenant-a", "tok-6", "6@example.com", entities.InvitationStatusPending, now.Add(400*24*time.Hour)),
	)
	got, err := dao.ExpiredBefore(context.Background(), now)
	if err != nil {
		t.Fatalf("ExpiredBefore: %v", err)
	}
	iamEqualIDs(t, "ExpiredBefore(now)", got, 1, 3, 5)
}

// User and Registration Email indexes are unique and fold case.
func TestQRDBIAMEntities_EmailIsUniqueIgnoringCase(t *testing.T) {
	store := startRealQRDBStore(t)
	ctx := context.Background()

	users := iamTaggedDAO(t, store, entityTypeUser, func() *entities.User { return &entities.User{} })
	if err := users.Save(ctx, &entities.User{ID: 1, TenantID: "tenant-a", Email: "Bob@Example.com"}); err != nil {
		t.Fatalf("save user 1: %v", err)
	}
	if err := users.Save(ctx, &entities.User{ID: 2, TenantID: "tenant-b", Email: "bob@example.COM"}); err == nil {
		t.Fatal("a second user with the same Email in another case was saved")
	}

	regs := iamTaggedDAO(t, store, entityTypeRegistration, func() *entities.Registration { return &entities.Registration{} })
	if err := regs.Save(ctx, &entities.Registration{ID: 1, Email: "Carol@Example.com"}); err != nil {
		t.Fatalf("save registration 1: %v", err)
	}
	if err := regs.Save(ctx, &entities.Registration{ID: 2, Email: "CAROL@example.com"}); err == nil {
		t.Fatal("a second registration with the same Email in another case was saved")
	}
}
