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

package bmc

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/memguard"
)

// listOnlyUserManager is a ManagedUserManager whose ListUsers returns a fixed
// list; every write is recorded and succeeds.
type listOnlyUserManager struct {
	users  []User
	writes []string
}

func (f *listOnlyUserManager) ListUsers(context.Context) ([]User, error) {
	return f.users, nil
}

func (f *listOnlyUserManager) CreateUser(_ context.Context, u User, _ *memguard.MemoryEnclave) error {
	f.writes = append(f.writes, "create")
	return nil
}

func (f *listOnlyUserManager) SetUserEnabled(context.Context, uint8, bool) error {
	f.writes = append(f.writes, "enable")
	return nil
}

func (f *listOnlyUserManager) SetUserPassword(context.Context, uint8, *memguard.MemoryEnclave) error {
	f.writes = append(f.writes, "password")
	return nil
}

func (f *listOnlyUserManager) SetUserPrivilege(context.Context, uint8, uint8, Privilege) error {
	f.writes = append(f.writes, "privilege")
	return nil
}

func (f *listOnlyUserManager) DeleteUser(context.Context, uint8) error {
	f.writes = append(f.writes, "delete")
	return nil
}

func (f *listOnlyUserManager) MaxUsers(context.Context) (uint8, error) { return 16, nil }

func (f *listOnlyUserManager) Close() error { return nil }

func wantSlotRefusal(t *testing.T, err error, slot uint8) {
	t.Helper()
	var ic ErrInvalidConfig
	if !errors.As(err, &ic) || ic.Field != "slot" {
		t.Errorf("slot %d: err = %v, want ErrInvalidConfig on slot", slot, err)
	}
}

// TestRefuseLoginAccount_AnonymousProfile: a profile that logs in as the
// null (anonymous) user must not write slot 1, which ListUsers hides because
// its name is empty, nor any other slot no listed user holds.
func TestRefuseLoginAccount_AnonymousProfile(t *testing.T) {
	ctx := context.Background()
	mgr := &listOnlyUserManager{users: []User{
		{Slot: 2, Username: "admin"},
		{Slot: 3, Username: "op"},
	}}
	cfg := &Config{Username: ""}
	wantSlotRefusal(t, refuseLoginAccount(ctx, mgr, cfg, ipmiAnonymousUserSlot, "r"), ipmiAnonymousUserSlot)
	wantSlotRefusal(t, refuseLoginAccount(ctx, mgr, cfg, 7, "r"), 7)
	if err := refuseLoginAccount(ctx, mgr, cfg, 3, "r"); err != nil {
		t.Errorf("slot 3 (named op): err = %v, want nil", err)
	}

	// Slot 1 stays refused for an anonymous profile even if a BMC lists it.
	listed := &listOnlyUserManager{users: []User{{Slot: ipmiAnonymousUserSlot, Username: "x"}}}
	wantSlotRefusal(t, refuseLoginAccount(ctx, listed, cfg, ipmiAnonymousUserSlot, "r"), ipmiAnonymousUserSlot)
	if len(mgr.writes)+len(listed.writes) != 0 {
		t.Errorf("the guard wrote: %v %v", mgr.writes, listed.writes)
	}
}

// TestRefuseLoginAccount_NamedProfile: a named profile refuses only the slot
// that holds its username.
func TestRefuseLoginAccount_NamedProfile(t *testing.T) {
	ctx := context.Background()
	mgr := &listOnlyUserManager{users: []User{
		{Slot: 2, Username: "admin"},
		{Slot: 3, Username: "op"},
	}}
	cfg := &Config{Username: "admin"}
	wantSlotRefusal(t, refuseLoginAccount(ctx, mgr, cfg, 2, "r"), 2)
	for _, slot := range []uint8{1, 3} {
		if err := refuseLoginAccount(ctx, mgr, cfg, slot, "r"); err != nil {
			t.Errorf("slot %d: err = %v, want nil", slot, err)
		}
	}
}

// An IPMI toggle on a slot IPMI cannot name is refused before any session is
// opened: the BMC here (TEST-NET-1) is unreachable, so a toggle that dialled
// first would fail with a connection error after its deadline instead.
func TestService_SetUserEnabled_IPMISlotCheckedBeforeSession(t *testing.T) {
	cfg := &Config{Address: "192.0.2.1", Port: 623, Username: "admin", Password: "secret"}
	svc := newServiceWith(t, &MockClientFactory{}, &mockProfileStore{configs: map[uint64]*Config{1: cfg}})
	for _, slot := range []uint8{0, 64} {
		for _, enabled := range []bool{true, false} {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			start := time.Now()
			err := svc.SetUserEnabled(ctx, 1, slot, enabled)
			cancel()
			wantSlotRefusal(t, err, slot)
			if d := time.Since(start); d > time.Second {
				t.Errorf("slot %d enabled=%v: refusal took %v, want no BMC contact", slot, enabled, d)
			}
		}
	}
}
