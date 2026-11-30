package bmc

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"
)

// redfishUserProfiles is a one-profile ProfileStore for the service-level
// user tests that run over the Redfish fake BMC.
type redfishUserProfiles map[uint64]*Config

func (p redfishUserProfiles) Get(_ context.Context, id uint64) (*Config, error) {
	cfg, ok := p[id]
	if !ok {
		return nil, ErrProfileNotFound{ProfileID: id}
	}
	return cfg, nil
}

const redfishUserProfileID = 7

func newRedfishUserService(t *testing.T, cfg *Config) *Service {
	t.Helper()
	svc, err := NewService(ServiceParams{
		Factory:  NewIPMIClientFactory(nil),
		Profiles: redfishUserProfiles{redfishUserProfileID: cfg},
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return svc
}

func patchCount(f *fakeBMC) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, r := range f.requests {
		if r.method == http.MethodPatch {
			n++
		}
	}
	return n
}

func patchedPaths(f *fakeBMC) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var paths []string
	for _, r := range f.requests {
		if r.method == http.MethodPatch {
			paths = append(paths, r.path)
		}
	}
	return paths
}

func userTestCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestServiceRedfishUser_SetUserEnabledPatchesAccount(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	svc := newRedfishUserService(t, bmc.cfg())
	ctx := userTestCtx(t)

	if err := svc.SetUserEnabled(ctx, redfishUserProfileID, 1, false); err != nil {
		t.Fatalf("SetUserEnabled(false): %v", err)
	}
	if bmc.accounts[1].Enabled {
		t.Error("account 1 should be disabled")
	}
	if err := svc.SetUserEnabled(ctx, redfishUserProfileID, 1, true); err != nil {
		t.Fatalf("SetUserEnabled(true): %v", err)
	}
	if !bmc.accounts[1].Enabled {
		t.Error("account 1 should be enabled again")
	}
	paths := patchedPaths(bmc)
	if len(paths) != 2 {
		t.Fatalf("PATCH requests = %d (%v), want 2", len(paths), paths)
	}
	for _, p := range paths {
		if p != "/redfish/v1/AccountService/Accounts/1" {
			t.Errorf("PATCH path = %q, want Accounts/1", p)
		}
	}
}

func TestServiceRedfishUser_ListUsers(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	svc := newRedfishUserService(t, bmc.cfg())

	users, err := svc.ListUsers(userTestCtx(t), redfishUserProfileID)
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	if len(users) != 2 {
		t.Fatalf("ListUsers = %d users, want 2", len(users))
	}
}

func TestServiceRedfishUser_DisableConnectionAccountRefused(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	cfg := bmc.cfg()
	cfg.Username = "operator"
	svc := newRedfishUserService(t, cfg)

	err := svc.SetUserEnabled(userTestCtx(t), redfishUserProfileID, 2, false)
	var ca ErrConnectionAccount
	if !errors.As(err, &ca) {
		t.Fatalf("SetUserEnabled(slot 2, false) = %v, want ErrConnectionAccount", err)
	}
	if n := patchCount(bmc); n != 0 {
		t.Errorf("PATCH requests = %d, want 0", n)
	}
	if !bmc.accounts[2].Enabled {
		t.Error("connection account must stay enabled")
	}
}

func TestServiceRedfishUser_AnonymousProfileUnlistedSlotRefused(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	cfg := bmc.cfg()
	cfg.Username = ""
	svc := newRedfishUserService(t, cfg)

	err := svc.SetUserEnabled(userTestCtx(t), redfishUserProfileID, 5, false)
	var ca ErrConnectionAccount
	if !errors.As(err, &ca) {
		t.Fatalf("SetUserEnabled(slot 5, false) = %v, want ErrConnectionAccount", err)
	}
	if n := patchCount(bmc); n != 0 {
		t.Errorf("PATCH requests = %d, want 0", n)
	}
}

func TestServiceRedfishUser_DisableListFailureNoPatch(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	bmc.listFails = true
	svc := newRedfishUserService(t, bmc.cfg())

	err := svc.SetUserEnabled(userTestCtx(t), redfishUserProfileID, 1, false)
	if err == nil {
		t.Fatal("SetUserEnabled with a failing ListUsers should return an error")
	}
	var ca ErrConnectionAccount
	if errors.As(err, &ca) {
		t.Errorf("error = %v, want the ListUsers failure, not ErrConnectionAccount", err)
	}
	if n := patchCount(bmc); n != 0 {
		t.Errorf("PATCH requests = %d, want 0", n)
	}
	if !bmc.accounts[1].Enabled {
		t.Error("account 1 must stay enabled")
	}
}
