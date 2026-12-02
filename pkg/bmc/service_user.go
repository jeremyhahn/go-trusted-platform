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

	"github.com/jeremyhahn/go-trusted-platform/pkg/memguard"
)

// userManagerFor builds a ManagedUserManager for the given profile by
// opening a fresh IPMI 2.0 RMCP+ session against the BMC. Callers MUST
// Close the returned manager when finished to release the session.
func (s *Service) userManagerFor(ctx context.Context, profileID uint64) (ManagedUserManager, *Config, error) {
	if s.profiles == nil {
		return nil, nil, ErrProfileNotFound{ProfileID: profileID}
	}
	cfg, err := s.profiles.Get(ctx, profileID)
	if err != nil {
		return nil, nil, ErrProfileNotFound{ProfileID: profileID}
	}
	mgr, err := NewUserManager(ctx, cfg, s.logger)
	if err != nil {
		return nil, nil, err
	}
	return mgr, cfg, nil
}

// refuseConnectionAccount returns ErrConnectionAccount when the user in slot
// is the account the profile itself connects with: changing its password or
// deleting it would leave the stored profile credential unable to
// authenticate, so every later request on the profile would fail. A
// profile with an empty Username connects through the anonymous account,
// which ListUsers omits, so for such a profile every slot ListUsers does not
// list as a named user is refused as possibly being that account.
func refuseConnectionAccount(ctx context.Context, mgr ManagedUserManager, cfg *Config, profileID uint64, slot uint8) error {
	users, err := mgr.ListUsers(ctx)
	if err != nil {
		return err
	}
	if cfg.Username == "" {
		for _, u := range users {
			if u.Slot == slot {
				return nil
			}
		}
		return ErrConnectionAccount{ProfileID: profileID, Slot: slot}
	}
	for _, u := range users {
		if u.Slot == slot && u.Username == cfg.Username {
			return ErrConnectionAccount{ProfileID: profileID, Slot: slot}
		}
	}
	return nil
}

// ListUsers returns the populated BMC user slots for the given profile.
func (s *Service) ListUsers(ctx context.Context, profileID uint64) ([]User, error) {
	mgr, _, err := s.userManagerFor(ctx, profileID)
	if err != nil {
		return nil, err
	}
	defer mgr.Close()
	return mgr.ListUsers(ctx)
}

// CreateUser creates a new BMC user in the slot specified by user.Slot.
// The plaintext password is wrapped in a *memguard.MemoryEnclave for the
// duration of the call; callers should pass an empty string for
// name-only entries. Most BMCs reject empty-password users.
//
// A slot that already holds a user is refused with ErrSlotOccupied: the
// IPMI create overwrites whatever is in the slot. The occupancy check and
// the create run under the profile's user lock, so two concurrent creates
// on one free slot cannot both succeed.
//
// A profile with an empty Username connects through the IPMI null-name
// (anonymous) user, which is always user ID 1 and which ListUsers omits, so
// the occupancy check cannot see it: CreateUser refuses slot 1 on such a
// profile with ErrConnectionAccount, since overwriting it would lock the
// profile out (#2145).
func (s *Service) CreateUser(ctx context.Context, profileID uint64, user User, password string) (uint8, error) {
	mu := s.userLock(profileID)
	mu.Lock()
	defer mu.Unlock()

	mgr, cfg, err := s.userManagerFor(ctx, profileID)
	if err != nil {
		return 0, err
	}
	defer mgr.Close()

	if cfg.Username == "" && user.Slot == 1 {
		return 0, ErrConnectionAccount{ProfileID: profileID, Slot: user.Slot}
	}

	// Slot 0 leaves the choice to the BMC: there is no slot to check.
	if user.Slot != 0 {
		users, err := mgr.ListUsers(ctx)
		if err != nil {
			return 0, err
		}
		for _, u := range users {
			if u.Slot == user.Slot && u.Username != "" {
				return 0, ErrSlotOccupied{ProfileID: profileID, Slot: user.Slot}
			}
		}
	}

	pwSecret := memguard.NewMemoryEnclaveFromString(password)
	defer pwSecret.Destroy()

	return mgr.CreateUser(ctx, user, pwSecret)
}

// DeleteUser removes the BMC user at the given slot.
func (s *Service) DeleteUser(ctx context.Context, profileID uint64, slot uint8) error {
	mgr, cfg, err := s.userManagerFor(ctx, profileID)
	if err != nil {
		return err
	}
	defer mgr.Close()
	if err := refuseConnectionAccount(ctx, mgr, cfg, profileID, slot); err != nil {
		return err
	}
	return mgr.DeleteUser(ctx, slot)
}

// SetUserPassword updates the password for the BMC user at the given slot.
func (s *Service) SetUserPassword(ctx context.Context, profileID uint64, slot uint8, password string) error {
	mgr, cfg, err := s.userManagerFor(ctx, profileID)
	if err != nil {
		return err
	}
	defer mgr.Close()
	if err := refuseConnectionAccount(ctx, mgr, cfg, profileID, slot); err != nil {
		return err
	}

	pwSecret := memguard.NewMemoryEnclaveFromString(password)
	defer pwSecret.Destroy()

	return mgr.SetUserPassword(ctx, slot, pwSecret)
}

// SetUserPrivilege updates the channel privilege for the BMC user at the
// given slot. The channel argument selects the IPMI logical channel;
// pass 0 to use the package default LAN channel.
//
// On the profile's connection account any privilege other than
// administrator is refused with ErrConnectionAccount: no-access disables
// the account's IPMI login, and a lower privilege leaves the profile
// unable to manage its own BMC.
func (s *Service) SetUserPrivilege(ctx context.Context, profileID uint64, slot, channel uint8, privilege Privilege) error {
	mgr, cfg, err := s.userManagerFor(ctx, profileID)
	if err != nil {
		return err
	}
	defer mgr.Close()
	if privilege != PrivilegeAdministrator {
		if err := refuseConnectionAccount(ctx, mgr, cfg, profileID, slot); err != nil {
			return err
		}
	}
	return mgr.SetUserPrivilege(ctx, slot, channel, privilege)
}

// SetUserEnabled enables or disables a user slot on the profile's BMC without
// touching its password, privilege or channel access (#2489). Disabling the
// profile's own connection account is refused, as SetUserPrivilege refuses a
// non-admin privilege on it: the daemon would lock itself out.
func (s *Service) SetUserEnabled(ctx context.Context, profileID uint64, slot uint8, enabled bool) error {
	mgr, cfg, err := s.userManagerFor(ctx, profileID)
	if err != nil {
		return err
	}
	defer mgr.Close()
	if !enabled {
		if err := refuseConnectionAccount(ctx, mgr, cfg, profileID, slot); err != nil {
			return err
		}
	}
	return mgr.SetUserEnabled(ctx, slot, enabled)
}
