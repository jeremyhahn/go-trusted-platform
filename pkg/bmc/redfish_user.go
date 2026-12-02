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
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/memguard"
)

// Redfish AccountService paths.
const (
	redfishAccountServicePath = "/redfish/v1/AccountService"
	redfishAccountsCollection = "/redfish/v1/AccountService/Accounts"
)

// privilegeToRole maps platform Privilege values to standard Redfish
// RoleId strings. PrivilegeNoAccess has no role; the account is
// disabled instead by setting Enabled = false.
var privilegeToRole = map[Privilege]string{
	PrivilegeAdministrator: "Administrator",
	PrivilegeOperator:      "Operator",
	PrivilegeUser:          "ReadOnly",
	PrivilegeCallback:      "ReadOnly",
	PrivilegeNoAccess:      "ReadOnly",
}

// roleToPrivilege is the inverse of privilegeToRole. Custom roles
// resolve to PrivilegeUser as a safe default.
var roleToPrivilege = map[string]Privilege{
	"Administrator": PrivilegeAdministrator,
	"Operator":      PrivilegeOperator,
	"ReadOnly":      PrivilegeUser,
}

// redfishAccountsList is the response shape for the Accounts collection.
type redfishAccountsList struct {
	Members []redfishRef `json:"Members"`
}

// redfishAccount is the relevant subset of a ManagerAccount resource.
type redfishAccount struct {
	ODataID  string `json:"@odata.id,omitempty"`
	ID       string `json:"Id,omitempty"`
	Username string `json:"UserName,omitempty"`
	RoleID   string `json:"RoleId,omitempty"`
	Enabled  bool   `json:"Enabled"`
}

// redfishAccountPatch is the body sent to PATCH a ManagerAccount. Fields
// are pointers so omitempty correctly excludes unmodified attributes.
type redfishAccountPatch struct {
	UserName *string `json:"UserName,omitempty"`
	Password *string `json:"Password,omitempty"`
	RoleID   *string `json:"RoleId,omitempty"`
	Enabled  *bool   `json:"Enabled,omitempty"`
}

// redfishUserManager implements UserManager via the Redfish 1.6+
// AccountService. Requires a BMC firmware that fully implements
// /redfish/v1/AccountService/Accounts (X11+, iDRAC9+, iLO5+).
type redfishUserManager struct {
	transport *redfishTransport
	logger    *slog.Logger
}

// Compile-time interface check.
var _ UserManager = (*redfishUserManager)(nil)
var _ ManagedUserManager = (*redfishUserManager)(nil)

// NewRedfishUserManager builds a UserManager backed by the Redfish
// AccountService. The returned manager owns its HTTP transport and
// the auth credentials; callers must Close it when finished.
func NewRedfishUserManager(cfg *Config, logger *slog.Logger) (ManagedUserManager, error) {
	t, err := newRedfishTransport(context.Background(), cfg, logger)
	if err != nil {
		return nil, err
	}
	return &redfishUserManager{transport: t, logger: logger}, nil
}

// Close releases the manager's transport and credentials.
func (m *redfishUserManager) Close() error {
	return m.transport.Close()
}

// MaxUsers reports the BMC's account limit.
//
// Redfish AccountService exposes this as MaxPasswordLength /
// AccountLockout… etc., but the canonical "max accounts" value is the
// length of the Accounts collection times some configurable multiplier.
// For practical purposes we return the current number of populated
// member slots, which matches IPMI semantics.
func (m *redfishUserManager) MaxUsers(ctx context.Context) (uint8, error) {
	var list redfishAccountsList
	if _, err := m.transport.doJSON(ctx, "GET", redfishAccountsCollection, nil, &list); err != nil {
		return 0, err
	}
	if len(list.Members) > 255 {
		return 255, nil
	}
	return uint8(len(list.Members)), nil
}

// ListUsers enumerates the AccountService Accounts collection.
func (m *redfishUserManager) ListUsers(ctx context.Context) ([]User, error) {
	var list redfishAccountsList
	if _, err := m.transport.doJSON(ctx, "GET", redfishAccountsCollection, nil, &list); err != nil {
		return nil, err
	}
	users := make([]User, 0, len(list.Members))
	for _, ref := range list.Members {
		var acc redfishAccount
		if _, err := m.transport.doJSON(ctx, "GET", ref.ODataID, nil, &acc); err != nil {
			return nil, err
		}
		if acc.Username == "" {
			continue
		}
		users = append(users, User{
			Slot:      slotFromAccountID(acc.ID),
			Username:  acc.Username,
			Enabled:   acc.Enabled,
			Privilege: privilegeFromRole(acc.RoleID),
		})
	}
	return users, nil
}

// CreateUser creates an account in slot u.Slot.
//
//   - u.Slot == 0: the BMC chooses the slot. POST the account (disabled),
//     find it at the URI the POST reports or, with none, in the account
//     list by user name, check the user name, then enable it in whatever
//     slot the BMC assigned. A failed check deletes the account as below.
//   - u.Slot names an existing account with an empty UserName (a fixed-slot
//     BMC's free account): PATCH that account with the new user.
//   - u.Slot names an account in use: ErrSlotOccupied.
//   - u.Slot answers 404: POST, then check the account the POST created at
//     the URI it reports (Location header, else the body's @odata.id; with
//     neither, the account list is searched by user name). If that check
//     fails, or the BMC put the account in another slot, the account is
//     deleted on a bounded cleanup context that ignores the request's
//     cancel, and the error (ErrRedfishSlotNotHonored for a wrong slot) is
//     returned, so a failed create leaves no account behind. The search by
//     user name also runs on that cleanup context, so a cancel after the
//     POST cannot skip it, and a user name not in the list is an error.
//
// Some BMCs require all four fields (UserName, Password, RoleId,
// Enabled) on creation; we always send them.
func (m *redfishUserManager) CreateUser(ctx context.Context, u User, password *memguard.MemoryEnclave) (uint8, error) {
	if err := validateUsername(u.Username); err != nil {
		return 0, err
	}
	if password == nil || password.Size() == 0 {
		return 0, ErrInvalidConfig{Field: "password", Reason: "password is required"}
	}
	if !u.Privilege.IsValid() {
		return 0, ErrInvalidConfig{Field: "privilege", Reason: "unrecognized privilege level"}
	}
	role, ok := privilegeToRole[u.Privilege]
	if !ok {
		role = "ReadOnly"
	}
	enabled := u.Enabled && u.Privilege != PrivilegeNoAccess
	// anySlot: the caller left the slot to the BMC, so whichever slot it
	// assigns is accepted.
	anySlot := u.Slot == 0

	if !anySlot {
		var acc redfishAccount
		status, err := m.transport.doJSON(ctx, "GET", accountPath(u.Slot), nil, &acc)
		switch {
		case err == nil && acc.Username == "":
			// A fixed-slot BMC's empty account: fill it in place.
			if err := password.Open(func(pw []byte) error {
				name, pass := u.Username, string(pw)
				body := redfishAccountPatch{UserName: &name, Password: &pass, RoleID: &role, Enabled: &enabled}
				_, err := m.transport.doJSON(ctx, "PATCH", accountPath(u.Slot), body, nil)
				return err
			}); err != nil {
				return 0, err
			}
			return u.Slot, nil
		case err == nil:
			return 0, ErrSlotOccupied{Slot: u.Slot}
		case status != http.StatusNotFound:
			return 0, err
		}
	}

	var resp *http.Response
	if err := password.Open(func(pw []byte) error {
		body := struct {
			UserName string `json:"UserName"`
			Password string `json:"Password"`
			RoleID   string `json:"RoleId"`
			Enabled  bool   `json:"Enabled"`
		}{
			UserName: u.Username,
			Password: string(pw),
			RoleID:   role,
			// Always created disabled: the account is enabled only after
			// the check below has found it in the slot asked for, so a
			// failed create never leaves an active account behind.
			Enabled: false,
		}
		r, err := m.transport.doRequest(ctx, "POST", redfishAccountsCollection, body)
		if err != nil {
			return err
		}
		resp = r
		return nil
	}); err != nil {
		return 0, err
	}
	created, err := postedAccountURI(resp)
	if err != nil {
		return 0, err
	}

	// From here on an account exists: any failed check removes it on a
	// context the request's cancel cannot stop, bounded by a timeout.
	cleanup := func(fn func(context.Context) error) error {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), redfishCleanupTimeout)
		defer cancel()
		return fn(cctx)
	}

	// enable turns on the verified account at p when the caller asked for
	// an enabled account; a failed PATCH removes the account.
	enable := func(p string) error {
		if !enabled {
			return nil
		}
		on := true
		_, perr := m.transport.doJSON(ctx, "PATCH", p, redfishAccountPatch{Enabled: &on}, nil)
		if perr == nil {
			return nil
		}
		failure := fmt.Errorf("bmc: enabling the created Redfish account %q: %w", u.Username, perr)
		if derr := cleanup(func(c context.Context) error { return m.deleteAccount(c, p) }); derr != nil {
			return fmt.Errorf("%w; removing %s: %v", failure, p, derr)
		}
		return failure
	}

	if created != "" {
		assigned := slotFromAccountID(path.Base(created))
		if anySlot && assigned == 0 {
			// The BMC chose an ID that is not a slot 1-255: an account
			// reported as slot 0 could never be managed by slot, so it is
			// removed before it is ever enabled.
			failure := ErrRedfishAccountIDUnrepresentable{ID: path.Base(created)}
			if derr := cleanup(func(c context.Context) error { return m.deleteAccount(c, created) }); derr != nil {
				return 0, fmt.Errorf("%w; removing %s: %v", failure, created, derr)
			}
			return 0, failure
		}
		if anySlot {
			// The BMC chose: take its slot as the one asked for.
			u.Slot = assigned
		}
		var acc redfishAccount
		_, gerr := m.transport.doJSON(ctx, "GET", created, nil, &acc)
		switch {
		case gerr == nil && acc.Username == u.Username && assigned == u.Slot:
			if err := enable(created); err != nil {
				return 0, err
			}
			return assigned, nil
		case gerr == nil && assigned == u.Slot:
			gerr = fmt.Errorf("bmc: created Redfish account %s holds user %q, want %q", created, acc.Username, u.Username)
		}
		derr := cleanup(func(c context.Context) error { return m.deleteAccount(c, created) })
		var failure error
		if assigned != u.Slot {
			failure = ErrRedfishSlotNotHonored{Requested: u.Slot, Assigned: assigned}
		} else {
			failure = fmt.Errorf("bmc: checking the created Redfish account %q: %w", u.Username, gerr)
		}
		if derr != nil {
			return 0, fmt.Errorf("%w; removing %s: %v", failure, created, derr)
		}
		return 0, failure
	}

	// The POST did not report the created URI: look the account up by name
	// and make sure it is the slot that was asked for.
	// Like the cleanup, the lookup runs on the bounded cancel-independent
	// context: a cancel after the POST must not leave the account unchecked.
	var users []User
	if lerr := cleanup(func(c context.Context) error {
		var e error
		users, e = m.ListUsers(c)
		return e
	}); lerr != nil {
		failure := fmt.Errorf("bmc: locating the created Redfish account %q: %w", u.Username, lerr)
		// One bounded reconciliation: list again and remove the account if
		// it shows up. The account was created disabled, so a failed
		// cleanup leaves only a disabled account behind.
		if cerr := cleanup(func(c context.Context) error {
			again, e := m.ListUsers(c)
			if e != nil {
				return e
			}
			for _, found := range again {
				if found.Username == u.Username {
					return m.DeleteUser(c, found.Slot)
				}
			}
			return nil
		}); cerr != nil {
			return 0, fmt.Errorf("%w; removing the disabled account: %v", failure, cerr)
		}
		return 0, failure
	}
	for _, found := range users {
		if found.Username != u.Username {
			continue
		}
		if anySlot && found.Slot == 0 {
			// The listed account ID is not a slot 1-255 and the POST gave
			// no URI to remove it by; it was created disabled and stays so.
			return 0, fmt.Errorf("bmc: the Redfish service assigned the created account %q an ID that is not a slot 1-255; a disabled account was left behind", u.Username)
		}
		if anySlot || found.Slot == u.Slot {
			if err := enable(accountPath(found.Slot)); err != nil {
				return 0, err
			}
			return found.Slot, nil
		}
		notHonored := ErrRedfishSlotNotHonored{Requested: u.Slot, Assigned: found.Slot}
		if derr := cleanup(func(c context.Context) error { return m.DeleteUser(c, found.Slot) }); derr != nil {
			return 0, fmt.Errorf("%w; removing account %d: %v", notHonored, found.Slot, derr)
		}
		return 0, notHonored
	}
	return 0, fmt.Errorf("bmc: the created Redfish account %q is not in the account list", u.Username)
}

// redfishCleanupTimeout bounds the DELETE that removes an account a failed
// create left behind.
const redfishCleanupTimeout = 30 * time.Second

// postedAccountURI reads the response to the account POST and closes its
// body. A non-2xx status is returned as the Redfish error. On success it
// returns the created account's path: the Location header (only the path of
// an absolute URL), else the body's @odata.id, else "".
func postedAccountURI(resp *http.Response) (string, error) {
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return "", parseRedfishError(resp, "POST", redfishAccountsCollection)
	}
	if loc := resp.Header.Get("Location"); loc != "" {
		if lu, err := url.Parse(loc); err == nil && lu.Path != "" {
			// A relative Location ("Accounts/3") is resolved against the
			// POST URL; the transport joins the path onto the origin, so
			// it must be absolute.
			if resp.Request != nil && resp.Request.URL != nil {
				lu = resp.Request.URL.ResolveReference(lu)
			}
			p := lu.Path
			if !strings.HasPrefix(p, "/") {
				p = "/" + p
			}
			return p, nil
		}
	}
	var acc redfishAccount
	if err := json.NewDecoder(resp.Body).Decode(&acc); err == nil {
		return acc.ODataID, nil
	}
	return "", nil
}

// SetUserPassword PATCHes the Password field of the given account slot.
func (m *redfishUserManager) SetUserPassword(ctx context.Context, slot uint8, password *memguard.MemoryEnclave) error {
	if password == nil || password.Size() == 0 {
		return ErrInvalidConfig{Field: "password", Reason: "password is required"}
	}
	path := accountPath(slot)
	return password.Open(func(pw []byte) error {
		s := string(pw)
		body := redfishAccountPatch{Password: &s}
		_, err := m.transport.doJSON(ctx, "PATCH", path, body, nil)
		return err
	})
}

// SetUserPrivilege PATCHes RoleId and Enabled. NoAccess disables the
// account (Enabled=false) and assigns ReadOnly as a safe minimal role.
func (m *redfishUserManager) SetUserPrivilege(ctx context.Context, slot, _ uint8, priv Privilege) error {
	if !priv.IsValid() {
		return ErrInvalidConfig{Field: "privilege", Reason: "unrecognized privilege level"}
	}
	role := privilegeToRole[priv]
	enabled := priv != PrivilegeNoAccess
	body := redfishAccountPatch{RoleID: &role, Enabled: &enabled}
	_, err := m.transport.doJSON(ctx, "PATCH", accountPath(slot), body, nil)
	return err
}

// SetUserEnabled PATCHes only the account's Enabled field; RoleId and
// Password are left as they were.
func (m *redfishUserManager) SetUserEnabled(ctx context.Context, slot uint8, enabled bool) error {
	if slot == 0 {
		return ErrRedfishInvalidSlot{Slot: slot}
	}
	body := redfishAccountPatch{Enabled: &enabled}
	_, err := m.transport.doJSON(ctx, "PATCH", accountPath(slot), body, nil)
	return err
}

// DeleteUser issues a DELETE on the account resource. BMCs that don't
// support DELETE on ManagerAccount fall through to the Redfish
// "MethodNotAllowed" error, which surfaces as ErrRedfishRequest.
func (m *redfishUserManager) DeleteUser(ctx context.Context, slot uint8) error {
	return m.deleteAccount(ctx, accountPath(slot))
}

// deleteAccount sends a DELETE for the account at path p.
func (m *redfishUserManager) deleteAccount(ctx context.Context, p string) error {
	resp, err := m.transport.doRequest(ctx, "DELETE", p, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 == 2 {
		return nil
	}
	return parseRedfishError(resp, "DELETE", p)
}

// accountPath formats the canonical ManagerAccount URI for the given slot.
func accountPath(slot uint8) string {
	return fmt.Sprintf("%s/%d", redfishAccountsCollection, slot)
}

// slotFromAccountID converts a Redfish account Id (typically "1", "2", ...)
// to a uint8 slot. Returns 0 if the Id is non-numeric — callers should
// treat slot == 0 as informational only.
func slotFromAccountID(id string) uint8 {
	id = strings.TrimSpace(id)
	if id == "" {
		return 0
	}
	n, err := strconv.ParseUint(id, 10, 8)
	if err != nil {
		return 0
	}
	return uint8(n)
}

// privilegeFromRole maps a Redfish RoleId to a Privilege; unknown roles
// resolve to PrivilegeUser as a conservative default.
func privilegeFromRole(role string) Privilege {
	if p, ok := roleToPrivilege[role]; ok {
		return p
	}
	return PrivilegeUser
}
