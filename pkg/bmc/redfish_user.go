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
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/jeremyhahn/go-trusted-platform/pkg/memguard"
)

// Redfish AccountService paths.
const (
	redfishAccountServicePath = "/redfish/v1/AccountService"
	redfishAccountsCollection = "/redfish/v1/AccountService/Accounts"

	// redfishMaxAccountBody bounds one ManagerAccount read.
	redfishMaxAccountBody = 1 << 20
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
	t.httpClient.CheckRedirect = refuseRedirect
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

// CreateUser POSTs a new account to the Accounts collection.
//
// Some BMCs require all four fields (UserName, Password, RoleId,
// Enabled) on creation; we always send them.
func (m *redfishUserManager) CreateUser(ctx context.Context, u User, password *memguard.MemoryEnclave) error {
	if err := validateUsername(u.Username); err != nil {
		return err
	}
	if password == nil || password.Size() == 0 {
		return ErrInvalidConfig{Field: "password", Reason: "password is required"}
	}
	if !u.Privilege.IsValid() {
		return ErrInvalidConfig{Field: "privilege", Reason: "unrecognized privilege level"}
	}
	role, ok := privilegeToRole[u.Privilege]
	if !ok {
		role = "ReadOnly"
	}
	enabled := u.Enabled && u.Privilege != PrivilegeNoAccess

	return password.Open(func(pw []byte) error {
		body := struct {
			UserName string `json:"UserName"`
			Password string `json:"Password"`
			RoleID   string `json:"RoleId"`
			Enabled  bool   `json:"Enabled"`
		}{
			UserName: u.Username,
			Password: string(pw),
			RoleID:   role,
			Enabled:  enabled,
		}
		_, err := m.transport.doJSON(ctx, "POST", redfishAccountsCollection, body, nil)
		return err
	})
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
		return m.patchAccount(ctx, path, body, "")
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
	return m.patchAccount(ctx, accountPath(slot), body, "")
}

// SetUserEnabled PATCHes only the account's Enabled field (#2489). It reads
// the account first and writes on the version it read: the PATCH carries
// that read's ETag as If-Match, so a rename or replacement in between fails
// with 412 (ErrRedfishAccountChanged) and nothing is written. A disable is
// sent only when the read positively identifies the account as a named user
// other than the manager's own login (ErrConnectionAccount otherwise), and
// only with an ETag to make it conditional (ErrRedfishUnconditional).
func (m *redfishUserManager) SetUserEnabled(ctx context.Context, slot uint8, enabled bool) error {
	if slot == 0 {
		return ErrRedfishInvalidSlot{Slot: slot}
	}
	path := accountPath(slot)
	acc, etag, err := m.readAccount(ctx, path)
	if err != nil {
		return err
	}
	if acc.ODataID != "" && strings.TrimSuffix(acc.ODataID, "/") != path {
		return ErrRedfishAccountChanged{Path: path, Reason: fmt.Sprintf("the service answered with account %q", acc.ODataID)}
	}
	if !enabled {
		if acc.Username == "" || acc.Username == m.transport.username {
			return ErrConnectionAccount{Slot: slot}
		}
		if etag == "" {
			return ErrRedfishUnconditional{Path: path}
		}
	}
	// The read above may have spent the caller's deadline: a request that
	// has ended changes nothing.
	if err := ctx.Err(); err != nil {
		return err
	}
	return m.patchAccount(ctx, path, redfishAccountPatch{Enabled: &enabled}, etag)
}

// readAccount GETs one ManagerAccount and returns it with its ETag ("" when
// the service sends none). Only 200 with a JSON body is an account.
func (m *redfishUserManager) readAccount(ctx context.Context, path string) (redfishAccount, string, error) {
	var acc redfishAccount
	resp, err := m.transport.doRequest(ctx, "GET", path, nil)
	if err != nil {
		return acc, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return acc, "", parseRedfishError(resp, "GET", path)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, redfishMaxAccountBody)).Decode(&acc); err != nil {
		return acc, "", ErrRedfishRequest{Method: "GET", Path: path, Cause: err}
	}
	return acc, resp.Header.Get("ETag"), nil
}

// patchAccount sends an account PATCH, conditional on etag when it is set.
// Only a 2xx other than 202 is success: 202 Accepted means the change is a
// task that has not taken effect (ErrRedfishPending), 412 means the account
// changed since it was read (ErrRedfishAccountChanged), and a redirect is
// never followed (refuseRedirect) but reported with its own status.
func (m *redfishUserManager) patchAccount(ctx context.Context, path string, body redfishAccountPatch, etag string) error {
	var header http.Header
	if etag != "" {
		header = http.Header{"If-Match": []string{etag}}
	}
	resp, err := m.transport.doRequestHeader(ctx, "PATCH", path, body, header)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusAccepted:
		return ErrRedfishPending{Method: "PATCH", Path: path, TaskMonitor: resp.Header.Get("Location")}
	case resp.StatusCode == http.StatusPreconditionFailed:
		return ErrRedfishAccountChanged{Path: path, Reason: "it changed after it was read (412); nothing was written"}
	case resp.StatusCode/100 == 2:
		return nil
	}
	return parseRedfishError(resp, "PATCH", path)
}

// refuseRedirect is the user manager's CheckRedirect: an account request is
// answered by the URI it was sent to. A 3xx is returned as the response
// (and so reported as a failed request), never followed, so a PATCH cannot
// end as a successful GET elsewhere and no account or password body is
// forwarded beyond the account URI.
func refuseRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

// DeleteUser issues a DELETE on the account resource. BMCs that don't
// support DELETE on ManagerAccount fall through to the Redfish
// "MethodNotAllowed" error, which surfaces as ErrRedfishRequest.
func (m *redfishUserManager) DeleteUser(ctx context.Context, slot uint8) error {
	resp, err := m.transport.doRequest(ctx, "DELETE", accountPath(slot), nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 == 2 {
		return nil
	}
	return parseRedfishError(resp, "DELETE", accountPath(slot))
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
