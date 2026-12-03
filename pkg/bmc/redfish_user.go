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
	"errors"
	"fmt"
	"io"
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
	Members  []redfishRef `json:"Members"`
	NextLink string       `json:"Members@odata.nextLink,omitempty"`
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
	accounts, err := m.listAccounts(ctx)
	if err != nil {
		return nil, err
	}
	users := make([]User, 0, len(accounts))
	for _, st := range accounts {
		acc := st.acc
		if acc.Username == "" {
			continue
		}
		id := acc.ID
		if id == "" {
			id = path.Base(st.path)
		}
		users = append(users, User{
			Slot:      slotFromAccountID(id),
			Username:  acc.Username,
			Enabled:   acc.Enabled,
			Privilege: privilegeFromRole(acc.RoleID),
		})
	}
	return users, nil
}

// CreateUser creates an account in slot u.Slot.
//
//   - u.Slot == 0: ErrInvalidConfig on the slot field, as on IPMI: the
//     account a Redfish POST lands in is not reported back to the caller,
//     so a create without a slot could not say which account it made.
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
	if u.Slot == 0 {
		return ErrInvalidConfig{Field: "slot", Reason: "a slot is required: the account the Redfish service picks is not reported back"}
	}

	slotPath := accountPath(u.Slot)
	st, status, err := m.getAccount(ctx, slotPath)
	switch {
	case err == nil && st.acc.Username != "":
		return ErrSlotOccupied{Slot: u.Slot}
	case err == nil && !st.hasUserName:
		return ErrRedfishRequest{Method: "GET", Path: slotPath, Cause: fmt.Errorf("the account has no UserName, so the slot cannot be shown to be empty")}
	case err == nil:
		// A fixed-slot BMC's empty account: fill it in place, conditional
		// on the version just read, so a create that filled the slot in
		// between is never overwritten.
		if st.etag == "" {
			return ErrRedfishRequest{Method: "PATCH", Path: slotPath, Cause: fmt.Errorf("the empty account has no ETag, so it cannot be filled without the risk of overwriting a concurrent create")}
		}
		return password.Open(func(pw []byte) error {
			name, pass := u.Username, string(pw)
			body := redfishAccountPatch{UserName: &name, Password: &pass, RoleID: &role, Enabled: &enabled}
			return m.writeAccount(ctx, "PATCH", slotPath, body, st.etag)
		})
	case status != http.StatusNotFound:
		return err
	}

	var created string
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
		resp, err := m.transport.doRequest(ctx, "POST", redfishAccountsCollection, body)
		if err != nil {
			return err
		}
		created, err = m.postedAccountURI(resp)
		return err
	}); err != nil {
		var ref ErrRedfishAccountRef
		if errors.As(err, &ref) {
			return fmt.Errorf("bmc: the created Redfish account %q is left disabled: %w", u.Username, err)
		}
		return err
	}

	// From here on an account exists, disabled. The checks run on a bounded
	// context the request's cancel cannot stop, so a cancel cannot leave the
	// account unchecked.
	if created != "" {
		var st redfishAccountState
		gerr := m.cleanup(ctx, func(c context.Context) error {
			var e error
			st, _, e = m.getAccount(c, created)
			return e
		})
		if gerr != nil {
			return fmt.Errorf("bmc: checking the created Redfish account %q at %s (left disabled; not removed, its identity is unverified): %w", u.Username, created, gerr)
		}
		if st.acc.Username != u.Username {
			// Someone else's account now: never removed or enabled.
			return ErrRedfishAccountChanged{Path: created, Reason: fmt.Sprintf("it holds user %q, not the created %q; it was left as it is", st.acc.Username, u.Username)}
		}
		return m.settleCreated(ctx, u, st, enabled)
	}

	// The POST did not report the created URI: look the account up by name
	// in every page of the collection, keeping its member URI.
	var accounts []redfishAccountState
	if lerr := m.cleanup(ctx, func(c context.Context) error {
		var e error
		accounts, e = m.listAccounts(c)
		return e
	}); lerr != nil {
		return fmt.Errorf("bmc: locating the created Redfish account %q (left disabled): %w", u.Username, lerr)
	}
	for _, found := range accounts {
		if found.acc.Username == u.Username {
			return m.settleCreated(ctx, u, found, enabled)
		}
	}
	return fmt.Errorf("bmc: the created Redfish account %q is not in the account list", u.Username)
}

// settleCreated finishes a create whose account st was verified to hold
// u.Username. In another slot than u.Slot it is removed (conditional on the
// version read) and ErrRedfishSlotNotHonored returned; in u.Slot it is
// enabled when the caller asked for an enabled account. A failed enable
// removes it, unless the account changed since the read or the enable is
// still running as a task.
func (m *redfishUserManager) settleCreated(ctx context.Context, u User, st redfishAccountState, enabled bool) error {
	id := st.acc.ID
	if id == "" {
		id = path.Base(st.path)
	}
	remove := func() error {
		return m.cleanup(ctx, func(c context.Context) error {
			return m.writeAccount(c, "DELETE", st.path, nil, st.etag)
		})
	}
	if assigned := slotFromAccountID(id); assigned != u.Slot {
		failure := ErrRedfishSlotNotHonored{Requested: u.Slot, Assigned: assigned}
		if derr := remove(); derr != nil {
			return fmt.Errorf("%w; removing %s: %v", failure, st.path, derr)
		}
		return failure
	}
	if !enabled {
		return nil
	}
	on := true
	perr := m.writeAccount(ctx, "PATCH", st.path, redfishAccountPatch{Enabled: &on}, st.etag)
	if perr == nil {
		return nil
	}
	failure := fmt.Errorf("bmc: enabling the created Redfish account %q: %w", u.Username, perr)
	var changed ErrRedfishAccountChanged
	var pending ErrRedfishPending
	if errors.As(perr, &changed) || errors.As(perr, &pending) {
		return failure
	}
	if derr := remove(); derr != nil {
		return fmt.Errorf("%w; removing %s: %v", failure, st.path, derr)
	}
	return failure
}

// cleanup runs fn on a context that ignores ctx's cancel, bounded by
// redfishCleanupTimeout.
func (m *redfishUserManager) cleanup(ctx context.Context, fn func(context.Context) error) error {
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), redfishCleanupTimeout)
	defer cancel()
	return fn(cctx)
}

// redfishAccountState is one account as read, with what a conditional write
// needs: its path, whether UserName was present, and its version.
type redfishAccountState struct {
	path        string
	acc         redfishAccount
	hasUserName bool
	etag        string
}

// redfishMaxAccountBody bounds an account or POST response body.
const redfishMaxAccountBody = 1 << 20

// redfishMaxAccountPages bounds how many collection pages are followed.
const redfishMaxAccountPages = 64

// getAccount reads the account at p. Only a 200 carrying a JSON object is a
// representation of the account: an empty body, another 2xx or a non-object
// is an error. hasUserName is true only for a UserName given as a string;
// etag is the ETag header, else the body's @odata.etag.
func (m *redfishUserManager) getAccount(ctx context.Context, p string) (redfishAccountState, int, error) {
	st := redfishAccountState{path: p}
	resp, err := m.transport.doRequest(ctx, "GET", p, nil)
	if err != nil {
		return st, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return st, resp.StatusCode, parseRedfishError(resp, "GET", p)
	}
	if resp.StatusCode != http.StatusOK {
		return st, resp.StatusCode, ErrRedfishRequest{Method: "GET", Path: p, Cause: fmt.Errorf("status %d carries no account representation", resp.StatusCode)}
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, redfishMaxAccountBody))
	if err != nil {
		return st, resp.StatusCode, ErrRedfishRequest{Method: "GET", Path: p, Cause: err}
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return st, resp.StatusCode, ErrRedfishRequest{Method: "GET", Path: p, Cause: fmt.Errorf("the response is not an account object")}
	}
	if err := json.Unmarshal(raw, &st.acc); err != nil {
		return st, resp.StatusCode, ErrRedfishRequest{Method: "GET", Path: p, Cause: err}
	}
	if name, ok := fields["UserName"]; ok {
		var s string
		st.hasUserName = json.Unmarshal(name, &s) == nil && string(name) != "null"
	}
	st.etag = resp.Header.Get("ETag")
	if st.etag == "" {
		if e, ok := fields["@odata.etag"]; ok {
			_ = json.Unmarshal(e, &st.etag)
		}
	}
	return st, resp.StatusCode, nil
}

// writeAccount sends an account PATCH or DELETE to p, with If-Match when
// etag is set. 202 Accepted is ErrRedfishPending (the change has not taken
// effect), 412 is ErrRedfishAccountChanged, any other non-2xx the Redfish
// error.
func (m *redfishUserManager) writeAccount(ctx context.Context, method, p string, body any, etag string) error {
	var header http.Header
	if etag != "" {
		header = http.Header{"If-Match": []string{etag}}
	}
	resp, err := m.transport.doRequestHeader(ctx, method, p, body, header)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusAccepted:
		return ErrRedfishPending{Method: method, Path: p, TaskMonitor: resp.Header.Get("Location")}
	case resp.StatusCode == http.StatusPreconditionFailed:
		return ErrRedfishAccountChanged{Path: p, Reason: "it changed after it was read (412 Precondition Failed)"}
	case resp.StatusCode/100 == 2:
		return nil
	}
	return parseRedfishError(resp, method, p)
}

// resolveRef resolves a reference the service returned against the Accounts
// collection URL on the transport's origin, and refuses one that changes the
// scheme, host or user info, or carries an escaped path or a fragment.
func (m *redfishUserManager) resolveRef(ref string) (*url.URL, error) {
	origin, err := url.Parse(m.transport.BaseURL())
	if err != nil {
		return nil, ErrRedfishAccountRef{Ref: ref, Reason: "the BMC base URL does not parse"}
	}
	if ref == "" {
		return nil, ErrRedfishAccountRef{Ref: ref, Reason: "it is empty"}
	}
	u, err := url.Parse(ref)
	if err != nil {
		return nil, ErrRedfishAccountRef{Ref: ref, Reason: "it does not parse as a URI reference"}
	}
	r := origin.ResolveReference(&url.URL{Path: redfishAccountsCollection}).ResolveReference(u)
	if r.Scheme != origin.Scheme || r.Host != origin.Host || r.User != nil {
		return nil, ErrRedfishAccountRef{Ref: ref, Reason: "it names another origin than the BMC's"}
	}
	if r.RawPath != "" || r.Fragment != "" || r.Opaque != "" {
		return nil, ErrRedfishAccountRef{Ref: ref, Reason: "it carries an escaped path, a fragment or an opaque part"}
	}
	return r, nil
}

// accountRef returns the path of ref when it is a direct member of the
// Accounts collection on the BMC's origin (Accounts/<id>, no query).
func (m *redfishUserManager) accountRef(ref string) (string, error) {
	r, err := m.resolveRef(ref)
	if err != nil {
		return "", err
	}
	id := path.Base(r.Path)
	if r.RawQuery != "" || r.Path != path.Clean(r.Path) || path.Dir(r.Path) != redfishAccountsCollection || id == "" || id == "." || id == ".." || id == "/" {
		return "", ErrRedfishAccountRef{Ref: ref, Reason: "it is not a direct member of " + redfishAccountsCollection}
	}
	return r.Path, nil
}

// pageRef returns the request URI of a collection next link: the Accounts
// collection itself on the BMC's origin, with its query.
func (m *redfishUserManager) pageRef(ref string) (string, error) {
	r, err := m.resolveRef(ref)
	if err != nil {
		return "", err
	}
	if r.Path != redfishAccountsCollection {
		return "", ErrRedfishAccountRef{Ref: ref, Reason: "it is not a page of " + redfishAccountsCollection}
	}
	return r.RequestURI(), nil
}

// listAccounts reads every account of the collection, following each
// Members@odata.nextLink, and fails when any page or member cannot be read
// or a reference is refused: a partial list is never returned.
func (m *redfishUserManager) listAccounts(ctx context.Context) ([]redfishAccountState, error) {
	var out []redfishAccountState
	seen := map[string]bool{}
	next := redfishAccountsCollection
	for page := 0; next != ""; page++ {
		if page == redfishMaxAccountPages || seen[next] {
			return nil, ErrRedfishRequest{Method: "GET", Path: next, Cause: fmt.Errorf("the account collection does not end after %d pages", page)}
		}
		seen[next] = true
		var list redfishAccountsList
		if _, err := m.transport.doJSON(ctx, "GET", next, nil, &list); err != nil {
			return nil, err
		}
		for _, ref := range list.Members {
			p, err := m.accountRef(ref.ODataID)
			if err != nil {
				return nil, err
			}
			st, _, err := m.getAccount(ctx, p)
			if err != nil {
				return nil, err
			}
			out = append(out, st)
		}
		next = ""
		if list.NextLink != "" {
			p, err := m.pageRef(list.NextLink)
			if err != nil {
				return nil, err
			}
			next = p
		}
	}
	return out, nil
}

// redfishCleanupTimeout bounds the DELETE that removes an account a failed
// create left behind.
const redfishCleanupTimeout = 30 * time.Second

// postedAccountURI reads the response to the account POST and closes its
// body. A non-2xx status is returned as the Redfish error. On success it
// returns the created account's path: the Location header (only the path of
// an absolute URL), else the body's @odata.id, else "".
// postedAccountURI reads the response to the account POST and closes its
// body. 202 Accepted is ErrRedfishPending (its Location is a task monitor,
// not the account); another non-2xx is the Redfish error. On success it
// returns the created account's path from the Location header, else the
// body's @odata.id, each checked by accountRef; with neither it returns "".
func (m *redfishUserManager) postedAccountURI(resp *http.Response) (string, error) {
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusAccepted {
		return "", ErrRedfishPending{Method: "POST", Path: redfishAccountsCollection, TaskMonitor: resp.Header.Get("Location")}
	}
	if resp.StatusCode/100 != 2 {
		return "", parseRedfishError(resp, "POST", redfishAccountsCollection)
	}
	if loc := resp.Header.Get("Location"); loc != "" {
		return m.accountRef(loc)
	}
	var acc redfishAccount
	if err := json.NewDecoder(io.LimitReader(resp.Body, redfishMaxAccountBody)).Decode(&acc); err == nil && acc.ODataID != "" {
		return m.accountRef(acc.ODataID)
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
	// writeAccount reports 202 Accepted as ErrRedfishPending: an account
	// whose disable is still a task can still authenticate.
	return m.writeAccount(ctx, "PATCH", accountPath(slot), redfishAccountPatch{Enabled: &enabled}, "")
}

// DeleteUser issues a DELETE on the account resource. BMCs that don't
// support DELETE on ManagerAccount fall through to the Redfish
// "MethodNotAllowed" error, which surfaces as ErrRedfishRequest.
func (m *redfishUserManager) DeleteUser(ctx context.Context, slot uint8) error {
	return m.deleteAccount(ctx, accountPath(slot))
}

// deleteAccount sends a DELETE for the account at path p.
func (m *redfishUserManager) deleteAccount(ctx context.Context, p string) error {
	return m.writeAccount(ctx, "DELETE", p, nil, "")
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
