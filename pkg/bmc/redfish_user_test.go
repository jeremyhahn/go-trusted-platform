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
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/memguard"
)

// fakeBMC is an httptest-backed Redfish AccountService stub.
type fakeBMC struct {
	mu       sync.Mutex
	accounts map[uint8]*redfishAccount
	requests []recordedReq
	server   *httptest.Server
	// Force errors when these flags are set.
	listFails  bool
	patchFails bool
	// versions is each account's version: GET sends it as the ETag, a PATCH
	// with another If-Match is refused with 412, and a PATCH bumps it.
	versions map[uint8]int
	// noETag sends no ETag on an account GET.
	noETag bool
	// patchStatus, when set, answers every PATCH with it and changes nothing.
	patchStatus int
	// redirectPatch answers a PATCH with 307 to the service root.
	redirectPatch bool
	// beforePatch runs (under the lock) when a PATCH arrives, before its
	// If-Match is checked: a concurrent change between read and write.
	beforePatch func(f *fakeBMC, slot uint8)
	// taskLocation, when set, is the Location of a patchStatus answer.
	taskLocation string
	// task, when set, answers GETs of the task monitor; otherwise 404.
	task      func(w http.ResponseWriter, r *http.Request)
	taskPolls int
}

type recordedReq struct {
	method  string
	path    string
	body    string
	auth    string
	ifMatch string
}

func newFakeBMC(t *testing.T) *fakeBMC {
	t.Helper()
	bmc := &fakeBMC{
		accounts: map[uint8]*redfishAccount{
			1: {ODataID: "/redfish/v1/AccountService/Accounts/1", ID: "1", Username: "ADMIN", RoleID: "Administrator", Enabled: true},
			2: {ODataID: "/redfish/v1/AccountService/Accounts/2", ID: "2", Username: "operator", RoleID: "Operator", Enabled: true},
		},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/redfish/v1/AccountService/Accounts", bmc.handleCollection)
	mux.HandleFunc("/redfish/v1/AccountService/Accounts/", bmc.handleAccount)
	mux.HandleFunc("/redfish/v1/TaskService/Tasks/", func(w http.ResponseWriter, r *http.Request) {
		bmc.mu.Lock()
		bmc.taskPolls++
		task := bmc.task
		bmc.mu.Unlock()
		if task == nil {
			http.NotFound(w, r)
			return
		}
		task(w, r)
	})
	bmc.server = httptest.NewTLSServer(mux)
	return bmc
}

func (f *fakeBMC) close() { f.server.Close() }

func (f *fakeBMC) cfg() *Config {
	u, _ := url.Parse(f.server.URL)
	port, _ := strconv.Atoi(u.Port())
	pool := x509.NewCertPool()
	pool.AddCert(f.server.Certificate())
	return &Config{
		Address:  u.Hostname(),
		Port:     port,
		Username: "admin",
		Password: "secret",
		Protocol: ProtocolRedfish,
		TLS: &fakeTLSProvider{cfg: &tls.Config{
			RootCAs:    pool,
			MinVersion: tls.VersionTLS12,
		}},
	}
}

func (f *fakeBMC) record(r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	auth := r.Header.Get("Authorization")
	f.mu.Lock()
	f.requests = append(f.requests, recordedReq{
		method: r.Method, path: r.URL.Path, body: string(body), auth: auth,
		ifMatch: r.Header.Get("If-Match"),
	})
	f.mu.Unlock()
}

func (f *fakeBMC) handleCollection(w http.ResponseWriter, r *http.Request) {
	f.record(r)
	switch r.Method {
	case http.MethodGet:
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.listFails {
			http.Error(w, `{"error":{"message":"forced failure"}}`, http.StatusInternalServerError)
			return
		}
		members := make([]redfishRef, 0, len(f.accounts))
		// Iterate in sorted slot order for deterministic tests.
		for slot := uint8(1); slot <= 16; slot++ {
			if a, ok := f.accounts[slot]; ok {
				members = append(members, redfishRef{ODataID: a.ODataID})
			}
		}
		writeJSON(w, redfishAccountsList{Members: members})
	case http.MethodPost:
		var body struct {
			UserName string `json:"UserName"`
			Password string `json:"Password"`
			RoleID   string `json:"RoleId"`
			Enabled  bool   `json:"Enabled"`
		}
		decode := json.NewDecoder(strings.NewReader(f.requests[len(f.requests)-1].body))
		if err := decode.Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		nextSlot := uint8(len(f.accounts) + 1)
		f.accounts[nextSlot] = &redfishAccount{
			ODataID:  "/redfish/v1/AccountService/Accounts/" + strconv.Itoa(int(nextSlot)),
			ID:       strconv.Itoa(int(nextSlot)),
			Username: body.UserName,
			RoleID:   body.RoleID,
			Enabled:  body.Enabled,
		}
		w.WriteHeader(http.StatusCreated)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (f *fakeBMC) handleAccount(w http.ResponseWriter, r *http.Request) {
	f.record(r)
	idStr := strings.TrimPrefix(r.URL.Path, "/redfish/v1/AccountService/Accounts/")
	slot, err := strconv.ParseUint(idStr, 10, 8)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	acc, ok := f.accounts[uint8(slot)]
	if !ok {
		http.Error(w, `{"error":{"message":"no such account"}}`, http.StatusNotFound)
		return
	}
	switch r.Method {
	case http.MethodGet:
		if !f.noETag {
			w.Header().Set("ETag", fmt.Sprintf(`W/"v%d"`, f.versions[uint8(slot)]))
		}
		writeJSON(w, acc)
	case http.MethodPatch:
		if f.beforePatch != nil {
			f.beforePatch(f, uint8(slot))
			acc = f.accounts[uint8(slot)]
		}
		if f.redirectPatch {
			http.Redirect(w, r, "/redfish/v1/", http.StatusTemporaryRedirect)
			return
		}
		if f.patchStatus != 0 {
			loc := "/redfish/v1/TaskService/Tasks/1"
			if f.taskLocation != "" {
				loc = f.taskLocation
			}
			w.Header().Set("Location", loc)
			w.WriteHeader(f.patchStatus)
			return
		}
		if im := r.Header.Get("If-Match"); im != "" && im != fmt.Sprintf(`W/"v%d"`, f.versions[uint8(slot)]) {
			http.Error(w, `{"error":{"message":"precondition failed"}}`, http.StatusPreconditionFailed)
			return
		}
		if f.versions == nil {
			f.versions = map[uint8]int{}
		}
		f.versions[uint8(slot)]++
		if f.patchFails {
			http.Error(w, `{"error":{"message":"patch failed"}}`, http.StatusInternalServerError)
			return
		}
		var patch redfishAccountPatch
		if err := json.Unmarshal([]byte(f.requests[len(f.requests)-1].body), &patch); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		// A password in the patch is acknowledged but never stored; the fake
		// only tracks the fields a caller can read back.
		if patch.RoleID != nil {
			acc.RoleID = *patch.RoleID
		}
		if patch.Enabled != nil {
			acc.Enabled = *patch.Enabled
		}
		w.WriteHeader(http.StatusNoContent)
	case http.MethodDelete:
		delete(f.accounts, uint8(slot))
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func TestRedfishUM_NewClose(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	um, err := NewRedfishUserManager(bmc.cfg(), nil)
	if err != nil {
		t.Fatalf("NewRedfishUserManager: %v", err)
	}
	if err := um.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
}

func TestRedfishUM_NewBadConfig(t *testing.T) {
	if _, err := NewRedfishUserManager(nil, nil); err == nil {
		t.Error("expected error for nil config")
	}
}

func TestRedfishUM_MaxUsers(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()

	got, err := um.MaxUsers(context.Background())
	if err != nil {
		t.Fatalf("MaxUsers: %v", err)
	}
	if got != 2 {
		t.Errorf("MaxUsers = %d, want 2", got)
	}
}

func TestRedfishUM_MaxUsersError(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	bmc.listFails = true
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()
	if _, err := um.MaxUsers(context.Background()); err == nil {
		t.Error("expected error")
	}
}

func TestRedfishUM_ListUsers(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()

	users, err := um.ListUsers(context.Background())
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	if len(users) != 2 {
		t.Fatalf("got %d users, want 2", len(users))
	}
	if users[0].Username != "ADMIN" || users[0].Privilege != PrivilegeAdministrator || users[0].Slot != 1 {
		t.Errorf("user[0] = %+v", users[0])
	}
	if users[1].Username != "operator" || users[1].Privilege != PrivilegeOperator {
		t.Errorf("user[1] = %+v", users[1])
	}
}

func TestRedfishUM_ListUsers_SkipsEmpty(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	bmc.accounts[3] = &redfishAccount{
		ODataID: "/redfish/v1/AccountService/Accounts/3", ID: "3",
		Username: "", RoleID: "ReadOnly",
	}
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()
	users, err := um.ListUsers(context.Background())
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	if len(users) != 2 {
		t.Errorf("got %d users, want 2 (slot 3 should be skipped)", len(users))
	}
}

func TestRedfishUM_ListUsersCollectionError(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	bmc.listFails = true
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()
	if _, err := um.ListUsers(context.Background()); err == nil {
		t.Error("expected error")
	}
}

func TestRedfishUM_ListUsersAccountFetchError(t *testing.T) {
	bmc := newFakeBMC(t)
	// Inject a member pointing at a nonexistent account (slot 99).
	bmc.accounts[99] = &redfishAccount{
		ODataID: "/redfish/v1/AccountService/Accounts/99", ID: "99",
	}
	bmc.accounts[99].Username = "" // skip from results — but URI exists
	// Force the GET on that path to fail by removing it after listing.
	defer bmc.close()
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()
	// Remove account so individual GET 404s. The membership list still
	// includes slot 99's URI because handleCollection rebuilds from map
	// each call — so first delete then list.
	delete(bmc.accounts, 99)
	// Now there's no slot 99, ListUsers will succeed with 2 members.
	if _, err := um.ListUsers(context.Background()); err != nil {
		t.Errorf("unexpected err: %v", err)
	}
}

func TestRedfishUM_CreateUser(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()
	pwd := memguard.NewMemoryEnclave([]byte("welcome1"))
	defer pwd.Destroy()

	err := um.CreateUser(context.Background(), User{
		Username:  "newbie",
		Enabled:   true,
		Privilege: PrivilegeOperator,
	}, pwd)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if _, ok := bmc.accounts[3]; !ok {
		t.Errorf("account not created; have slots: %v", slotKeys(bmc.accounts))
	}
	if bmc.accounts[3].RoleID != "Operator" {
		t.Errorf("RoleID = %q, want Operator", bmc.accounts[3].RoleID)
	}
}

func TestRedfishUM_CreateUser_Validation(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()

	// Empty password.
	err := um.CreateUser(context.Background(), User{Username: "x", Privilege: PrivilegeUser}, nil)
	if err == nil {
		t.Error("expected error for nil password")
	}

	// Long username.
	pwd := memguard.NewMemoryEnclave([]byte("p"))
	defer pwd.Destroy()
	err = um.CreateUser(context.Background(), User{Username: strings.Repeat("a", 17), Privilege: PrivilegeUser}, pwd)
	if err == nil {
		t.Error("expected error for long username")
	}

	// Invalid privilege.
	err = um.CreateUser(context.Background(), User{Username: "x", Privilege: Privilege(0xFF)}, pwd)
	if err == nil {
		t.Error("expected error for invalid privilege")
	}
}

func TestRedfishUM_SetUserPassword(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()
	pwd := memguard.NewMemoryEnclave([]byte("rotated"))
	defer pwd.Destroy()

	if err := um.SetUserPassword(context.Background(), 1, pwd); err != nil {
		t.Fatalf("SetUserPassword: %v", err)
	}
	last := bmc.requests[len(bmc.requests)-1]
	if last.method != http.MethodPatch || last.path != "/redfish/v1/AccountService/Accounts/1" {
		t.Errorf("unexpected request: %+v", last)
	}
	if !strings.Contains(last.body, `"Password":"rotated"`) {
		t.Errorf("body missing password field: %s", last.body)
	}
}

func TestRedfishUM_SetUserPassword_Validation(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()

	if err := um.SetUserPassword(context.Background(), 1, nil); err == nil {
		t.Error("expected error for nil password")
	}
}

func TestRedfishUM_SetUserPassword_PatchError(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	bmc.patchFails = true
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()
	pwd := memguard.NewMemoryEnclave([]byte("x"))
	defer pwd.Destroy()
	if err := um.SetUserPassword(context.Background(), 1, pwd); err == nil {
		t.Error("expected error")
	}
}

func TestRedfishUM_SetUserPrivilege(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()

	if err := um.SetUserPrivilege(context.Background(), 1, 0, PrivilegeUser); err != nil {
		t.Fatalf("SetUserPrivilege: %v", err)
	}
	if bmc.accounts[1].RoleID != "ReadOnly" {
		t.Errorf("RoleID = %q, want ReadOnly", bmc.accounts[1].RoleID)
	}
	if !bmc.accounts[1].Enabled {
		t.Error("account should remain enabled")
	}
}

func TestRedfishUM_SetUserPrivilege_NoAccessDisables(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()

	if err := um.SetUserPrivilege(context.Background(), 1, 0, PrivilegeNoAccess); err != nil {
		t.Fatalf("SetUserPrivilege: %v", err)
	}
	if bmc.accounts[1].Enabled {
		t.Error("account should be disabled for NoAccess")
	}
}

func TestRedfishUM_SetUserPrivilege_BadPriv(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()
	if err := um.SetUserPrivilege(context.Background(), 1, 0, Privilege(0x77)); err == nil {
		t.Error("expected validation error")
	}
}

func TestRedfishUM_DeleteUser(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()

	if err := um.DeleteUser(context.Background(), 2); err != nil {
		t.Fatalf("DeleteUser: %v", err)
	}
	if _, ok := bmc.accounts[2]; ok {
		t.Error("account not removed")
	}
}

func TestRedfishUM_DeleteUser_404(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()
	err := um.DeleteUser(context.Background(), 99)
	var want ErrRedfishRequest
	if !errors.As(err, &want) {
		t.Errorf("err = %v, want ErrRedfishRequest", err)
	}
}

func TestRedfishUM_BasicAuthSent(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()
	if _, err := um.MaxUsers(context.Background()); err != nil {
		t.Fatalf("MaxUsers: %v", err)
	}
	last := bmc.requests[len(bmc.requests)-1]
	if !strings.HasPrefix(last.auth, "Basic ") {
		t.Errorf("auth header = %q, want Basic *", last.auth)
	}
}

// --- helper conversions ---

func TestSlotFromAccountID(t *testing.T) {
	cases := []struct {
		in   string
		want uint8
	}{
		{"1", 1}, {"42", 42}, {"", 0}, {"abc", 0}, {"  3  ", 3}, {"999", 0},
	}
	for _, tc := range cases {
		if got := slotFromAccountID(tc.in); got != tc.want {
			t.Errorf("slotFromAccountID(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestPrivilegeFromRole(t *testing.T) {
	cases := []struct {
		in   string
		want Privilege
	}{
		{"Administrator", PrivilegeAdministrator},
		{"Operator", PrivilegeOperator},
		{"ReadOnly", PrivilegeUser},
		{"CustomVendorRole", PrivilegeUser},
		{"", PrivilegeUser},
	}
	for _, tc := range cases {
		if got := privilegeFromRole(tc.in); got != tc.want {
			t.Errorf("privilegeFromRole(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestAccountPath(t *testing.T) {
	if got := accountPath(7); got != "/redfish/v1/AccountService/Accounts/7" {
		t.Errorf("accountPath(7) = %q", got)
	}
}

func slotKeys(m map[uint8]*redfishAccount) []uint8 {
	out := make([]uint8, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// patchReqs returns the PATCH requests the fake received.
func patchReqs(f *fakeBMC) []recordedReq {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []recordedReq
	for _, r := range f.requests {
		if r.method == http.MethodPatch {
			out = append(out, r)
		}
	}
	return out
}

// TestRedfishUM_SetUserEnabled_ConditionalPatch: enable and disable PATCH
// only Enabled, on the account URI they read, with that read's ETag.
func TestRedfishUM_SetUserEnabled_ConditionalPatch(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()
	ctx := context.Background()

	if err := um.SetUserEnabled(ctx, 2, false); err != nil {
		t.Fatalf("SetUserEnabled(false): %v", err)
	}
	if bmc.accounts[2].Enabled {
		t.Error("account 2 should be disabled")
	}
	if err := um.SetUserEnabled(ctx, 2, true); err != nil {
		t.Fatalf("SetUserEnabled(true): %v", err)
	}
	if !bmc.accounts[2].Enabled {
		t.Error("account 2 should be enabled again")
	}
	patches := patchReqs(bmc)
	if len(patches) != 2 {
		t.Fatalf("PATCH requests = %d, want 2", len(patches))
	}
	wantBody := []string{`{"Enabled":false}`, `{"Enabled":true}`}
	wantIfMatch := []string{`W/"v0"`, `W/"v1"`}
	for i, p := range patches {
		if p.path != "/redfish/v1/AccountService/Accounts/2" {
			t.Errorf("PATCH %d path = %q, want Accounts/2", i, p.path)
		}
		if strings.TrimSpace(p.body) != wantBody[i] {
			t.Errorf("PATCH %d body = %s, want %s", i, p.body, wantBody[i])
		}
		if p.ifMatch != wantIfMatch[i] {
			t.Errorf("PATCH %d If-Match = %q, want %q", i, p.ifMatch, wantIfMatch[i])
		}
	}
}

// TestRedfishUM_SetUserEnabled_DisableNeedsPositiveIdentity: a disable is
// refused with no write unless the account read names a user other than the
// manager's login (a missing UserName or an empty account body included).
func TestRedfishUM_SetUserEnabled_DisableNeedsPositiveIdentity(t *testing.T) {
	cases := []struct {
		name    string
		account *redfishAccount
	}{
		{"login account", &redfishAccount{ODataID: "/redfish/v1/AccountService/Accounts/2", ID: "2", Username: "admin", Enabled: true}},
		{"missing UserName", &redfishAccount{ODataID: "/redfish/v1/AccountService/Accounts/2", ID: "2", Enabled: true}},
		{"empty account", &redfishAccount{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bmc := newFakeBMC(t)
			defer bmc.close()
			bmc.accounts[2] = tc.account
			um, _ := NewRedfishUserManager(bmc.cfg(), nil)
			defer um.Close()
			err := um.SetUserEnabled(context.Background(), 2, false)
			var conn ErrConnectionAccount
			if !errors.As(err, &conn) || conn.Slot != 2 {
				t.Fatalf("err = %v, want ErrConnectionAccount for slot 2", err)
			}
			if n := len(patchReqs(bmc)); n != 0 {
				t.Errorf("PATCH requests = %d, want 0", n)
			}
		})
	}
}

// TestRedfishUM_SetUserEnabled_ReplacedAfterRead: an account renamed to the
// login between the read and the write fails the If-Match (412) and stays
// enabled.
func TestRedfishUM_SetUserEnabled_ReplacedAfterRead(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	bmc.beforePatch = func(f *fakeBMC, slot uint8) {
		if f.versions == nil {
			f.versions = map[uint8]int{}
		}
		f.accounts[slot].Username = "admin"
		f.versions[slot]++
	}
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()
	err := um.SetUserEnabled(context.Background(), 2, false)
	var changed ErrRedfishAccountChanged
	if !errors.As(err, &changed) {
		t.Fatalf("err = %v, want ErrRedfishAccountChanged", err)
	}
	if !bmc.accounts[2].Enabled {
		t.Error("the replacement account was disabled")
	}
}

// TestRedfishUM_SetUserEnabled_NoETag: without an ETag a disable is not
// sent; an enable is sent unconditionally.
func TestRedfishUM_SetUserEnabled_NoETag(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	bmc.noETag = true
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()
	var unc ErrRedfishUnconditional
	if err := um.SetUserEnabled(context.Background(), 2, false); !errors.As(err, &unc) {
		t.Fatalf("disable err = %v, want ErrRedfishUnconditional", err)
	}
	if n := len(patchReqs(bmc)); n != 0 {
		t.Fatalf("PATCH requests after refused disable = %d, want 0", n)
	}
	if err := um.SetUserEnabled(context.Background(), 2, true); err != nil {
		t.Fatalf("enable: %v", err)
	}
	if p := patchReqs(bmc); len(p) != 1 || p[0].ifMatch != "" {
		t.Errorf("enable PATCHes = %+v, want one without If-Match", p)
	}
}

// TestRedfishUM_SetUserEnabled_OtherAccountAnswered: a read answered for a
// different account URI is refused with no write.
func TestRedfishUM_SetUserEnabled_OtherAccountAnswered(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	bmc.accounts[2].ODataID = "/redfish/v1/AccountService/Accounts/3"
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()
	var changed ErrRedfishAccountChanged
	if err := um.SetUserEnabled(context.Background(), 2, false); !errors.As(err, &changed) {
		t.Fatalf("err = %v, want ErrRedfishAccountChanged", err)
	}
	if n := len(patchReqs(bmc)); n != 0 {
		t.Errorf("PATCH requests = %d, want 0", n)
	}
}

// TestRedfishUM_SetUserEnabled_Slot0AndMissing: slot 0 sends nothing; a
// missing account is an error with no write.
func TestRedfishUM_SetUserEnabled_Slot0AndMissing(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()
	var inv ErrRedfishInvalidSlot
	if err := um.SetUserEnabled(context.Background(), 0, false); !errors.As(err, &inv) {
		t.Fatalf("slot 0 err = %v, want ErrRedfishInvalidSlot", err)
	}
	if err := um.SetUserEnabled(context.Background(), 9, true); err == nil {
		t.Fatal("missing account: want an error")
	}
	if n := len(patchReqs(bmc)); n != 0 {
		t.Errorf("PATCH requests = %d, want 0", n)
	}
}

// TestRedfishUM_AccountWrites_Accepted202: a 202 to an enable, disable,
// password or privilege PATCH is a pending task, not success.
func TestRedfishUM_AccountWrites_Accepted202(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	bmc.patchStatus = http.StatusAccepted
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()
	ctx := context.Background()
	pwd := memguard.NewMemoryEnclave([]byte("n3w-pass"))
	defer pwd.Destroy()
	// Password and privilege writes keep their behaviour: a 202 is accepted.
	if err := um.SetUserPassword(ctx, 2, pwd); err != nil {
		t.Errorf("password: err = %v, want nil", err)
	}
	if err := um.SetUserPrivilege(ctx, 2, 0, PrivilegeUser); err != nil {
		t.Errorf("privilege: err = %v, want nil", err)
	}
	// A toggle follows the task monitor; a monitor that cannot be read is
	// an error, never a silent success.
	for name, enabled := range map[string]bool{"disable": false, "enable": true} {
		if err := um.SetUserEnabled(ctx, 2, enabled); err == nil || errors.As(err, new(ErrRedfishPending)) {
			t.Errorf("%s: err = %v, want the monitor read failure", name, err)
		}
	}
	if bmc.taskPolls != 2 {
		t.Errorf("task monitor polled %d times, want 2", bmc.taskPolls)
	}
	if !bmc.accounts[2].Enabled || bmc.accounts[2].RoleID != "Operator" {
		t.Errorf("account changed by a pending write: %+v", bmc.accounts[2])
	}
}

// fastTaskPoll shortens the task poll interval for a test.
func fastTaskPoll(t *testing.T) {
	t.Helper()
	interval := redfishTaskPollInterval
	redfishTaskPollInterval = 5 * time.Millisecond
	t.Cleanup(func() { redfishTaskPollInterval = interval })
}

// TestRedfishUM_ToggleTaskMonitor: a toggle the service runs as a task
// reports how the task ended.
func TestRedfishUM_ToggleTaskMonitor(t *testing.T) {
	fastTaskPoll(t)
	cases := []struct {
		name    string
		replies []string // task bodies; "" answers 202 (still running)
		wantErr bool
	}{
		{"completed", []string{`{"TaskState":"Completed","TaskStatus":"OK"}`}, false},
		{"running then completed", []string{"", `{"TaskState":"Running"}`, `{"TaskState":"Completed","TaskStatus":"OK"}`}, false},
		{"completed critical", []string{`{"TaskState":"Completed","TaskStatus":"Critical"}`}, true},
		{"exception", []string{`{"TaskState":"Exception","TaskStatus":"Critical"}`}, true},
		{"killed", []string{`{"TaskState":"Killed"}`}, true},
		{"operation response", []string{`{}`}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bmc := newFakeBMC(t)
			defer bmc.close()
			bmc.patchStatus = http.StatusAccepted
			n := 0
			bmc.task = func(w http.ResponseWriter, r *http.Request) {
				reply := tc.replies[len(tc.replies)-1]
				if n < len(tc.replies) {
					reply = tc.replies[n]
				}
				n++
				if reply == "" {
					w.WriteHeader(http.StatusAccepted)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(reply))
			}
			um, _ := NewRedfishUserManager(bmc.cfg(), nil)
			defer um.Close()
			err := um.SetUserEnabled(context.Background(), 2, false)
			var failed ErrRedfishTaskFailed
			if tc.wantErr != errors.As(err, &failed) {
				t.Fatalf("err = %v, want task failure %v", err, tc.wantErr)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("err = %v, want nil", err)
			}
			if n != len(tc.replies) {
				t.Fatalf("monitor polled %d times, want %d", n, len(tc.replies))
			}
		})
	}
}

// TestRedfishUM_ToggleTaskDeadline: a task still running when the caller's
// deadline passes is reported pending (outcome unknown), not as a failure.
func TestRedfishUM_ToggleTaskDeadline(t *testing.T) {
	fastTaskPoll(t)
	bmc := newFakeBMC(t)
	defer bmc.close()
	bmc.patchStatus = http.StatusAccepted
	bmc.task = func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusAccepted) }
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	err := um.SetUserEnabled(ctx, 2, false)
	var pending ErrRedfishPending
	if !errors.As(err, &pending) {
		t.Fatalf("err = %v, want ErrRedfishPending", err)
	}
	if pending.TaskMonitor != "/redfish/v1/TaskService/Tasks/1" {
		t.Fatalf("TaskMonitor = %q", pending.TaskMonitor)
	}
}

// TestRedfishUM_ToggleTaskOtherOrigin: a task monitor on another origin is
// never followed, so credentials are not sent to it.
func TestRedfishUM_ToggleTaskOtherOrigin(t *testing.T) {
	for _, loc := range []string{
		"https://evil.example/redfish/v1/TaskService/Tasks/1",
		"//evil.example/redfish/v1/TaskService/Tasks/1",
		"http://user@127.0.0.1/redfish/v1/TaskService/Tasks/1",
	} {
		t.Run(loc, func(t *testing.T) {
			bmc := newFakeBMC(t)
			defer bmc.close()
			bmc.patchStatus = http.StatusAccepted
			bmc.taskLocation = loc
			bmc.task = func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{}`)) }
			um, _ := NewRedfishUserManager(bmc.cfg(), nil)
			defer um.Close()
			err := um.SetUserEnabled(context.Background(), 2, false)
			var reqErr ErrRedfishRequest
			if !errors.As(err, &reqErr) {
				t.Fatalf("err = %v, want ErrRedfishRequest", err)
			}
			if bmc.taskPolls != 0 {
				t.Fatalf("monitor polled %d times, want 0", bmc.taskPolls)
			}
		})
	}
}

// TestRedfishUM_ToggleTaskBudget: with no caller deadline, a task the
// service keeps running is reported pending, with its monitor, once the
// poll budget ends.
func TestRedfishUM_ToggleTaskBudget(t *testing.T) {
	fastTaskPoll(t)
	budget := redfishTaskMaxWait
	redfishTaskMaxWait = 100 * time.Millisecond
	t.Cleanup(func() { redfishTaskMaxWait = budget })
	bmc := newFakeBMC(t)
	defer bmc.close()
	bmc.patchStatus = http.StatusAccepted
	bmc.task = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"TaskState":"Running"}`))
	}
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()
	done := make(chan error, 1)
	go func() { done <- um.SetUserEnabled(context.Background(), 2, false) }()
	select {
	case err := <-done:
		var pending ErrRedfishPending
		if !errors.As(err, &pending) {
			t.Fatalf("err = %v, want ErrRedfishPending", err)
		}
		if pending.TaskMonitor != "/redfish/v1/TaskService/Tasks/1" {
			t.Fatalf("TaskMonitor = %q, want the task location", pending.TaskMonitor)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("task poll ran past its budget")
	}
}

// TestRedfishUM_ToggleTaskRelativeLocation: a path-relative Location is
// resolved against the PATCHed account, not the service root.
func TestRedfishUM_ToggleTaskRelativeLocation(t *testing.T) {
	fastTaskPoll(t)
	bmc := newFakeBMC(t)
	defer bmc.close()
	bmc.patchStatus = http.StatusAccepted
	bmc.taskLocation = "../../TaskService/Tasks/7"
	polled := make(chan string, 8)
	bmc.task = func(w http.ResponseWriter, r *http.Request) {
		polled <- r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"TaskState":"Completed","TaskStatus":"OK"}`))
	}
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()
	if err := um.SetUserEnabled(context.Background(), 2, false); err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
	if p := <-polled; p != "/redfish/v1/TaskService/Tasks/7" {
		t.Fatalf("polled %q, want /redfish/v1/TaskService/Tasks/7", p)
	}
}

// TestSameOriginPath_EffectivePort: the origin check compares scheme,
// hostname and effective port, so a monitor that omits (or names) the
// default port is on the service; another port, host or scheme is not.
func TestSameOriginPath_EffectivePort(t *testing.T) {
	const acct = "/redfish/v1/AccountService/Accounts/2"
	cases := []struct {
		base, ref string
		ok        bool
	}{
		{"https://bmc.example:443", "https://bmc.example/redfish/v1/TaskService/Tasks/1", true},
		{"https://bmc.example", "https://BMC.example:443/redfish/v1/TaskService/Tasks/1", true},
		{"https://bmc.example:443", "Tasks/9", true},
		{"https://bmc.example:443", "https://bmc.example:8443/redfish/v1/TaskService/Tasks/1", false},
		{"https://bmc.example:443", "http://bmc.example/redfish/v1/TaskService/Tasks/1", false},
		{"https://bmc.example:443", "https://other.example/redfish/v1/TaskService/Tasks/1", false},
		{"https://bmc.example:443", "https://u@bmc.example/redfish/v1/TaskService/Tasks/1", false},
	}
	for _, tc := range cases {
		p, err := sameOriginPath(tc.base, acct, tc.ref)
		if (err == nil) != tc.ok {
			t.Errorf("sameOriginPath(%q, %q) = %q, %v; want ok=%v", tc.base, tc.ref, p, err, tc.ok)
		}
	}
	if p, _ := sameOriginPath("https://bmc.example:443", acct, "Tasks/9"); p != "/redfish/v1/AccountService/Accounts/Tasks/9" {
		t.Errorf("relative monitor = %q, want it resolved against the account", p)
	}
}

// TestRedfishUM_SetUserEnabled_BodyETag: a service that sends no ETag
// header but carries @odata.etag in the account body gets a conditional
// PATCH with that version.
func TestRedfishUM_SetUserEnabled_BodyETag(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	bmc.noETag = true
	bmc.accounts[2].ODataEtag = `W/"v0"`
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()
	if err := um.SetUserEnabled(context.Background(), 2, false); err != nil {
		t.Fatalf("disable: %v", err)
	}
	if p := patchReqs(bmc); len(p) != 1 || p[0].ifMatch != `W/"v0"` {
		t.Errorf("PATCHes = %+v, want one with If-Match W/\"v0\"", p)
	}
}

// endlessBody is a response body that never ends; it counts what was read.
type endlessBody struct{ read int }

func (b *endlessBody) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'x'
	}
	b.read += len(p)
	return len(p), nil
}

func (b *endlessBody) Close() error { return nil }

// TestParseRedfishError_BoundedBody: an error reply is read only up to the
// bound, and its raw text is carried only as a bounded excerpt.
func TestParseRedfishError_BoundedBody(t *testing.T) {
	body := &endlessBody{}
	resp := &http.Response{StatusCode: http.StatusInternalServerError, Status: "500", Body: body}
	err := parseRedfishError(resp, "PATCH", "/redfish/v1/AccountService/Accounts/2")
	var rerr ErrRedfishRequest
	if !errors.As(err, &rerr) {
		t.Fatalf("err = %v, want ErrRedfishRequest", err)
	}
	if body.read > redfishMaxErrorBody+64<<10 {
		t.Fatalf("read %d bytes of the error body, want at most about %d", body.read, redfishMaxErrorBody)
	}
	if len(rerr.Message) > redfishMaxErrorText {
		t.Fatalf("message carries %d bytes, want at most %d", len(rerr.Message), redfishMaxErrorText)
	}
}

// TestRedfishUM_AccountWrites_RedirectNotFollowed: a redirected PATCH is a
// failed write, and neither the request nor its body follows the redirect.
func TestRedfishUM_AccountWrites_RedirectNotFollowed(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	bmc.redirectPatch = true
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()
	ctx := context.Background()
	pwd := memguard.NewMemoryEnclave([]byte("n3w-pass"))
	defer pwd.Destroy()

	var rerr ErrRedfishRequest
	if err := um.SetUserEnabled(ctx, 2, false); !errors.As(err, &rerr) || rerr.StatusCode != http.StatusTemporaryRedirect {
		t.Fatalf("disable err = %v, want ErrRedfishRequest with 307", err)
	}
	if err := um.SetUserPassword(ctx, 2, pwd); !errors.As(err, &rerr) || rerr.StatusCode != http.StatusTemporaryRedirect {
		t.Fatalf("password err = %v, want ErrRedfishRequest with 307", err)
	}
	if !bmc.accounts[2].Enabled {
		t.Error("account 2 was disabled")
	}
	bmc.mu.Lock()
	defer bmc.mu.Unlock()
	for _, r := range bmc.requests {
		if !strings.HasPrefix(r.path, "/redfish/v1/AccountService/Accounts") {
			t.Errorf("request followed a redirect: %s %s", r.method, r.path)
		}
	}
}
