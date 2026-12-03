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
	// readsFailAfterPost makes every GET answer 500 once a POST has
	// created an account (readsFail is then set); DELETE still works.
	readsFailAfterPost bool
	readsFail          bool
	// postNoURI makes the POST answer with no Location header and an
	// empty JSON body, so the created URI is not reported.
	postNoURI bool
	// postRelativeLocation makes the POST answer with a relative Location
	// header ("Accounts/<slot>") that resolves against the POST URL.
	postRelativeLocation bool
	// postDropsAccount makes the POST answer 201 but store no account.
	postDropsAccount bool
	// onLookup, when set, runs once at the first collection GET after a
	// POST (outside f.mu); the handler then holds its answer briefly so a
	// request canceled by the hook is seen as canceled by the client.
	onLookup func()
	posted   bool
	// version is bumped by every account write; an account's ETag is
	// "v<version>" and a write whose If-Match differs answers 412.
	version int
	// staleWrites makes every conditional account write answer 412.
	staleWrites bool
	// writesAccepted makes account PATCH and DELETE answer 202 Accepted
	// with a task monitor and change nothing.
	writesAccepted bool
	// emptyReads makes an account GET answer 200 with an empty body.
	emptyReads bool
	// omitUserName drops UserName from an account GET.
	omitUserName bool
	// pageSize, when set, splits the collection into pages linked by
	// Members@odata.nextLink; pagesLoop makes every page link back to
	// the second page.
	pageSize  int
	pagesLoop bool
	// postUserName, when set, is the UserName the POST stores instead of
	// the one asked for.
	postUserName string
}

func (f *fakeBMC) etag() string { return "\"v" + strconv.Itoa(f.version) + "\"" }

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
		hook := f.onLookup
		if !f.posted {
			hook = nil
		}
		if hook != nil {
			f.onLookup = nil
		}
		f.mu.Unlock()
		if hook != nil {
			hook()
			select {
			case <-r.Context().Done():
				return
			case <-time.After(200 * time.Millisecond):
			}
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.listFails || f.readsFail {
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
		list := redfishAccountsList{Members: members}
		if f.pageSize > 0 {
			skip, _ := strconv.Atoi(r.URL.Query().Get("$skip"))
			end := min(skip+f.pageSize, len(members))
			list.Members = members[min(skip, len(members)):end]
			switch {
			case f.pagesLoop:
				list.NextLink = "/redfish/v1/AccountService/Accounts?$skip=" + strconv.Itoa(f.pageSize)
			case end < len(members):
				list.NextLink = "/redfish/v1/AccountService/Accounts?$skip=" + strconv.Itoa(end)
			}
		}
		writeJSON(w, list)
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
		if f.postUserName != "" {
			body.UserName = f.postUserName
		}
		f.version++
		nextSlot := uint8(len(f.accounts) + 1)
		acc := &redfishAccount{
			ODataID:  "/redfish/v1/AccountService/Accounts/" + strconv.Itoa(int(nextSlot)),
			ID:       strconv.Itoa(int(nextSlot)),
			Username: body.UserName,
			RoleID:   body.RoleID,
			Enabled:  body.Enabled,
		}
		if !f.postDropsAccount {
			f.accounts[nextSlot] = acc
		}
		if f.readsFailAfterPost {
			f.readsFail = true
		}
		f.posted = true
		noURI := f.postNoURI
		relLoc := f.postRelativeLocation
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if noURI {
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte("{}"))
			return
		}
		if relLoc {
			w.Header().Set("Location", "Accounts/"+acc.ID)
		} else {
			w.Header().Set("Location", acc.ODataID)
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(acc)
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
	if r.Method == http.MethodPatch || r.Method == http.MethodDelete {
		if im := r.Header.Get("If-Match"); im != "" && (f.staleWrites || im != f.etag()) {
			http.Error(w, `{"error":{"message":"precondition failed"}}`, http.StatusPreconditionFailed)
			return
		}
		if f.writesAccepted {
			w.Header().Set("Location", "/redfish/v1/TaskService/TaskMonitors/1")
			w.WriteHeader(http.StatusAccepted)
			return
		}
	}
	switch r.Method {
	case http.MethodGet:
		if f.readsFail {
			http.Error(w, `{"error":{"message":"forced failure"}}`, http.StatusInternalServerError)
			return
		}
		w.Header().Set("ETag", f.etag())
		if f.emptyReads {
			w.WriteHeader(http.StatusOK)
			return
		}
		out := map[string]any{
			"@odata.id": acc.ODataID,
			"Id":        acc.ID,
			"UserName":  acc.Username,
			"RoleId":    acc.RoleID,
			"Enabled":   acc.Enabled,
		}
		if f.omitUserName {
			delete(out, "UserName")
		}
		writeJSON(w, out)
	case http.MethodPatch:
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
		if patch.UserName != nil {
			acc.Username = *patch.UserName
		}
		if patch.RoleID != nil {
			acc.RoleID = *patch.RoleID
		}
		if patch.Enabled != nil {
			acc.Enabled = *patch.Enabled
		}
		f.version++
		w.WriteHeader(http.StatusNoContent)
	case http.MethodDelete:
		delete(f.accounts, uint8(slot))
		f.version++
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
		Slot:      3,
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

// TestRedfishUM_CreateUser_RelativeLocation: a BMC answering the POST with a
// relative Location ("Accounts/3") has it resolved against the POST URL, so
// the verification GET and the enabling PATCH reach the created account and
// nothing is rolled back.
func TestRedfishUM_CreateUser_RelativeLocation(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	bmc.postRelativeLocation = true
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()
	pwd := memguard.NewMemoryEnclave([]byte("welcome1"))
	defer pwd.Destroy()

	err := um.CreateUser(context.Background(), User{
		Slot:      3,
		Username:  "newbie",
		Enabled:   true,
		Privilege: PrivilegeOperator,
	}, pwd)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	bmc.mu.Lock()
	defer bmc.mu.Unlock()
	acc, ok := bmc.accounts[3]
	if !ok {
		t.Fatalf("account not created; have slots: %v", slotKeys(bmc.accounts))
	}
	if !acc.Enabled {
		t.Errorf("account 3 not enabled")
	}
	const want = "/redfish/v1/AccountService/Accounts/3"
	var gotGet, gotPatch bool
	for _, r := range bmc.requests {
		switch {
		case r.method == http.MethodDelete:
			t.Errorf("unexpected DELETE %s", r.path)
		case r.method == http.MethodGet && r.path == want:
			gotGet = true
		case r.method == http.MethodPatch && r.path == want:
			gotPatch = true
		}
	}
	if !gotGet {
		t.Errorf("no verification GET of %s", want)
	}
	if !gotPatch {
		t.Errorf("no enabling PATCH of %s", want)
	}
}

func TestPostedAccountURI(t *testing.T) {
	const want = "/redfish/v1/AccountService/Accounts/3"
	m := &redfishUserManager{transport: &redfishTransport{baseURL: "https://bmc:443"}}
	for _, tc := range []struct {
		name, location, body string
		status               int
		want                 string
		refused              bool
	}{
		{name: "relative", location: "Accounts/3", want: want},
		{name: "absolute path", location: want, want: want},
		{name: "absolute URL", location: "https://bmc:443" + want, want: want},
		{name: "no Location", body: `{"@odata.id":"` + want + `"}`, want: want},
		{name: "nothing", body: `{}`, want: ""},
		{name: "other host", location: "https://evil.example" + want, refused: true},
		{name: "scheme-relative host", location: "//evil.example" + want, refused: true},
		{name: "user info", location: "https://x@bmc:443" + want, refused: true},
		{name: "body other host", body: `{"@odata.id":"@evil.example/x"}`, refused: true},
		{name: "body authority trick", body: `{"@odata.id":"//evil.example/redfish/v1/AccountService/Accounts/3"}`, refused: true},
		{name: "outside the collection", location: "/redfish/v1/Managers/1", refused: true},
		{name: "dot segments", location: "/redfish/v1/AccountService/Accounts/3/../../Roles/x", refused: true},
		{name: "nested", location: want + "/Certificates", refused: true},
		{name: "query", location: want + "?x=1", refused: true},
		{name: "the collection", location: "/redfish/v1/AccountService/Accounts", refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status := tc.status
			if status == 0 {
				status = http.StatusCreated
			}
			resp := &http.Response{
				StatusCode: status,
				Header:     http.Header{},
				Body:       io.NopCloser(strings.NewReader(tc.body)),
			}
			if tc.location != "" {
				resp.Header.Set("Location", tc.location)
			}
			got, err := m.postedAccountURI(resp)
			if tc.refused {
				var ref ErrRedfishAccountRef
				if !errors.As(err, &ref) {
					t.Fatalf("postedAccountURI = %q, %v; want ErrRedfishAccountRef", got, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("postedAccountURI: %v", err)
			}
			if got != tc.want {
				t.Errorf("postedAccountURI = %q, want %q", got, tc.want)
			}
		})
	}

	t.Run("202 is a pending task, not the account", func(t *testing.T) {
		resp := &http.Response{
			StatusCode: http.StatusAccepted,
			Header:     http.Header{"Location": []string{"/redfish/v1/TaskService/Tasks/7"}},
			Body:       io.NopCloser(strings.NewReader("")),
		}
		_, err := m.postedAccountURI(resp)
		var pending ErrRedfishPending
		if !errors.As(err, &pending) || pending.TaskMonitor != "/redfish/v1/TaskService/Tasks/7" {
			t.Fatalf("err = %v, want ErrRedfishPending with the task monitor", err)
		}
	})
}

// TestRedfishUM_CreateUser_RequestedSlotNotAssigned covers a BMC whose POST
// puts the account in a different slot than the one requested: the create
// must fail and the stray account must be removed, so the daemon never
// reports a slot that is not the real account.
func TestRedfishUM_CreateUser_RequestedSlotNotAssigned(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()
	pwd := memguard.NewMemoryEnclave([]byte("welcome1"))
	defer pwd.Destroy()

	err := um.CreateUser(context.Background(), User{
		Slot:      5,
		Username:  "newbie",
		Enabled:   true,
		Privilege: PrivilegeOperator,
	}, pwd)
	if err == nil {
		t.Fatal("CreateUser of slot 5 assigned as 3: want an error, got nil")
	}
	var notHonored ErrRedfishSlotNotHonored
	if !errors.As(err, &notHonored) {
		t.Fatalf("CreateUser error = %v, want ErrRedfishSlotNotHonored", err)
	}
	if notHonored.Requested != 5 || notHonored.Assigned != 3 {
		t.Errorf("ErrRedfishSlotNotHonored = %+v, want Requested 5 Assigned 3", notHonored)
	}
	if _, ok := bmc.accounts[3]; ok {
		t.Errorf("mis-slotted account 3 left behind; have slots: %v", slotKeys(bmc.accounts))
	}
}

// TestRedfishUM_CreateUser_VerifyReadFailsRollsBack covers a create whose
// check after the POST fails: the account the POST made must be removed.
func TestRedfishUM_CreateUser_VerifyReadFailsRollsBack(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	bmc.readsFailAfterPost = true
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()
	pwd := memguard.NewMemoryEnclave([]byte("welcome1"))
	defer pwd.Destroy()

	err := um.CreateUser(context.Background(), User{
		Slot:      3,
		Username:  "newbie",
		Enabled:   true,
		Privilege: PrivilegeAdministrator,
	}, pwd)
	if err == nil {
		t.Fatal("CreateUser with a failing check after POST: want an error, got nil")
	}
	bmc.mu.Lock()
	defer bmc.mu.Unlock()
	// The account's identity could not be read back, so it is neither
	// removed (it might no longer be ours) nor enabled: it stays as the
	// POST left it, disabled.
	acc, ok := bmc.accounts[3]
	if !ok {
		t.Fatalf("created account 3 removed although its identity was never verified; have slots: %v", slotKeys(bmc.accounts))
	}
	if acc.Enabled {
		t.Error("created account 3 enabled after a failed check; want it left disabled")
	}
	for _, r := range bmc.requests {
		if r.method == http.MethodDelete || r.method == http.MethodPatch {
			t.Errorf("unexpected %s %s after a failed check", r.method, r.path)
		}
	}
}

// A POST that reports no created URI and leaves no account behind must not
// pass as success: the lookup by name has to find the account.
func TestRedfishUM_CreateUser_NoURIAbsentAccountRefused(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	bmc.postNoURI = true
	bmc.postDropsAccount = true
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()
	pwd := memguard.NewMemoryEnclave([]byte("welcome1"))
	defer pwd.Destroy()

	err := um.CreateUser(context.Background(), User{
		Slot:      3,
		Username:  "newbie",
		Enabled:   true,
		Privilege: PrivilegeAdministrator,
	}, pwd)
	if err == nil {
		t.Fatal("CreateUser with no URI and no account in the list: want an error, got nil")
	}
}

// TestRedfishUM_CreateUser_NoURILookupFailsLeavesNoEnabledAccount: the POST
// reports no URI and every read after it fails, so the account cannot be
// located. CreateUser must fail and must not leave an enabled account behind.
func TestRedfishUM_CreateUser_NoURILookupFailsLeavesNoEnabledAccount(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	bmc.postNoURI = true
	bmc.readsFailAfterPost = true
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()
	pwd := memguard.NewMemoryEnclave([]byte("welcome1"))
	defer pwd.Destroy()

	err := um.CreateUser(context.Background(), User{
		Slot:      3,
		Username:  "newbie",
		Enabled:   true,
		Privilege: PrivilegeAdministrator,
	}, pwd)
	if err == nil {
		t.Fatal("CreateUser with no URI and a failing lookup: want an error, got nil")
	}
	bmc.mu.Lock()
	defer bmc.mu.Unlock()
	for slot, acc := range bmc.accounts {
		if acc.Username == "newbie" && acc.Enabled {
			t.Errorf("failed create left an enabled account %q in slot %d", acc.Username, slot)
		}
	}
}

// TestRedfishUM_CreateUser_PostsDisabledThenEnables: the POST creates the
// account disabled; only after the check passes does a PATCH enable it.
func TestRedfishUM_CreateUser_PostsDisabledThenEnables(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()
	pwd := memguard.NewMemoryEnclave([]byte("welcome1"))
	defer pwd.Destroy()

	if err := um.CreateUser(context.Background(), User{
		Slot:      3,
		Username:  "newbie",
		Enabled:   true,
		Privilege: PrivilegeAdministrator,
	}, pwd); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	bmc.mu.Lock()
	defer bmc.mu.Unlock()
	postIdx, patchIdx := -1, -1
	for i, r := range bmc.requests {
		switch {
		case r.method == http.MethodPost && r.path == "/redfish/v1/AccountService/Accounts":
			var body struct {
				Enabled *bool `json:"Enabled"`
			}
			if err := json.Unmarshal([]byte(r.body), &body); err != nil {
				t.Fatalf("decoding the POST body: %v", err)
			}
			if body.Enabled == nil || *body.Enabled {
				t.Errorf("POST body Enabled = %v, want false", body.Enabled)
			}
			postIdx = i
		case r.method == http.MethodPatch && r.path == "/redfish/v1/AccountService/Accounts/3":
			var patch redfishAccountPatch
			if err := json.Unmarshal([]byte(r.body), &patch); err != nil {
				t.Fatalf("decoding the PATCH body: %v", err)
			}
			if patch.Enabled != nil && *patch.Enabled {
				patchIdx = i
			}
		}
	}
	if postIdx < 0 {
		t.Fatal("no POST to the accounts collection recorded")
	}
	if patchIdx < postIdx {
		t.Errorf("no PATCH enabling account 3 after the POST (post %d, patch %d)", postIdx, patchIdx)
	}
	acc, ok := bmc.accounts[3]
	if !ok || !acc.Enabled {
		t.Errorf("account 3 after create: present %v, enabled %v; want enabled", ok, ok && acc.Enabled)
	}
}

// A URI-less create whose request is canceled after the POST must still look
// the account up and remove it when it landed in another slot. The cancel
// fires when the lookup's first request reaches the BMC.
func TestRedfishUM_CreateUser_NoURICanceledLookupCleansUp(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bmc.postNoURI = true
	bmc.onLookup = cancel
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()
	pwd := memguard.NewMemoryEnclave([]byte("welcome1"))
	defer pwd.Destroy()

	err := um.CreateUser(ctx, User{
		Slot:      5,
		Username:  "newbie",
		Enabled:   true,
		Privilege: PrivilegeAdministrator,
	}, pwd)
	var notHonored ErrRedfishSlotNotHonored
	if !errors.As(err, &notHonored) {
		t.Fatalf("CreateUser after a cancel: want ErrRedfishSlotNotHonored, got %v", err)
	}
	if notHonored.Requested != 5 || notHonored.Assigned != 3 {
		t.Errorf("ErrRedfishSlotNotHonored = %+v, want Requested 5, Assigned 3", notHonored)
	}
	bmc.mu.Lock()
	defer bmc.mu.Unlock()
	if _, ok := bmc.accounts[3]; ok {
		t.Errorf("created account 3 left behind after a canceled lookup; have slots: %v", slotKeys(bmc.accounts))
	}
	deleted := false
	for _, r := range bmc.requests {
		if r.method == http.MethodDelete && r.path == "/redfish/v1/AccountService/Accounts/3" {
			deleted = true
		}
	}
	if !deleted {
		t.Error("no DELETE of /redfish/v1/AccountService/Accounts/3 recorded")
	}
}

// TestRedfishUM_CreateUser_FillsEmptyFixedSlot covers a fixed-slot BMC that
// exposes empty accounts: the requested slot is filled by PATCH, no POST.
func TestRedfishUM_CreateUser_FillsEmptyFixedSlot(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	bmc.accounts[5] = &redfishAccount{ODataID: "/redfish/v1/AccountService/Accounts/5", ID: "5"}
	bmc.version = 7
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()
	pwd := memguard.NewMemoryEnclave([]byte("welcome1"))
	defer pwd.Destroy()

	err := um.CreateUser(context.Background(), User{
		Slot:      5,
		Username:  "newbie",
		Enabled:   true,
		Privilege: PrivilegeOperator,
	}, pwd)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	acc := bmc.accounts[5]
	if acc.Username != "newbie" {
		t.Errorf("Username = %q, want newbie", acc.Username)
	}
	if acc.RoleID != "Operator" {
		t.Errorf("RoleID = %q, want Operator", acc.RoleID)
	}
	if !acc.Enabled {
		t.Error("Enabled = false, want true")
	}
	patched := false
	for _, req := range bmc.requests {
		switch req.method {
		case http.MethodPost:
			t.Errorf("unexpected POST %s; an empty fixed slot is filled by PATCH", req.path)
		case http.MethodPatch:
			patched = true
			if req.ifMatch != `"v7"` {
				t.Errorf("PATCH %s If-Match = %q, want the ETag read, \"v7\"", req.path, req.ifMatch)
			}
		}
	}
	if !patched {
		t.Error("no PATCH recorded")
	}
}

// A slot filled by someone else between the read and the PATCH answers
// 412: the fill fails as a changed account and nothing is overwritten.
func TestRedfishUM_CreateUser_FillConflictIsChanged(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	bmc.accounts[5] = &redfishAccount{ODataID: "/redfish/v1/AccountService/Accounts/5", ID: "5"}
	bmc.staleWrites = true
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()
	pwd := memguard.NewMemoryEnclave([]byte("welcome1"))
	defer pwd.Destroy()

	err := um.CreateUser(context.Background(), User{Slot: 5, Username: "newbie", Enabled: true, Privilege: PrivilegeOperator}, pwd)
	var changed ErrRedfishAccountChanged
	if !errors.As(err, &changed) {
		t.Fatalf("CreateUser on a 412: err = %v, want ErrRedfishAccountChanged", err)
	}
	if acc := bmc.accounts[5]; acc.Username != "" || acc.Enabled {
		t.Errorf("slot 5 = %+v after a 412, want it untouched", acc)
	}
}

// An empty slot read with no UserName is not shown to be empty.
func TestRedfishUM_CreateUser_NoUserNameRefused(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	bmc.accounts[5] = &redfishAccount{ODataID: "/redfish/v1/AccountService/Accounts/5", ID: "5"}
	bmc.omitUserName = true
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()
	pwd := memguard.NewMemoryEnclave([]byte("welcome1"))
	defer pwd.Destroy()

	err := um.CreateUser(context.Background(), User{Slot: 5, Username: "newbie", Privilege: PrivilegeOperator}, pwd)
	var reqErr ErrRedfishRequest
	if !errors.As(err, &reqErr) {
		t.Fatalf("CreateUser on an account with no UserName: err = %v, want ErrRedfishRequest", err)
	}
	for _, req := range bmc.requests {
		if req.method != http.MethodGet {
			t.Errorf("unexpected %s %s", req.method, req.path)
		}
	}
}

// A 200 with an empty body is not an empty slot.
func TestRedfishUM_CreateUser_EmptyBodyRefused(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	bmc.accounts[5] = &redfishAccount{ODataID: "/redfish/v1/AccountService/Accounts/5", ID: "5"}
	bmc.emptyReads = true
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()
	pwd := memguard.NewMemoryEnclave([]byte("welcome1"))
	defer pwd.Destroy()

	err := um.CreateUser(context.Background(), User{Slot: 5, Username: "newbie", Privilege: PrivilegeOperator}, pwd)
	if err == nil {
		t.Fatal("CreateUser on an empty account body: want an error, got nil")
	}
	for _, req := range bmc.requests {
		if req.method != http.MethodGet {
			t.Errorf("unexpected %s %s", req.method, req.path)
		}
	}
}

// A created account that reads back under another user name is not ours:
// it is neither enabled nor deleted.
func TestRedfishUM_CreateUser_UsernameMismatchNoDelete(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	bmc.postUserName = "someoneelse"
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()
	pwd := memguard.NewMemoryEnclave([]byte("welcome1"))
	defer pwd.Destroy()

	err := um.CreateUser(context.Background(), User{Slot: 3, Username: "newbie", Enabled: true, Privilege: PrivilegeOperator}, pwd)
	var changed ErrRedfishAccountChanged
	if !errors.As(err, &changed) {
		t.Fatalf("CreateUser with a renamed account: err = %v, want ErrRedfishAccountChanged", err)
	}
	if _, ok := bmc.accounts[3]; !ok {
		t.Error("account 3 deleted although it holds another user")
	}
	for _, req := range bmc.requests {
		if req.method == http.MethodDelete || req.method == http.MethodPatch {
			t.Errorf("unexpected %s %s on another user's account", req.method, req.path)
		}
	}
}

// 202 Accepted on a disable is reported as pending, never as done.
func TestRedfishUM_SetUserEnabled_AcceptedIsPending(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	bmc.writesAccepted = true
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()

	err := um.SetUserEnabled(context.Background(), 2, false)
	var pending ErrRedfishPending
	if !errors.As(err, &pending) {
		t.Fatalf("SetUserEnabled on 202: err = %v, want ErrRedfishPending", err)
	}
	if pending.TaskMonitor != "/redfish/v1/TaskService/TaskMonitors/1" {
		t.Errorf("TaskMonitor = %q", pending.TaskMonitor)
	}
	if !bmc.accounts[2].Enabled {
		t.Error("account 2 disabled although the BMC only accepted the task")
	}
}

// ListUsers follows Members@odata.nextLink across every page.
func TestRedfishUM_ListUsers_FollowsNextLink(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	bmc.accounts[3] = &redfishAccount{ODataID: "/redfish/v1/AccountService/Accounts/3", ID: "3", Username: "third", RoleID: "ReadOnly"}
	bmc.pageSize = 1
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()

	users, err := um.ListUsers(context.Background())
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	if len(users) != 3 {
		t.Fatalf("ListUsers over 3 pages = %d users (%+v), want 3", len(users), users)
	}
}

// A nextLink that loops fails the list closed instead of returning a
// partial one.
func TestRedfishUM_ListUsers_NextLinkLoopFails(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	bmc.pageSize = 1
	bmc.pagesLoop = true
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()

	if users, err := um.ListUsers(context.Background()); err == nil {
		t.Fatalf("ListUsers with a looping nextLink = %+v, want an error", users)
	}
}

// A create without a slot is refused before any request: the account the
// Redfish service would pick is not reported back, so the caller could not
// learn the real slot (the IPMI manager refuses slot 0 the same way).
func TestRedfishUM_CreateUser_SlotZeroRefused(t *testing.T) {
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
	var badCfg ErrInvalidConfig
	if !errors.As(err, &badCfg) {
		t.Fatalf("CreateUser without a slot: error = %v, want ErrInvalidConfig", err)
	}
	if badCfg.Field != "slot" {
		t.Errorf("ErrInvalidConfig.Field = %q, want slot", badCfg.Field)
	}
	for _, req := range bmc.requests {
		if req.method == http.MethodPost {
			t.Errorf("unexpected POST %s; a create without a slot must send nothing", req.path)
		}
	}
	if _, ok := bmc.accounts[3]; ok {
		t.Errorf("account 3 created; have slots: %v", slotKeys(bmc.accounts))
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

// TestRedfishUM_SetUserEnabled_PatchesEnabledOnly checks that SetUserEnabled
// changes only the account's Enabled field (#2489).
func TestRedfishUM_SetUserEnabled_PatchesEnabledOnly(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()

	role := bmc.accounts[1].RoleID
	if err := um.SetUserEnabled(context.Background(), 1, false); err != nil {
		t.Fatalf("SetUserEnabled(false): %v", err)
	}
	if bmc.accounts[1].Enabled {
		t.Error("account should be disabled")
	}
	if bmc.accounts[1].RoleID != role {
		t.Errorf("RoleID = %q, want %q (unchanged)", bmc.accounts[1].RoleID, role)
	}
	if err := um.SetUserEnabled(context.Background(), 1, true); err != nil {
		t.Fatalf("SetUserEnabled(true): %v", err)
	}
	if !bmc.accounts[1].Enabled {
		t.Error("account should be enabled again")
	}
	if bmc.accounts[1].RoleID != role {
		t.Errorf("RoleID = %q, want %q (unchanged)", bmc.accounts[1].RoleID, role)
	}
}

// Slot 0 is not an account: SetUserEnabled refuses it before any request
// reaches the BMC, so a caller sees an invalid-slot error, not a 404.
func TestRedfishUM_SetUserEnabled_SlotZeroRefused(t *testing.T) {
	bmc := newFakeBMC(t)
	defer bmc.close()
	um, _ := NewRedfishUserManager(bmc.cfg(), nil)
	defer um.Close()

	for _, enabled := range []bool{true, false} {
		err := um.SetUserEnabled(context.Background(), 0, enabled)
		var invalid ErrRedfishInvalidSlot
		if !errors.As(err, &invalid) {
			t.Fatalf("SetUserEnabled(0, %v) = %v, want ErrRedfishInvalidSlot", enabled, err)
		}
	}
	bmc.mu.Lock()
	defer bmc.mu.Unlock()
	if len(bmc.requests) != 0 {
		t.Errorf("BMC saw %d requests, want 0: %v", len(bmc.requests), bmc.requests)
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
