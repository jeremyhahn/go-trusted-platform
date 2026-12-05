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
	"bytes"
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"testing"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
)

// fakeQRDBStore is a map-backed qrdb KVStore with no guarded create. The
// embedded nil interface panics on any method the DAO is not expected to call.
type fakeQRDBStore struct {
	quicbaassdk.QRDBKVStore

	mu   sync.Mutex
	data map[string][]byte
	puts map[string]int
}

func newFakeQRDBStore() *fakeQRDBStore {
	return &fakeQRDBStore{data: map[string][]byte{}, puts: map[string]int{}}
}

func (s *fakeQRDBStore) Put(_ context.Context, key string, value []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data[key] = bytes.Clone(value)
	s.puts[key]++
	return nil
}

func (s *fakeQRDBStore) Get(_ context.Context, key string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.data[key]
	if !ok {
		return nil, nil
	}
	return bytes.Clone(v), nil
}

func (s *fakeQRDBStore) Delete(_ context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.data, key)
	return nil
}

func (s *fakeQRDBStore) sortedKeys(prefix string) []string {
	keys := make([]string, 0, len(s.data))
	for k := range s.data {
		if strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

func (s *fakeQRDBStore) Scan(_ context.Context, prefix string, fn func(key string, value []byte) error) error {
	s.mu.Lock()
	keys := s.sortedKeys(prefix)
	vals := make([][]byte, len(keys))
	for i, k := range keys {
		vals[i] = bytes.Clone(s.data[k])
	}
	s.mu.Unlock()
	for i, k := range keys {
		if err := fn(k, vals[i]); err != nil {
			return err
		}
	}
	return nil
}

func (s *fakeQRDBStore) List(_ context.Context, prefix string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sortedKeys(prefix), nil
}

func (s *fakeQRDBStore) Exists(_ context.Context, key string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.data[key]
	return ok, nil
}

// indexRegistrar supplies RegisterEntityIndexes (returning nil) for an index
// definition type I that is only ever inferred: the quicbaas SDK does not
// re-export qrdb's EntityIndex, and this package does not import go-qrdb.
type indexRegistrar[I any] struct{}

func (indexRegistrar[I]) RegisterEntityIndexes(string, []I) error { return nil }

// indexedFake and indexedGuarded put indexRegistrar's method one level above
// the nil interface's, so it is the one promoted.
type indexedFake[I any] struct {
	*fakeQRDBStore
	indexRegistrar[I]
}

type indexedGuarded[I any] struct {
	*guardedQRDBStore
	indexRegistrar[I]
}

// I is inferred from the method expression of the SDK interface.
func fakeAsStore[I any](s *fakeQRDBStore, _ func(quicbaassdk.QRDBKVStore, string, []I) error) quicbaassdk.QRDBKVStore {
	return any(indexedFake[I]{fakeQRDBStore: s}).(quicbaassdk.QRDBKVStore)
}

func guardedAsStore[I any](s *guardedQRDBStore, _ func(quicbaassdk.QRDBKVStore, string, []I) error) quicbaassdk.QRDBKVStore {
	return any(indexedGuarded[I]{guardedQRDBStore: s}).(quicbaassdk.QRDBKVStore)
}

func (s *fakeQRDBStore) asStore() quicbaassdk.QRDBKVStore {
	return fakeAsStore(s, quicbaassdk.QRDBKVStore.RegisterEntityIndexes)
}

func (s *guardedQRDBStore) asStore() quicbaassdk.QRDBKVStore {
	return guardedAsStore(s, quicbaassdk.QRDBKVStore.RegisterEntityIndexes)
}

func (s *fakeQRDBStore) putCount(key string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.puts[key]
}

// guardedQRDBStore adds the guarded writes the qrdb DAO's SaveIfAbsent needs.
type guardedQRDBStore struct {
	*fakeQRDBStore

	putIfAbsentCalls int
	loseNext         bool
}

func newGuardedQRDBStore() *guardedQRDBStore {
	return &guardedQRDBStore{fakeQRDBStore: newFakeQRDBStore()}
}

func (s *guardedQRDBStore) PutIfAbsent(_ context.Context, key string, value []byte) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.putIfAbsentCalls++
	if s.loseNext {
		// Another writer created the key between the read and this call.
		s.loseNext = false
		return false, nil
	}
	if _, ok := s.data[key]; ok {
		return false, nil
	}
	s.data[key] = bytes.Clone(value)
	return true, nil
}

func (s *guardedQRDBStore) CompareAndDelete(_ context.Context, key string, expected []byte) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := s.data[key]; ok && bytes.Equal(v, expected) {
		delete(s.data, key)
		return true, nil
	}
	return false, nil
}

func (s *guardedQRDBStore) CompareAndSwap(_ context.Context, key string, expected, next []byte) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := s.data[key]; ok && bytes.Equal(v, expected) {
		s.data[key] = bytes.Clone(next)
		return true, nil
	}
	return false, nil
}

func newTestQRDBFactory(t *testing.T) (*QRDBFactory, *guardedQRDBStore) {
	t.Helper()
	objects, err := NewFactory(newMockObjectStorage())
	if err != nil {
		t.Fatalf("NewFactory: %v", err)
	}
	store := newGuardedQRDBStore()
	f, err := NewQRDBFactory(store.asStore(), objects)
	if err != nil {
		t.Fatalf("NewQRDBFactory: %v", err)
	}
	// The qrdb DAO codecs are behind build tags (codec_json); the Makefile's
	// test targets set them, a bare `go test` does not.
	if _, err := f.CertificateDAO(); err != nil && strings.Contains(err.Error(), "not supported in this build") {
		t.Skipf("qrdb DAO codec not built in (run with the Makefile tags): %v", err)
	}
	return f, store
}

func TestQRDBFactory_RefusesStoreWithoutGuardedCreate(t *testing.T) {
	objects, err := NewFactory(newMockObjectStorage())
	if err != nil {
		t.Fatalf("NewFactory: %v", err)
	}
	_, err = NewQRDBFactory(newFakeQRDBStore().asStore(), objects)
	if !errors.Is(err, ErrGuardedCreateUnavailable) {
		t.Fatalf("err = %v, want ErrGuardedCreateUnavailable", err)
	}
	var awe AtomicWriteUnsupportedError
	if !errors.As(err, &awe) {
		t.Fatalf("err = %v, want it to wrap AtomicWriteUnsupportedError", err)
	}
	if _, err := NewQRDBFactory(nil, objects); !errors.As(err, new(NilStorageError)) {
		t.Fatalf("nil store: err = %v, want NilStorageError", err)
	}
}

func TestQRDBFactory_AccountCreateUsesSaveIfAbsent(t *testing.T) {
	f, store := newTestQRDBFactory(t)
	dao, err := f.AccountDAO()
	if err != nil {
		t.Fatalf("AccountDAO: %v", err)
	}
	ctx := context.Background()
	acct := &trustedca.ACMEAccountEntity{ID: 41, Key: "jwk", Status: "valid", Contact: []string{"mailto:a@example.com"}}
	if err := dao.Save(ctx, acct); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if store.putIfAbsentCalls != 1 || store.putCount("acme_accounts/41") != 0 {
		t.Fatalf("PutIfAbsent=%d Put=%d, want 1 and 0", store.putIfAbsentCalls, store.putCount("acme_accounts/41"))
	}
	got, err := dao.Get(ctx, 41)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.Key != "jwk" || got.Status != "valid" || len(got.Contact) != 1 || got.Contact[0] != acct.Contact[0] {
		t.Fatalf("Get = %+v, want %+v", got, acct)
	}
}

func TestQRDBFactory_AccountCreateWithZeroIDAssignsID(t *testing.T) {
	f, store := newTestQRDBFactory(t)
	dao, err := f.AccountDAO()
	if err != nil {
		t.Fatalf("AccountDAO: %v", err)
	}
	acct := &trustedca.ACMEAccountEntity{Key: "jwk"}
	if err := dao.Save(context.Background(), acct); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if acct.ID == 0 || store.putIfAbsentCalls != 1 {
		t.Fatalf("ID=%d PutIfAbsent=%d, want an assigned ID and 1 guarded create", acct.ID, store.putIfAbsentCalls)
	}
}

func TestQRDBFactory_OrderCreateUsesSaveIfAbsent(t *testing.T) {
	f, store := newTestQRDBFactory(t)
	dao, err := f.OrderDAO(7)
	if err != nil {
		t.Fatalf("OrderDAO: %v", err)
	}
	ctx := context.Background()
	order := &trustedca.ACMEOrderEntity{ID: 9, Status: "pending", Finalize: "https://ca/finalize/9"}
	if err := dao.Save(ctx, order); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if store.putIfAbsentCalls != 1 || store.putCount("acme_orders_7/9") != 0 {
		t.Fatalf("PutIfAbsent=%d Put=%d, want 1 and 0", store.putIfAbsentCalls, store.putCount("acme_orders_7/9"))
	}
	got, err := dao.Get(ctx, 9)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.Status != "pending" || got.Finalize != order.Finalize {
		t.Fatalf("Get = %+v, want %+v", got, order)
	}
}

func TestQRDBFactory_AuthorizationCreateUsesSaveIfAbsent(t *testing.T) {
	f, store := newTestQRDBFactory(t)
	dao, err := f.AuthorizationDAO(7)
	if err != nil {
		t.Fatalf("AuthorizationDAO: %v", err)
	}
	ctx := context.Background()
	authz := &trustedca.ACMEAuthorizationEntity{ID: 3, Status: "pending", Expires: "2027-01-01T00:00:00Z", AccountID: 7}
	if err := dao.Save(ctx, authz); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if store.putIfAbsentCalls != 1 || store.putCount("acme_authorizations_7/3") != 0 {
		t.Fatalf("PutIfAbsent=%d Put=%d, want 1 and 0", store.putIfAbsentCalls, store.putCount("acme_authorizations_7/3"))
	}
	got, err := dao.Get(ctx, 3)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.Status != "pending" || got.Expires != authz.Expires || got.AccountID != 7 {
		t.Fatalf("Get = %+v, want %+v", got, authz)
	}
}

func TestQRDBFactory_CreateRaceIsConflict(t *testing.T) {
	f, store := newTestQRDBFactory(t)
	dao, err := f.AccountDAO()
	if err != nil {
		t.Fatalf("AccountDAO: %v", err)
	}
	store.loseNext = true
	err = dao.Save(context.Background(), &trustedca.ACMEAccountEntity{ID: 5})
	var conflict ACMECreateConflictError
	if !errors.As(err, &conflict) {
		t.Fatalf("err = %v, want ACMECreateConflictError", err)
	}
	if conflict.ID != 5 || conflict.EntityType != "account" {
		t.Fatalf("conflict = %+v, want account 5", conflict)
	}
	if !strings.Contains(conflict.Error(), "account") || !strings.Contains(conflict.Error(), "5") {
		t.Fatalf("message %q does not name the entity type and ID", conflict.Error())
	}
}

func TestQRDBFactory_UpdateOfStoredEntityUsesSave(t *testing.T) {
	f, store := newTestQRDBFactory(t)
	dao, err := f.AccountDAO()
	if err != nil {
		t.Fatalf("AccountDAO: %v", err)
	}
	ctx := context.Background()
	acct := &trustedca.ACMEAccountEntity{ID: 8, Status: "valid"}
	if err := dao.Save(ctx, acct); err != nil {
		t.Fatalf("create: %v", err)
	}
	acct.Status = "deactivated"
	if err := dao.Save(ctx, acct); err != nil {
		t.Fatalf("update: %v", err)
	}
	if store.putIfAbsentCalls != 1 || store.putCount("acme_accounts/8") != 1 {
		t.Fatalf("PutIfAbsent=%d Put=%d, want 1 and 1", store.putIfAbsentCalls, store.putCount("acme_accounts/8"))
	}
	got, err := dao.Get(ctx, 8)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.Status != "deactivated" {
		t.Fatalf("Status = %q, want deactivated", got.Status)
	}
}

func TestQRDBFactory_OrdersScopedPerAccount(t *testing.T) {
	f, _ := newTestQRDBFactory(t)
	ctx := context.Background()
	one, err := f.OrderDAO(1)
	if err != nil {
		t.Fatalf("OrderDAO(1): %v", err)
	}
	two, err := f.OrderDAO(2)
	if err != nil {
		t.Fatalf("OrderDAO(2): %v", err)
	}
	for id := uint64(1); id <= 3; id++ {
		if err := one.Save(ctx, &trustedca.ACMEOrderEntity{ID: id, Status: "pending"}); err != nil {
			t.Fatalf("Save: %v", err)
		}
	}
	page, err := two.Page(ctx, trustedca.DAOPageQuery{Page: 1, PageSize: 10})
	if err != nil {
		t.Fatalf("Page: %v", err)
	}
	if len(page.Entities) != 0 || page.Total != 0 {
		t.Fatalf("account 2 paged %d orders (total %d), want none", len(page.Entities), page.Total)
	}
	if _, err := two.Get(ctx, 1); !quicbaassdk.IsDAONotFound(err) {
		t.Fatalf("account 2 Get(1) err = %v, want not found", err)
	}
}

func TestQRDBFactory_PageUsesDAOPaging(t *testing.T) {
	f, _ := newTestQRDBFactory(t)
	dao, err := f.AccountDAO()
	if err != nil {
		t.Fatalf("AccountDAO: %v", err)
	}
	ctx := context.Background()
	for id := uint64(1); id <= 5; id++ {
		if err := dao.Save(ctx, &trustedca.ACMEAccountEntity{ID: id}); err != nil {
			t.Fatalf("Save: %v", err)
		}
	}
	q := trustedca.DAOPageQuery{Page: 2, PageSize: 2}
	first, err := dao.Page(ctx, q)
	if err != nil {
		t.Fatalf("Page: %v", err)
	}
	if len(first.Entities) != 2 || first.Total != 5 || !first.HasMore {
		t.Fatalf("page 2 = %d entities, total %d, more %v; want 2, 5, true", len(first.Entities), first.Total, first.HasMore)
	}
	again, err := dao.Page(ctx, q)
	if err != nil {
		t.Fatalf("Page again: %v", err)
	}
	for i := range first.Entities {
		if first.Entities[i].ID != again.Entities[i].ID {
			t.Fatalf("page order not stable: %d vs %d", first.Entities[i].ID, again.Entities[i].ID)
		}
	}
}

func TestQRDBFactory_DelegatesChallengeNonceEAB(t *testing.T) {
	f, _ := newTestQRDBFactory(t)
	ch, err := f.ChallengeDAO(1)
	if err != nil {
		t.Fatalf("ChallengeDAO: %v", err)
	}
	if _, ok := ch.(*genericDAO[*trustedca.ACMEChallengeEntity]); !ok {
		t.Fatalf("ChallengeDAO = %T, want the object-store DAO", ch)
	}
	nonce, err := f.NonceDAO()
	if err != nil {
		t.Fatalf("NonceDAO: %v", err)
	}
	if _, ok := nonce.(*genericDAO[*trustedca.ACMENonceEntity]); !ok {
		t.Fatalf("NonceDAO = %T, want the object-store DAO", nonce)
	}
	eab, err := f.ExternalAccountBindingDAO()
	if err != nil {
		t.Fatalf("ExternalAccountBindingDAO: %v", err)
	}
	if _, ok := eab.(*genericDAO[*trustedca.ACMEExternalAccountBinding]); !ok {
		t.Fatalf("ExternalAccountBindingDAO = %T, want the object-store DAO", eab)
	}
	if _, err := f.ChallengeDAO(0); err == nil {
		t.Fatal("ChallengeDAO(0) succeeded, want the object-store refusal")
	}
}

func TestQRDBFactory_ZeroAccountIDRefused(t *testing.T) {
	f, _ := newTestQRDBFactory(t)
	var invalid trustedca.DAOInvalidEntityIDError
	if _, err := f.OrderDAO(0); !errors.As(err, &invalid) {
		t.Fatalf("OrderDAO(0) err = %v, want DAOInvalidEntityIDError", err)
	}
	if _, err := f.AuthorizationDAO(0); !errors.As(err, &invalid) {
		t.Fatalf("AuthorizationDAO(0) err = %v, want DAOInvalidEntityIDError", err)
	}
}

func TestQRDBFactory_CertificateDAOIsPlainQRDB(t *testing.T) {
	f, store := newTestQRDBFactory(t)
	dao, err := f.CertificateDAO()
	if err != nil {
		t.Fatalf("CertificateDAO: %v", err)
	}
	if err := dao.Save(context.Background(), &trustedca.ACMECertificateEntity{ID: 2}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if store.putIfAbsentCalls != 0 || store.putCount("acme_certificates/2") != 1 {
		t.Fatalf("PutIfAbsent=%d Put=%d, want 0 and 1", store.putIfAbsentCalls, store.putCount("acme_certificates/2"))
	}
}
