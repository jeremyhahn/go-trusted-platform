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
	"fmt"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
)

// Compile-time interface check.
var _ trustedca.ACMEStorageFactory = (*QRDBFactory)(nil)

// guardedCreator is the guarded-write capability the qrdb DAO's SaveIfAbsent
// asserts for (go-qrdb kvstore.AtomicKVStore). It is declared here because
// this package may not import go-qrdb directly. A store missing any of the
// three methods is refused by SaveIfAbsent, so the factory refuses it too.
type guardedCreator interface {
	PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error)
	CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error)
	CompareAndSwap(ctx context.Context, key string, expected, next []byte) (bool, error)
}

// QRDBFactory implements trustedca.ACMEStorageFactory over a qrdb KVStore.
//
// Account, order, authorization and certificate DAOs are qrdb GenericDAOs
// (quicbaassdk.NewDAO), so Page, Count and the index queries are the qrdb
// DAO's own: this path does no in-memory paging. Every create of an account,
// order or authorization goes through SaveIfAbsent (see createOnceDAO).
// Challenges, nonces and external account bindings stay on the object-store
// Factory.
//
// System tenant only. A tenant gets its own qrdb database from row 1 (#2412),
// never a key prefix. No serve.go or app.go caller switches to this factory
// until the SDK's DataStore() offers PutIfAbsent.
type QRDBFactory struct {
	store   quicbaassdk.QRDBKVStore
	objects *Factory
}

// NewQRDBFactory returns a QRDBFactory over store, delegating challenges,
// nonces and external account bindings to objects. It refuses a nil store or
// objects factory with NilStorageError, and a store with no guarded create
// with ErrGuardedCreateUnavailable.
func NewQRDBFactory(store quicbaassdk.QRDBKVStore, objects *Factory) (*QRDBFactory, error) {
	if store == nil || objects == nil {
		return nil, NilStorageError{}
	}
	if _, ok := store.(guardedCreator); !ok {
		return nil, ErrGuardedCreateUnavailable
	}
	return &QRDBFactory{store: store, objects: objects}, nil
}

// AccountDAO returns the ACME account DAO; creates go through SaveIfAbsent.
func (f *QRDBFactory) AccountDAO() (trustedca.GenericDAO[*trustedca.ACMEAccountEntity], error) {
	inner, err := quicbaassdk.NewDAO(f.store, "acme_accounts",
		func() *trustedca.ACMEAccountEntity { return &trustedca.ACMEAccountEntity{} })
	if err != nil {
		return nil, err
	}
	return newCreateOnceDAO(inner, "account"), nil
}

// OrderDAO returns the ACME order DAO of one account; creates go through
// SaveIfAbsent.
func (f *QRDBFactory) OrderDAO(accountID uint64) (trustedca.GenericDAO[*trustedca.ACMEOrderEntity], error) {
	if accountID == 0 {
		return nil, trustedca.DAOInvalidEntityIDError{
			EntityType: "order",
			Reason:     "account ID must be non-zero",
		}
	}
	inner, err := quicbaassdk.NewDAO(f.store, fmt.Sprintf("acme_orders_%d", accountID),
		func() *trustedca.ACMEOrderEntity { return &trustedca.ACMEOrderEntity{} })
	if err != nil {
		return nil, err
	}
	return newCreateOnceDAO(inner, "order"), nil
}

// AuthorizationDAO returns the ACME authorization DAO of one account; creates
// go through SaveIfAbsent.
func (f *QRDBFactory) AuthorizationDAO(accountID uint64) (trustedca.GenericDAO[*trustedca.ACMEAuthorizationEntity], error) {
	if accountID == 0 {
		return nil, trustedca.DAOInvalidEntityIDError{
			EntityType: "authorization",
			Reason:     "account ID must be non-zero",
		}
	}
	inner, err := quicbaassdk.NewDAO(f.store, fmt.Sprintf("acme_authorizations_%d", accountID),
		func() *trustedca.ACMEAuthorizationEntity { return &trustedca.ACMEAuthorizationEntity{} })
	if err != nil {
		return nil, err
	}
	return newCreateOnceDAO(inner, "authorization"), nil
}

// CertificateDAO returns the plain qrdb DAO for ACME certificates.
func (f *QRDBFactory) CertificateDAO() (trustedca.GenericDAO[*trustedca.ACMECertificateEntity], error) {
	return quicbaassdk.NewDAO(f.store, "acme_certificates",
		func() *trustedca.ACMECertificateEntity { return &trustedca.ACMECertificateEntity{} })
}

// ChallengeDAO delegates to the object-store Factory.
func (f *QRDBFactory) ChallengeDAO(accountID uint64) (trustedca.GenericDAO[*trustedca.ACMEChallengeEntity], error) {
	return f.objects.ChallengeDAO(accountID)
}

// NonceDAO delegates to the object-store Factory.
func (f *QRDBFactory) NonceDAO() (trustedca.GenericDAO[*trustedca.ACMENonceEntity], error) {
	return f.objects.NonceDAO()
}

// ExternalAccountBindingDAO delegates to the object-store Factory (row 5, #2416).
func (f *QRDBFactory) ExternalAccountBindingDAO() (trustedca.GenericDAO[*trustedca.ACMEExternalAccountBinding], error) {
	return f.objects.ExternalAccountBindingDAO()
}
