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

// Package caverify holds the certificate verification decisions every CA
// transport (daemon gRPC, REST, QUIC, pkg/api/grpc) shares, so one
// certificate gets one verdict whichever transport asks (docs/SPEC.md: the
// same operation answers the same on every transport).
//
// Two decisions live here:
//
//   - KeyUsages: the extended key usages a chain must permit, so a leaf
//     verifies for any purpose it names only when every issuer above it
//     permits that same purpose.
//   - RevocationStatus: the revocation verdict from the CA's own lookup and
//     the record the issuing CA persisted through its per-CA object store,
//     failing closed when no source answered.
package caverify

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/objectstorage"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/object"
)

// ErrRevocationUndetermined is returned when no revocation source answered,
// or one failed and none found the certificate revoked. A verify must not
// report Valid on it.
var ErrRevocationUndetermined = errors.New("revocation status could not be determined")

// knownKeyUsages is every specific extended key usage crypto/x509 names
// (anyExtendedKeyUsage excluded: passing it skips the chain check).
var knownKeyUsages = []x509.ExtKeyUsage{
	x509.ExtKeyUsageServerAuth,
	x509.ExtKeyUsageClientAuth,
	x509.ExtKeyUsageCodeSigning,
	x509.ExtKeyUsageEmailProtection,
	x509.ExtKeyUsageIPSECEndSystem,
	x509.ExtKeyUsageIPSECTunnel,
	x509.ExtKeyUsageIPSECUser,
	x509.ExtKeyUsageTimeStamping,
	x509.ExtKeyUsageOCSPSigning,
	x509.ExtKeyUsageMicrosoftServerGatedCrypto,
	x509.ExtKeyUsageNetscapeServerGatedCrypto,
	x509.ExtKeyUsageMicrosoftCommercialCodeSigning,
	x509.ExtKeyUsageMicrosoftKernelCodeSigning,
}

// KeyUsages returns the VerifyOptions.KeyUsages for leaf: the specific
// purposes the leaf names, or every specific purpose when the leaf names
// none or anyExtendedKeyUsage. crypto/x509 then accepts a chain only when
// at least one of them is permitted by every certificate in it, so a
// code-signing leaf under a client-auth-only intermediate does not verify.
// It never returns ExtKeyUsageAny, which would skip that check.
func KeyUsages(leaf *x509.Certificate) []x509.ExtKeyUsage {
	if leaf == nil || len(leaf.ExtKeyUsage) == 0 {
		return append([]x509.ExtKeyUsage(nil), knownKeyUsages...)
	}
	usages := make([]x509.ExtKeyUsage, 0, len(leaf.ExtKeyUsage))
	for _, u := range leaf.ExtKeyUsage {
		if u == x509.ExtKeyUsageAny {
			return append([]x509.ExtKeyUsage(nil), knownKeyUsages...)
		}
		usages = append(usages, u)
	}
	return usages
}

// RecordStore reads a CA's persisted objects. The per-CA object store the
// CA writes through (pkg/store/object.ObjStoreAdapter) satisfies it.
type RecordStore interface {
	Exists(ctx context.Context, key string) (bool, error)
}

// StoreFor returns the object store the CA with common name cn writes its
// records to.
type StoreFor func(cn string) RecordStore

// CARoot is the per-CA object store path CAStoreFactory configures for the
// CA named cn: <platformDir>/ca/<cn>.
func CARoot(platformDir, cn string) string {
	return fmt.Sprintf("%s/ca/%s", platformDir, cn)
}

// CAStores returns the locator for the per-CA object stores CAStoreFactory
// builds over client: the same adapter, path prefix and namespace the CA
// writes its revocation records through. It returns nil for a nil client.
func CAStores(client objectstorage.Client, platformDir string) StoreFor {
	if client == nil {
		return nil
	}
	return func(cn string) RecordStore {
		store := object.NewObjStoreAdapter(client)
		// Configure only records the path; it cannot fail.
		_ = store.Configure(map[string]string{"path": CARoot(platformDir, cn)})
		return store
	}
}

// RevocationRecordKey is the key, relative to the issuing CA's object
// store, of the record go-xkms's CA writes when it revokes serial.
func RevocationRecordKey(serial *big.Int) string {
	return fmt.Sprintf("revocations/%s.json", serial.Text(10))
}

// RevocationStatus decides whether cert is revoked from two sources: the
// CA's own lookup (checker, may be nil) and the record its issuer persisted
// in the issuing CA's object store (stores, may be nil; the issuer is
// named by cert's Issuer common name).
//
// It returns true as soon as either source finds the certificate revoked.
// Otherwise it returns ErrRevocationUndetermined when a source failed or
// when neither source was available, and false with no error only when at
// least one source answered and none failed.
func RevocationStatus(ctx context.Context, cert *x509.Certificate, checker func(*big.Int) (bool, error), stores StoreFor) (bool, error) {
	if cert == nil || cert.SerialNumber == nil {
		return false, fmt.Errorf("%w: no certificate serial", ErrRevocationUndetermined)
	}
	var failures []error
	answered := false
	if checker != nil {
		revoked, err := checker(cert.SerialNumber)
		switch {
		case err != nil:
			failures = append(failures, fmt.Errorf("ca lookup: %w", err))
		case revoked:
			return true, nil
		default:
			answered = true
		}
	}
	if stores != nil {
		store := stores(cert.Issuer.CommonName)
		if store == nil {
			failures = append(failures, fmt.Errorf("no object store for issuing CA %q", cert.Issuer.CommonName))
		} else {
			exists, err := store.Exists(ctx, RevocationRecordKey(cert.SerialNumber))
			switch {
			case err != nil:
				failures = append(failures, fmt.Errorf("revocation record lookup: %w", err))
			case exists:
				return true, nil
			default:
				answered = true
			}
		}
	}
	if len(failures) > 0 {
		return false, fmt.Errorf("%w: %w", ErrRevocationUndetermined, errors.Join(failures...))
	}
	if !answered {
		return false, fmt.Errorf("%w: no revocation source is available", ErrRevocationUndetermined)
	}
	return false, nil
}
