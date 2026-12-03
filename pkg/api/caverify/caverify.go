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
	"bytes"
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/objectstorage"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/object"
)

// ErrRevocationUndetermined is returned when no revocation source answered,
// or one failed and none found the certificate revoked. A verify must not
// report Valid on it.
var ErrRevocationUndetermined = errors.New("revocation status could not be determined")

// usageSet is a set of extended key usages keyed so a usage crypto/x509
// names (ExtKeyUsage) and one it does not (UnknownExtKeyUsage, such as the
// TCG tcg-kp-EKCertificate OID) compare alike. A nil usageSet means any usage.
type usageSet map[string]struct{}

// usagesOf returns cert's extended key usages, or nil (any usage) when
// cert names none or names anyExtendedKeyUsage, the way crypto/x509 reads
// an issuer's EKU extension as a constraint on the chain below it.
func usagesOf(cert *x509.Certificate) usageSet {
	if len(cert.ExtKeyUsage) == 0 && len(cert.UnknownExtKeyUsage) == 0 {
		return nil
	}
	set := make(usageSet, len(cert.ExtKeyUsage)+len(cert.UnknownExtKeyUsage))
	for _, u := range cert.ExtKeyUsage {
		if u == x509.ExtKeyUsageAny {
			return nil
		}
		set[fmt.Sprintf("eku:%d", u)] = struct{}{}
	}
	for _, oid := range cert.UnknownExtKeyUsage {
		set["oid:"+oid.String()] = struct{}{}
	}
	return set
}

// chainPermitsLeafUsage reports whether some usage the leaf names is
// permitted by every issuer in chain (chain[0] is the leaf). Unlike
// x509.VerifyOptions.KeyUsages it counts usages crypto/x509 does not name,
// so a TPM endorsement certificate whose only usage is a TCG OID verifies
// under issuers that permit it and fails under issuers that do not.
func chainPermitsLeafUsage(chain []*x509.Certificate) bool {
	if len(chain) == 0 {
		return false
	}
	remaining := usagesOf(chain[0])
	for _, issuer := range chain[1:] {
		allowed := usagesOf(issuer)
		if allowed == nil {
			continue
		}
		if remaining == nil {
			remaining = make(usageSet, len(allowed))
			for u := range allowed {
				remaining[u] = struct{}{}
			}
			continue
		}
		for u := range remaining {
			if _, ok := allowed[u]; !ok {
				delete(remaining, u)
			}
		}
		if len(remaining) == 0 {
			return false
		}
	}
	return true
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

// revocationRecordKey is the key, relative to the issuing CA's object
// store, of the record go-xkms's CA writes when it revokes serial. It is
// unexported: the layout is go-xkms's, and this lookup is a stopgap until
// the go-quicbaas SDK exposes issuer-aware revocation for a CA the daemon
// does not hold (docs/plans/2041.md, Known limit).
func revocationRecordKey(serial *big.Int) string {
	return fmt.Sprintf("revocations/%s.json", serial.Text(10))
}

// Source answers whether cert, issued by the issuer a Resolver matched, is
// revoked. An error means the answer could not be determined.
type Source func(ctx context.Context, cert *x509.Certificate) (bool, error)

// Resolver returns the authoritative revocation source for certificates
// issuer signed, or nil when the platform holds none for that issuer (an
// external root a caller supplied, for example).
type Resolver func(issuer *x509.Certificate) Source

// PlatformCA is the slice of the CA SDK contract verification reads: the
// platform's trust anchors. The issuing CA's revocation answers are read
// through the optional IsRevoked and CRL methods of the same SDK contract.
type PlatformCA interface {
	TrustedRoot() (*x509.Certificate, error)
	TrustedIntermediate() (*x509.Certificate, error)
}

type caCertificater interface {
	CACertificate() (*x509.Certificate, error)
}

type revokedChecker interface {
	IsRevoked(serial *big.Int) (bool, error)
}

type crlPublisher interface {
	CRL(ctx context.Context) ([]byte, error)
}

// issuingCertificate is the certificate the platform's CA signs with: its
// CACertificate, else its intermediate, else its root.
func issuingCertificate(ca PlatformCA) *x509.Certificate {
	if c, ok := ca.(caCertificater); ok {
		if cert, err := c.CACertificate(); err == nil && cert != nil {
			return cert
		}
	}
	if cert, err := ca.TrustedIntermediate(); err == nil && cert != nil {
		return cert
	}
	if cert, err := ca.TrustedRoot(); err == nil && cert != nil {
		return cert
	}
	return nil
}

// PlatformResolver resolves revocation sources for the platform's own CA
// certificates only, matched by their certificate bytes and never by name:
//
//   - certificates the issuing CA signed are answered through the CA SDK
//     contract: its IsRevoked lookup and its published, signature-checked
//     CRL, which survives a restart that the in-memory lookup does not;
//   - certificates the platform's root or intermediate signed when that CA is
//     not the issuing CA are answered from the revocation records it
//     persisted (stores, may be nil).
//
// Every other issuer has no authoritative source and resolves to nil.
func PlatformResolver(ca PlatformCA, stores StoreFor) Resolver {
	if ca == nil {
		return func(*x509.Certificate) Source { return nil }
	}
	issuing := issuingCertificate(ca)
	var held []*x509.Certificate
	if cert, err := ca.TrustedRoot(); err == nil && cert != nil {
		held = append(held, cert)
	}
	if cert, err := ca.TrustedIntermediate(); err == nil && cert != nil {
		held = append(held, cert)
	}
	return func(issuer *x509.Certificate) Source {
		if issuer == nil {
			return nil
		}
		if issuing != nil && bytes.Equal(issuer.Raw, issuing.Raw) {
			return issuingCASource(ca, stores, issuing)
		}
		for _, c := range held {
			if bytes.Equal(issuer.Raw, c.Raw) {
				return recordSource(stores, issuer)
			}
		}
		return nil
	}
}

// issuingCASource answers from the CA's IsRevoked and its CRL: revoked when
// either lists the certificate, undetermined when either fails or neither
// is available.
func issuingCASource(ca PlatformCA, stores StoreFor, issuer *x509.Certificate) Source {
	record := recordSource(stores, issuer)
	return func(ctx context.Context, cert *x509.Certificate) (bool, error) {
		var failures []error
		answered := false
		// The revocation record the CA SDK writes to the issuing CA's own
		// object store survives a reload, like the CRL; an in-memory
		// IsRevoked answer alone does not.
		if stores != nil {
			revoked, err := record(ctx, cert)
			switch {
			case err != nil:
				failures = append(failures, err)
			case revoked:
				return true, nil
			default:
				answered = true
			}
		}
		if c, ok := ca.(revokedChecker); ok {
			revoked, err := c.IsRevoked(cert.SerialNumber)
			switch {
			case err != nil:
				failures = append(failures, fmt.Errorf("ca lookup: %w", err))
			case revoked:
				return true, nil
			default:
				answered = true
			}
		}
		if c, ok := ca.(crlPublisher); ok {
			revoked, published, err := crlLists(ctx, c, issuer, cert.SerialNumber)
			switch {
			case err != nil:
				failures = append(failures, fmt.Errorf("ca crl: %w", err))
			case revoked:
				return true, nil
			case published:
				answered = true
			}
		}
		if len(failures) > 0 {
			return false, errors.Join(failures...)
		}
		if !answered {
			return false, errors.New("the issuing CA offers no revocation lookup")
		}
		return false, nil
	}
}

// crlLists reports whether the CA's published CRL lists serial. published is
// false when the CA has no CRL yet (an empty answer).
func crlLists(ctx context.Context, c crlPublisher, issuer *x509.Certificate, serial *big.Int) (revoked, published bool, err error) {
	der, err := c.CRL(ctx)
	if err != nil {
		return false, false, err
	}
	if len(der) == 0 {
		return false, false, nil
	}
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		return false, false, fmt.Errorf("parse: %w", err)
	}
	if err := crl.CheckSignatureFrom(issuer); err != nil {
		return false, false, fmt.Errorf("signature: %w", err)
	}
	for _, entry := range crl.RevokedCertificateEntries {
		if entry.SerialNumber != nil && entry.SerialNumber.Cmp(serial) == 0 {
			// A revocation stays true whatever the list's age.
			return true, true, nil
		}
	}
	// Absence is only a current answer inside the list's validity interval.
	now := time.Now()
	if now.Before(crl.ThisUpdate) {
		return false, false, fmt.Errorf("crl is not yet valid (thisUpdate %s)", crl.ThisUpdate.UTC().Format(time.RFC3339))
	}
	if !crl.NextUpdate.IsZero() && now.After(crl.NextUpdate) {
		return false, false, fmt.Errorf("crl expired (nextUpdate %s)", crl.NextUpdate.UTC().Format(time.RFC3339))
	}
	return false, true, nil
}

// recordSource answers from the revocation record issuer's CA persisted.
func recordSource(stores StoreFor, issuer *x509.Certificate) Source {
	return func(ctx context.Context, cert *x509.Certificate) (bool, error) {
		if stores == nil {
			return false, fmt.Errorf("no object store for CA %q", issuer.Subject.CommonName)
		}
		store := stores(issuer.Subject.CommonName)
		if store == nil {
			return false, fmt.Errorf("no object store for CA %q", issuer.Subject.CommonName)
		}
		exists, err := store.Exists(ctx, revocationRecordKey(cert.SerialNumber))
		if err != nil {
			return false, fmt.Errorf("revocation record lookup: %w", err)
		}
		return exists, nil
	}
}

// chainRevocation checks every certificate of chain but its trust anchor
// against the source of the certificate that issued it.
func chainRevocation(ctx context.Context, chain []*x509.Certificate, resolve Resolver) (bool, error) {
	for i := 0; i+1 < len(chain); i++ {
		cert, issuer := chain[i], chain[i+1]
		if cert.SerialNumber == nil {
			return false, fmt.Errorf("certificate %q has no serial", cert.Subject.CommonName)
		}
		var source Source
		if resolve != nil {
			source = resolve(issuer)
		}
		if source == nil {
			return false, fmt.Errorf("no authoritative revocation source for issuer %q", issuer.Subject.CommonName)
		}
		revoked, err := source(ctx, cert)
		if err != nil {
			return false, fmt.Errorf("serial %s: %w", cert.SerialNumber.Text(10), err)
		}
		if revoked {
			return true, nil
		}
	}
	return false, nil
}

// ChainsRevocation decides revocation over the verified chains: not revoked
// when at least one chain has no revoked certificate and every answer on it
// was determined; revoked when no chain passes and one has a revoked
// certificate; otherwise ErrRevocationUndetermined.
func ChainsRevocation(ctx context.Context, chains [][]*x509.Certificate, resolve Resolver) (revoked bool, passing []*x509.Certificate, err error) {
	if len(chains) == 0 {
		return false, nil, fmt.Errorf("%w: no verified chain", ErrRevocationUndetermined)
	}
	var failures []error
	for _, chain := range chains {
		r, cerr := chainRevocation(ctx, chain, resolve)
		switch {
		case cerr != nil:
			failures = append(failures, cerr)
		case r:
			revoked = true
		default:
			return false, chain, nil
		}
	}
	if revoked {
		return true, nil, nil
	}
	return false, nil, fmt.Errorf("%w: %w", ErrRevocationUndetermined, errors.Join(failures...))
}

// ParseTrustedRoots parses caller-supplied trust anchors. Each entry is a
// DER certificate or PEM text holding one or more CERTIFICATE blocks (the
// SDK's documented format, base64-encoded on the wire). A malformed entry is
// an error, never silently dropped.
func ParseTrustedRoots(entries [][]byte) ([]*x509.Certificate, error) {
	var roots []*x509.Certificate
	add := func(i int, der []byte) error {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return fmt.Errorf("trusted root %d: %w", i, err)
		}
		// A trust anchor must be a CA: an end-entity certificate among the
		// roots would let Go return a one-certificate chain for that very
		// certificate, and such a chain has no issuer to ask about its
		// revocation.
		if !cert.BasicConstraintsValid || !cert.IsCA {
			return fmt.Errorf("trusted root %d: %q is not a CA certificate", i, cert.Subject.CommonName)
		}
		roots = append(roots, cert)
		return nil
	}
	for i, entry := range entries {
		trimmed := bytes.TrimSpace(entry)
		if !bytes.HasPrefix(trimmed, []byte("-----BEGIN")) {
			if err := add(i, entry); err != nil {
				return nil, err
			}
			continue
		}
		rest := trimmed
		found := 0
		for {
			rest = bytes.TrimLeft(rest, " \t\r\n")
			if len(rest) == 0 {
				break
			}
			// pem.Decode skips forward to the next block it can decode;
			// require the block to start here so a malformed block cannot
			// hide behind a valid one.
			if !bytes.HasPrefix(rest, []byte("-----BEGIN ")) {
				return nil, fmt.Errorf("trusted root %d: malformed PEM", i)
			}
			var block *pem.Block
			var next []byte
			block, next = pem.Decode(rest)
			if block == nil {
				return nil, fmt.Errorf("trusted root %d: malformed PEM", i)
			}
			if consumed := rest[:len(rest)-len(next)]; bytes.Count(consumed, []byte("-----BEGIN ")) != 1 {
				return nil, fmt.Errorf("trusted root %d: malformed PEM", i)
			}
			rest = next
			if block.Type != "CERTIFICATE" {
				return nil, fmt.Errorf("trusted root %d: PEM block %q is not a CERTIFICATE", i, block.Type)
			}
			if err := add(i, block.Bytes); err != nil {
				return nil, err
			}
			found++
		}
		if found == 0 {
			return nil, fmt.Errorf("trusted root %d: no certificate", i)
		}
	}
	return roots, nil
}

// Request is one certificate verification.
type Request struct {
	Cert             *x509.Certificate
	TrustedRoots     []*x509.Certificate
	VerifyExpiration bool
	VerifyRevocation bool
}

// Result is the verdict every transport reports.
type Result struct {
	Valid    bool
	Revoked  bool
	Chain    []string
	Errors   []string
	Warnings []string
	// RevocationErr is why revocation was undetermined, for the server log.
	RevocationErr error
}

// Verify verifies req.Cert against the platform CA's root and intermediate
// plus req.TrustedRoots. A chain counts only when the leaf's usages are
// permitted by every issuer on it (TCG usages included) and, when
// revocation is requested, when none of its certificates below the anchor
// is revoked by an authoritative source (resolve; nil uses
// PlatformResolver(ca, nil)).
// Chains returns cert's verified chains to the platform CA's root (through
// its intermediate) or to one of extraRoots, keeping only chains on which
// every issuer permits a usage the leaf names. crypto/x509 is asked for any
// usage and the usages are checked here, per chain, so the TCG OIDs it
// cannot request (tcg-kp-EKCertificate and the like) are counted too.
func Chains(ca PlatformCA, extraRoots []*x509.Certificate, cert *x509.Certificate) ([][]*x509.Certificate, error) {
	roots := x509.NewCertPool()
	intermediates := x509.NewCertPool()
	if ca != nil {
		if root, err := ca.TrustedRoot(); err == nil && root != nil {
			roots.AddCert(root)
		}
		if inter, err := ca.TrustedIntermediate(); err == nil && inter != nil {
			intermediates.AddCert(inter)
		}
	}
	for _, root := range extraRoots {
		roots.AddCert(root)
	}
	all, err := cert.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   time.Now(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return nil, err
	}
	var chains [][]*x509.Certificate
	for _, chain := range all {
		if chainPermitsLeafUsage(chain) {
			chains = append(chains, chain)
		}
	}
	if len(chains) == 0 {
		return nil, x509.CertificateInvalidError{Cert: cert, Reason: x509.IncompatibleUsage}
	}
	return chains, nil
}

// LeafRevocation asks the platform CA certificate that signed cert whether
// cert is revoked, without building a chain: it serves a leaf whose chain
// does not verify. The issuer is authenticated by cert's signature, and only
// the resolver's sources answer. It returns an error when no platform
// certificate signed cert or the issuer's lookup fails.
func LeafRevocation(ctx context.Context, ca PlatformCA, resolve Resolver, cert *x509.Certificate) (bool, error) {
	if ca == nil || cert == nil || cert.SerialNumber == nil {
		return false, fmt.Errorf("%w: no platform issuer", ErrRevocationUndetermined)
	}
	if resolve == nil {
		resolve = PlatformResolver(ca, nil)
	}
	var candidates []*x509.Certificate
	if c := issuingCertificate(ca); c != nil {
		candidates = append(candidates, c)
	}
	if c, err := ca.TrustedIntermediate(); err == nil && c != nil {
		candidates = append(candidates, c)
	}
	if c, err := ca.TrustedRoot(); err == nil && c != nil {
		candidates = append(candidates, c)
	}
	for _, issuer := range candidates {
		if !bytes.Equal(cert.RawIssuer, issuer.RawSubject) || cert.CheckSignatureFrom(issuer) != nil {
			continue
		}
		source := resolve(issuer)
		if source == nil {
			continue
		}
		return source(ctx, cert)
	}
	return false, fmt.Errorf("%w: no platform issuer signed the certificate", ErrRevocationUndetermined)
}

func Verify(ctx context.Context, ca PlatformCA, resolve Resolver, req Request) Result {
	var res Result
	if resolve == nil {
		resolve = PlatformResolver(ca, nil)
	}
	chains, verifyErr := Chains(ca, req.TrustedRoots, req.Cert)
	if verifyErr != nil {
		res.Errors = append(res.Errors, verifyErr.Error())
	}

	if req.VerifyExpiration {
		now := time.Now()
		if now.Before(req.Cert.NotBefore) {
			res.Warnings = append(res.Warnings, "certificate is not yet valid")
		} else if now.After(req.Cert.NotAfter) {
			res.Errors = append(res.Errors, "certificate has expired")
		}
	}

	reported := chains
	if req.VerifyRevocation && verifyErr == nil {
		revoked, passing, err := ChainsRevocation(ctx, chains, resolve)
		switch {
		case revoked:
			res.Revoked = true
			res.Errors = append(res.Errors, "certificate has been revoked")
		case err != nil:
			res.RevocationErr = err
			res.Errors = append(res.Errors, ErrRevocationUndetermined.Error())
		default:
			reported = [][]*x509.Certificate{passing}
		}
	} else if req.VerifyRevocation {
		// The chain did not verify (expired, unknown usage, ...), so the
		// verdict is already invalid; still report a revocation the leaf's
		// own platform issuer knows of, so callers reading the revoked flag
		// are not told a revoked certificate is unrevoked.
		if revoked, err := LeafRevocation(ctx, ca, resolve, req.Cert); err == nil && revoked {
			res.Revoked = true
			res.Errors = append(res.Errors, "certificate has been revoked")
		}
	}

	if len(reported) > 0 {
		for _, c := range reported[0] {
			res.Chain = append(res.Chain, hex.EncodeToString(c.SerialNumber.Bytes()))
		}
	}
	res.Valid = len(res.Errors) == 0
	return res
}
