package caverify

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"slices"
	"testing"
	"time"
)

// tcgEKCertificate is the TCG EK certificate key purpose (2.23.133.8.1).
var tcgEKCertificate = asn1.ObjectIdentifier{2, 23, 133, 8, 1}

type testCert struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

var serialCounter int64 = 1000

func issue(t *testing.T, cn string, parent *testCert, isCA bool, eku []x509.ExtKeyUsage, unknown []asn1.ObjectIdentifier) *testCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	serialCounter++
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serialCounter),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		ExtKeyUsage:           eku,
		UnknownExtKeyUsage:    unknown,
	}
	if isCA {
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	} else {
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
	}
	signerCert, signerKey := tmpl, key
	if parent != nil {
		signerCert, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatalf("CreateCertificate %s: %v", cn, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate %s: %v", cn, err)
	}
	return &testCert{cert: cert, key: key}
}

// fakeCA is a platform CA whose issuing certificate is issuing and whose
// in-memory IsRevoked answers from revoked.
type fakeCA struct {
	root, inter, issuing *x509.Certificate
	revoked              map[string]bool
}

func (f *fakeCA) TrustedRoot() (*x509.Certificate, error) { return f.root, nil }
func (f *fakeCA) TrustedIntermediate() (*x509.Certificate, error) {
	if f.inter == nil {
		return nil, errors.New("no intermediate")
	}
	return f.inter, nil
}
func (f *fakeCA) CACertificate() (*x509.Certificate, error) { return f.issuing, nil }
func (f *fakeCA) IsRevoked(serial *big.Int) (bool, error) {
	return f.revoked[serial.String()], nil
}

type fakeStore map[string]bool

func (s fakeStore) Exists(_ context.Context, key string) (bool, error) { return s[key], nil }

func storesOf(byCN map[string]fakeStore) StoreFor {
	return func(cn string) RecordStore {
		if s, ok := byCN[cn]; ok {
			return s
		}
		return fakeStore{}
	}
}

func TestVerify_RevokedIntermediateRevokesLeaf(t *testing.T) {
	root := issue(t, "Platform Root", nil, true, nil, nil)
	inter := issue(t, "Platform Intermediate", root, true, nil, nil)
	leaf := issue(t, "leaf.example.com", inter, false, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, nil)
	ca := &fakeCA{root: root.cert, inter: inter.cert, issuing: inter.cert}

	req := Request{Cert: leaf.cert, VerifyRevocation: true}

	clean := Verify(context.Background(), ca, PlatformResolver(ca, storesOf(nil)), req)
	if !clean.Valid || clean.Revoked {
		t.Fatalf("no revocation: Valid=%v Revoked=%v errors=%v, want valid", clean.Valid, clean.Revoked, clean.Errors)
	}

	// Only the intermediate is revoked, recorded in the root's store; the
	// leaf itself is in good standing with the intermediate.
	stores := storesOf(map[string]fakeStore{
		"Platform Root": {RevocationRecordKey(inter.cert.SerialNumber): true},
	})
	res := Verify(context.Background(), ca, PlatformResolver(ca, stores), req)
	if res.Valid || !res.Revoked {
		t.Fatalf("revoked intermediate: Valid=%v Revoked=%v errors=%v, want revoked", res.Valid, res.Revoked, res.Errors)
	}
}

func TestVerify_ExternalRootRevocationIsUndetermined(t *testing.T) {
	platformRoot := issue(t, "Platform Root", nil, true, nil, nil)
	extRoot := issue(t, "External Root", nil, true, nil, nil)
	leaf := issue(t, "ext.example.com", extRoot, false, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, nil)
	ca := &fakeCA{root: platformRoot.cert, issuing: platformRoot.cert}
	// A store that would answer "not revoked" for anything must not be
	// taken as the external issuer's answer.
	stores := storesOf(map[string]fakeStore{"External Root": {}})

	res := Verify(context.Background(), ca, PlatformResolver(ca, stores), Request{
		Cert: leaf.cert, TrustedRoots: []*x509.Certificate{extRoot.cert}, VerifyRevocation: true,
	})
	if res.Valid || res.Revoked {
		t.Fatalf("Valid=%v Revoked=%v errors=%v, want undetermined", res.Valid, res.Revoked, res.Errors)
	}
	if !slices.Contains(res.Errors, ErrRevocationUndetermined.Error()) || res.RevocationErr == nil {
		t.Fatalf("errors=%v RevocationErr=%v, want %q", res.Errors, res.RevocationErr, ErrRevocationUndetermined)
	}

	noRev := Verify(context.Background(), ca, PlatformResolver(ca, stores), Request{
		Cert: leaf.cert, TrustedRoots: []*x509.Certificate{extRoot.cert},
	})
	if !noRev.Valid {
		t.Fatalf("without revocation check: errors=%v, want valid", noRev.Errors)
	}
}

func TestChains_TCGUsage(t *testing.T) {
	root := issue(t, "TPM Root", nil, true, nil, nil)

	t.Run("TCG-only leaf under an unrestricted issuer is valid", func(t *testing.T) {
		ek := issue(t, "EK", root, false, nil, []asn1.ObjectIdentifier{tcgEKCertificate})
		chains, err := Chains(&fakeCA{root: root.cert}, nil, ek.cert)
		if err != nil || len(chains) == 0 {
			t.Fatalf("Chains: %v (chains %d), want a chain", err, len(chains))
		}
	})

	t.Run("TCG-only leaf under an issuer allowing the TCG purpose is valid", func(t *testing.T) {
		inter := issue(t, "TPM Mfg CA", root, true, nil, []asn1.ObjectIdentifier{tcgEKCertificate})
		ek := issue(t, "EK", inter, false, nil, []asn1.ObjectIdentifier{tcgEKCertificate})
		if _, err := Chains(&fakeCA{root: root.cert, inter: inter.cert}, nil, ek.cert); err != nil {
			t.Fatalf("Chains: %v, want a chain", err)
		}
	})

	t.Run("TCG-only leaf under a server-auth-only issuer is incompatible", func(t *testing.T) {
		inter := issue(t, "Web CA", root, true, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, nil)
		ek := issue(t, "EK", inter, false, nil, []asn1.ObjectIdentifier{tcgEKCertificate})
		_, err := Chains(&fakeCA{root: root.cert, inter: inter.cert}, nil, ek.cert)
		var invalid x509.CertificateInvalidError
		if !errors.As(err, &invalid) || invalid.Reason != x509.IncompatibleUsage {
			t.Fatalf("Chains error = %v, want IncompatibleUsage", err)
		}
	})
}

func TestParseTrustedRoots(t *testing.T) {
	a := issue(t, "Root A", nil, true, nil, nil)
	b := issue(t, "Root B", nil, true, nil, nil)
	pemAB := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.cert.Raw}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b.cert.Raw})...)

	got, err := ParseTrustedRoots([][]byte{a.cert.Raw, pemAB})
	if err != nil {
		t.Fatalf("ParseTrustedRoots: %v", err)
	}
	if len(got) != 3 || !got[0].Equal(a.cert) || !got[1].Equal(a.cert) || !got[2].Equal(b.cert) {
		t.Fatalf("got %d roots, want DER A then PEM A, B", len(got))
	}

	for name, bad := range map[string][]byte{
		"garbage":       []byte("not a certificate"),
		"truncated DER": a.cert.Raw[:len(a.cert.Raw)/2],
		"bad PEM body":  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}}),
	} {
		if _, err := ParseTrustedRoots([][]byte{bad}); err == nil {
			t.Errorf("%s: no error, want a malformed-root error", name)
		}
	}
}
