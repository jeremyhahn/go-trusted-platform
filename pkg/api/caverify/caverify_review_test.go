package caverify

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

// crlCA is a fakeCA that also publishes a CRL, as the platform CA does.
type crlCA struct {
	*fakeCA
	crl []byte
}

func (c *crlCA) CRL(context.Context) ([]byte, error) { return c.crl, nil }

func signCRL(t *testing.T, issuer *testCert, thisUpdate, nextUpdate time.Time, revoked ...*big.Int) []byte {
	t.Helper()
	var entries []x509.RevocationListEntry
	for _, s := range revoked {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: s, RevocationTime: thisUpdate})
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    big.NewInt(1),
		ThisUpdate:                thisUpdate,
		NextUpdate:                nextUpdate,
		RevokedCertificateEntries: entries,
	}, issuer.cert, issuer.key)
	if err != nil {
		t.Fatalf("CreateRevocationList: %v", err)
	}
	return der
}

// expiredLeaf issues an end-entity certificate whose validity ended an hour
// ago, so chain validation fails before revocation is reached.
func expiredLeaf(t *testing.T, parent *testCert) *testCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	serialCounter++
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serialCounter),
		Subject:               pkix.Name{CommonName: "expired.example.com"},
		NotBefore:             time.Now().Add(-2 * time.Hour),
		NotAfter:              time.Now().Add(-time.Hour),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent.cert, &key.PublicKey, parent.key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return &testCert{cert: cert, key: key}
}

// A revoked end-entity certificate supplied as its own trust anchor would
// verify as a one-certificate chain with no issuer to ask; the parser must
// refuse it so the request stays invalid.
func TestParseTrustedRoots_RejectsNonCA(t *testing.T) {
	root := issue(t, "Platform Root", nil, true, nil, nil)
	inter := issue(t, "Platform Intermediate", root, true, nil, nil)
	leaf := issue(t, "leaf.example.com", inter, false, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, nil)
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.cert.Raw})

	for name, entry := range map[string][]byte{"DER": leaf.cert.Raw, "PEM": leafPEM} {
		if _, err := ParseTrustedRoots([][]byte{entry}); err == nil || !strings.Contains(err.Error(), "not a CA") {
			t.Errorf("%s leaf as root: err = %v, want a not-a-CA error", name, err)
		}
	}
}

func TestParseTrustedRoots_MalformedBlockBeforeValid(t *testing.T) {
	root := issue(t, "Root A", nil, true, nil, nil)
	valid := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.cert.Raw})

	for name, entry := range map[string][]byte{
		"unterminated block": append([]byte("-----BEGIN CERTIFICATE-----\nAAAA\n"), valid...),
		"text between":       append(append(append([]byte{}, valid...), []byte("garbage\n")...), valid...),
	} {
		if _, err := ParseTrustedRoots([][]byte{entry}); err == nil {
			t.Errorf("%s: no error, want malformed PEM", name)
		}
	}
}

func TestCRLLists_ValidityWindow(t *testing.T) {
	root := issue(t, "Platform Root", nil, true, nil, nil)
	inter := issue(t, "Platform Intermediate", root, true, nil, nil)
	leaf := issue(t, "leaf.example.com", inter, false, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, nil)
	now := time.Now()
	serial := leaf.cert.SerialNumber
	other := big.NewInt(1 << 40)

	cases := []struct {
		name               string
		this, next         time.Time
		listed             []*big.Int
		revoked, published bool
		wantErr            string
	}{
		{"current, absent", now.Add(-time.Hour), now.Add(time.Hour), []*big.Int{other}, false, true, ""},
		{"current, listed", now.Add(-time.Hour), now.Add(time.Hour), []*big.Int{serial}, true, true, ""},
		{"expired, absent", now.Add(-2 * time.Hour), now.Add(-time.Hour), []*big.Int{other}, false, false, "expired"},
		{"expired, listed", now.Add(-2 * time.Hour), now.Add(-time.Hour), []*big.Int{serial}, true, true, ""},
		{"future, absent", now.Add(time.Hour), now.Add(2 * time.Hour), []*big.Int{other}, false, false, "not yet valid"},
	}
	for _, tc := range cases {
		c := &crlCA{fakeCA: &fakeCA{root: root.cert, inter: inter.cert, issuing: inter.cert}, crl: signCRL(t, inter, tc.this, tc.next, tc.listed...)}
		revoked, published, err := crlLists(context.Background(), c, inter.cert, serial)
		if revoked != tc.revoked || published != tc.published {
			t.Errorf("%s: revoked=%v published=%v, want %v %v", tc.name, revoked, published, tc.revoked, tc.published)
		}
		if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.wantErr)
		}
	}
}

// An expired CRL that omits the serial must not make Verify call the leaf
// unrevoked: the revocation check is undetermined instead.
func TestVerify_ExpiredCRLIsUndetermined(t *testing.T) {
	root := issue(t, "Platform Root", nil, true, nil, nil)
	inter := issue(t, "Platform Intermediate", root, true, nil, nil)
	leaf := issue(t, "leaf.example.com", inter, false, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, nil)
	now := time.Now()
	c := &crlCA{
		fakeCA: &fakeCA{root: root.cert, inter: inter.cert, issuing: inter.cert},
		crl:    signCRL(t, inter, now.Add(-2*time.Hour), now.Add(-time.Hour)),
	}
	res := Verify(context.Background(), c, PlatformResolver(c, nil), Request{Cert: leaf.cert, VerifyRevocation: true})
	if res.Valid || res.Revoked || res.RevocationErr == nil {
		t.Fatalf("Valid=%v Revoked=%v RevocationErr=%v errors=%v, want undetermined", res.Valid, res.Revoked, res.RevocationErr, res.Errors)
	}
}

// A revoked leaf whose chain fails (here: expired) still reports Revoked.
func TestVerify_InvalidChainStillReportsRevoked(t *testing.T) {
	root := issue(t, "Platform Root", nil, true, nil, nil)
	inter := issue(t, "Platform Intermediate", root, true, nil, nil)
	leaf := expiredLeaf(t, inter)

	clean := &fakeCA{root: root.cert, inter: inter.cert, issuing: inter.cert}
	res := Verify(context.Background(), clean, PlatformResolver(clean, nil), Request{Cert: leaf.cert, VerifyRevocation: true})
	if res.Valid || res.Revoked {
		t.Fatalf("unrevoked expired leaf: Valid=%v Revoked=%v, want invalid, not revoked", res.Valid, res.Revoked)
	}

	revoked := &fakeCA{root: root.cert, inter: inter.cert, issuing: inter.cert, revoked: map[string]bool{leaf.cert.SerialNumber.String(): true}}
	res = Verify(context.Background(), revoked, PlatformResolver(revoked, nil), Request{Cert: leaf.cert, VerifyRevocation: true})
	if res.Valid || !res.Revoked {
		t.Fatalf("revoked expired leaf: Valid=%v Revoked=%v errors=%v, want revoked", res.Valid, res.Revoked, res.Errors)
	}
}
