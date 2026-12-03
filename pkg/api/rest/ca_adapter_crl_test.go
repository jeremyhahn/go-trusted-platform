package rest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/caverify"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// crlProdCA is a production-shaped CA whose in-memory lookup knows of no
// revocation but whose published CRL lists one: the shape of a CA after a
// reload, where the CRL is the durable evidence.
type crlProdCA struct {
	*fakeProdCA
	crl []byte
}

func (c *crlProdCA) IsRevoked(*big.Int) (bool, error)    { return false, nil }
func (c *crlProdCA) CRL(context.Context) ([]byte, error) { return c.crl, nil }
func (c *crlProdCA) CACertificate() (*x509.Certificate, error) {
	return c.intermediate, nil
}

type adapterCRLCert struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func adapterCRLIssue(t *testing.T, cn string, serial int64, parent *adapterCRLCert, isCA bool) *adapterCRLCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if isCA {
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
		tmpl.ExtKeyUsage = nil
	}
	signerCert, signerKey := tmpl, key
	if parent != nil {
		signerCert, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, &key.PublicKey, signerKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return &adapterCRLCert{cert: cert, key: key}
}

// A serial listed only in the published CRL is revoked through the REST
// adapter, as it is through the gRPC service.
func TestCAAuthorityAdapter_VerifyReadsPublishedCRL(t *testing.T) {
	root := adapterCRLIssue(t, "Adapter Root", 1, nil, true)
	inter := adapterCRLIssue(t, "Adapter Intermediate", 2, root, true)
	leaf := adapterCRLIssue(t, "leaf.example.com", 3, inter, false)

	crl, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: time.Now().Add(-time.Minute),
		NextUpdate: time.Now().Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{
			{SerialNumber: leaf.cert.SerialNumber, RevocationTime: time.Now().Add(-time.Minute)},
		},
	}, inter.cert, inter.key)
	require.NoError(t, err)

	a := NewCAAuthorityAdapter(&crlProdCA{
		fakeProdCA: &fakeProdCA{rootCert: root.cert, intermediate: inter.cert},
		crl:        crl,
	})
	got, err := a.CRL(context.Background())
	require.NoError(t, err)
	assert.Equal(t, crl, got, "adapter forwards the CA's CRL")
	issuer, err := a.CACertificate()
	require.NoError(t, err)
	assert.True(t, issuer.Equal(inter.cert), "adapter forwards the issuing certificate")

	res := caverify.Verify(context.Background(), a, caverify.PlatformResolver(a, nil),
		caverify.Request{Cert: leaf.cert, VerifyRevocation: true})
	assert.False(t, res.Valid, "errors=%v", res.Errors)
	assert.True(t, res.Revoked, "CRL-only revocation must be reported")
}
