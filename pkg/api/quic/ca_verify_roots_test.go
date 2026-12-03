package quic

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
	"github.com/stretchr/testify/require"
)

// TestCAHandler_HandleVerify_TrustedRoots checks that the caller's trusted
// roots reach the verifier over QUIC, as they do over gRPC and REST: a leaf
// from a CA the platform does not know verifies only with its root, and a
// malformed or end-entity root is refused as an invalid argument.
func TestCAHandler_HandleVerify_TrustedRoots(t *testing.T) {
	handler := NewCAHandler(logging.DefaultLogger(), newMockCA(), nil)

	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(9001),
		Subject:               pkix.Name{CommonName: "External Root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	require.NoError(t, err)
	root, err := x509.ParseCertificate(rootDER)
	require.NoError(t, err)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leafDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber:          big.NewInt(9002),
		Subject:               pkix.Name{CommonName: "external.example.com"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, root, &leafKey.PublicKey, rootKey)
	require.NoError(t, err)

	verify := func(roots [][]byte) (*quicwire.Response, CAVerifyResponse) {
		t.Helper()
		payload, err := quicwire.EncodePayload(&CAVerifyRequest{CertificateDer: leafDER, TrustedRoots: roots})
		require.NoError(t, err)
		resp := handler.HandleRequest(context.Background(), &quicwire.Request{Opcode: quicwire.OpCAVerify, Payload: payload})
		var out CAVerifyResponse
		if resp.Status == quicwire.StatusOK {
			require.NoError(t, quicwire.DecodePayload(resp.Payload, &out))
		}
		return resp, out
	}

	resp, out := verify(nil)
	require.Equal(t, quicwire.StatusOK, resp.Status)
	require.False(t, out.Valid, "external leaf without its root: errors=%v", out.Errors)

	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})
	for name, roots := range map[string][][]byte{"DER": {rootDER}, "PEM": {rootPEM}} {
		resp, out = verify(roots)
		require.Equal(t, quicwire.StatusOK, resp.Status, name)
		require.True(t, out.Valid, "%s root: errors=%v", name, out.Errors)
	}

	for name, roots := range map[string][][]byte{
		"malformed":  {[]byte("not a certificate")},
		"end-entity": {leafDER},
	} {
		resp, _ = verify(roots)
		require.Equal(t, quicwire.StatusInvalidArgument, resp.Status, name)
	}
}
