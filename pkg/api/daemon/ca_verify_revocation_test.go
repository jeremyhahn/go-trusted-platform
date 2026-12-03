package daemon

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"testing"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/objectstorage"
	xkmsBackendPkg "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/backend"
	quicbaasca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca"
	xkmsCertStorePkg "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/certstore"
	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/object"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
)

type (
	objectStorageClient = objectstorage.Client
	xkmsBackend         = xkmsBackendPkg.Backend
	xkmsCertStore       = xkmsCertStorePkg.CertStore
	xkmsStorage         = xkmssdk.StorageBackend
)

// newStoredRootCA builds a real go-xkms root CA whose key, certificate and
// object stores live in storage under platformDir, through the daemon's
// app.CAStoreFactory. Calling it twice over the same storage reloads the CA
// a restarted daemon would load.
func newStoredRootCA(t *testing.T, storage objectStorageClient, keys, keyCerts xkmsStorage, platformDir string) quicbaasca.CACertificateAuthority {
	t.Helper()
	factory := app.NewCAStoreFactory(&app.App{Logger: logging.DefaultLogger(), PlatformDir: platformDir}, platformDir, storage, nil, nil)
	root, _, err := quicbaasca.NewCA(context.Background(), &quicbaasca.Params{
		Identity: []quicbaasca.CAIdentity{{
			Subject: quicbaasca.CASubject{CommonName: "verify-test-root", Organization: "Test Org", Country: "US"},
			Valid:   1,
			Keys: []*xkmssdk.KeyConfig{{
				KeyAlgorithm:       "ECDSA",
				Hash:               "SHA-256",
				SignatureAlgorithm: "ECDSA-SHA256",
				ECCConfig:          &xkmssdk.KeyECCConfig{Curve: "P-256"},
			}},
			KeystoreType: xkmssdk.StoreSoftware,
			IsRoot:       true,
		}},
		KeyStoreFactory: func(string) (xkmsBackend, error) {
			pkcs8, err := xkmssdk.NewPKCS8Backend(&xkmssdk.PKCS8BackendConfig{
				KeyStorage:         keys,
				AllowPlaintextKeys: true,
			})
			if err != nil {
				return nil, err
			}
			return xkmssdk.NewServiceBackend(&xkmssdk.ServiceBackendConfig{
				Backend:     pkcs8,
				CertStorage: keyCerts,
			})
		},
		CertStoreFactory: func(cn string) (xkmsCertStore, error) {
			cs, err := factory.CreateCertStore(cn)
			if err != nil {
				return nil, err
			}
			return cs.(xkmsCertStore), nil
		},
		ObjectStoreFactory: func(cn string) (xkmssdk.ObjectStorage, error) {
			os, err := factory.CreateObjectStore(cn)
			if err != nil || os == nil {
				return nil, err
			}
			return os.(xkmssdk.ObjectStorage), nil
		},
	})
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	full, ok := root.(quicbaasca.CACertificateAuthority)
	if !ok {
		t.Fatalf("NewCA returned %T, want a CACertificateAuthority", root)
	}
	return full
}

// signTestCSR has ca sign a fresh P-256 CSR for cn.
func signTestCSR(t *testing.T, ca quicbaasca.CACertificateAuthority, cn string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}, DNSNames: []string{cn}}, key)
	if err != nil {
		t.Fatalf("CreateCertificateRequest: %v", err)
	}
	cert, err := ca.SignCSR(context.Background(), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil)
	if err != nil {
		t.Fatalf("SignCSR: %v", err)
	}
	return cert
}

func TestExperimentRevocationReload(t *testing.T) {
	storage := object.NewMemoryClient()
	keys, keyCerts := xkmssdk.NewStorageMemory(), xkmssdk.NewStorageMemory()
	ca1 := newStoredRootCA(t, storage, keys, keyCerts, "trusted-data")
	leaf := signTestCSR(t, ca1, "x.example.com")
	if err := ca1.RevokeCert(context.Background(), leaf, quicbaasca.RevokeOptions{}); err != nil {
		t.Fatalf("RevokeCert: %v", err)
	}
	r1, e1 := ca1.IsRevoked(leaf.SerialNumber)
	crl1, ce1 := ca1.CRL(context.Background())
	ca2 := newStoredRootCA(t, storage, keys, keyCerts, "trusted-data")
	r2, e2 := ca2.IsRevoked(leaf.SerialNumber)
	crl2, ce2 := ca2.CRL(context.Background())
	n := -1
	if l, err := x509.ParseRevocationList(crl2); err == nil {
		n = len(l.RevokedCertificateEntries)
	}
	t.Logf("before reload IsRevoked=%v %v crl=%d %v; after reload IsRevoked=%v %v crl=%d %v entries=%d", r1, e1, len(crl1), ce1, r2, e2, len(crl2), ce2, n)
}
