package daemon

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"testing"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/objectstorage"
	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	xkmsBackendPkg "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/backend"
	quicbaasca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca"
	xkmsCertStorePkg "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/certstore"
	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/object"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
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
// filled allocates the pointee of like and fills it from JSON. The go-quicbaas
// SDK does not re-export the KeyConfig ECC settings type by name, so the type
// is inferred from the field.
func filled[T any](t *testing.T, _ *T, js string) *T {
	t.Helper()
	v := new(T)
	if err := json.Unmarshal([]byte(js), v); err != nil {
		t.Fatalf("filled: %v", err)
	}
	return v
}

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
				ECCConfig:          filled(t, xkmssdk.KeyConfig{}.ECCConfig, `{"Curve":"P-256"}`),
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

// TestCAGRPCService_VerifyCertificate_RevokedSurvivesReload revokes through a
// real go-xkms CA (RevokeCert, no hand-written record), reloads the CA from
// the same storage the way a restarted daemon does, and checks that
// VerifyCertificate still reports the certificate revoked while a sibling
// certificate stays valid.
func TestCAGRPCService_VerifyCertificate_RevokedSurvivesReload(t *testing.T) {
	const platformDir = "trusted-data"
	storage := object.NewMemoryClient()
	keys, keyCerts := xkmssdk.NewStorageMemory(), xkmssdk.NewStorageMemory()

	ca := newStoredRootCA(t, storage, keys, keyCerts, platformDir)
	revoked := signTestCSR(t, ca, "revoked.example.com")
	kept := signTestCSR(t, ca, "kept.example.com")
	if err := ca.RevokeCert(context.Background(), revoked, quicbaasca.RevokeOptions{}); err != nil {
		t.Fatalf("RevokeCert: %v", err)
	}

	reloaded := newStoredRootCA(t, storage, keys, keyCerts, platformDir)
	svc := (&CAGRPCService{ca: reloaded, objStorage: storage}).WithPlatformDir(platformDir)
	verify := func(cert *x509.Certificate) *platformv1.VerifyCertificateResponse {
		t.Helper()
		resp, err := svc.VerifyCertificate(context.Background(), &platformv1.VerifyCertificateRequest{
			CertificateDer:   cert.Raw,
			VerifyRevocation: true,
		})
		if err != nil {
			t.Fatalf("VerifyCertificate: %v", err)
		}
		return resp
	}

	if resp := verify(revoked); resp.Valid || !resp.Revoked {
		t.Errorf("revoked after reload: Valid=%v Revoked=%v errors=%v, want revoked", resp.Valid, resp.Revoked, resp.Errors)
	}
	if resp := verify(kept); !resp.Valid || resp.Revoked {
		t.Errorf("unrevoked after reload: Valid=%v Revoked=%v errors=%v, want valid", resp.Valid, resp.Revoked, resp.Errors)
	}
}
