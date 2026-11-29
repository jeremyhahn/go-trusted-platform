package adminclaim

import (
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// anchorFixture lays out a data directory the way the embedded server
// leaves it after first boot: admin/admin.crt present, certs/ absent.
type anchorFixture struct {
	adminCertPath string
	anchorPath    string
}

func newAnchorFixture(t *testing.T, adminPEM []byte) anchorFixture {
	t.Helper()
	dir := t.TempDir()
	f := anchorFixture{
		adminCertPath: filepath.Join(dir, "admin", "admin.crt"),
		anchorPath:    filepath.Join(dir, "certs", "ca-chain.crt"),
	}
	if adminPEM != nil {
		require.NoError(t, os.MkdirAll(filepath.Dir(f.adminCertPath), 0o755))
		require.NoError(t, os.WriteFile(f.adminCertPath, adminPEM, 0o600))
	}
	return f
}

func rootPEM(p *pki) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.rootCert.Raw})
}

func requireChainRejected(t *testing.T, err error, anchorPath string) {
	t.Helper()
	require.Error(t, err)
	var rejected ErrAnchorChainRejected
	require.True(t, errors.As(err, &rejected), "want ErrAnchorChainRejected, got %T: %v", err, err)
	_, statErr := os.Stat(anchorPath)
	require.True(t, os.IsNotExist(statErr), "no anchor may be written on rejection")
}

func TestWriteTrustAnchor_WritesVerifiedChain(t *testing.T) {
	p := newPKI(t)
	adminCert, adminPEM, _ := p.adminLeaf(t)
	f := newAnchorFixture(t, adminPEM)

	require.NoError(t, WriteTrustAnchor(rootPEM(p), f.adminCertPath, f.anchorPath))

	info, err := os.Stat(f.anchorPath)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o644), info.Mode().Perm())
	dirInfo, err := os.Stat(filepath.Dir(f.anchorPath))
	require.NoError(t, err)
	require.True(t, dirInfo.IsDir())

	pool, err := LoadTrustAnchor(f.anchorPath)
	require.NoError(t, err)
	require.NoError(t, verifyAdminCertificate(adminCert, pool, "admin", testTenantID))
}

func TestWriteTrustAnchor_ChainWithLeafWritesIssuersOnly(t *testing.T) {
	p := newPKI(t)
	_, adminPEM, _ := p.adminLeaf(t)
	// A CA bundle may carry an end-entity certificate first (leaf to root).
	_, otherLeafPEM, _ := p.issue(t, leafOptions{commonName: "ca-leaf"})
	f := newAnchorFixture(t, adminPEM)

	chain := append(append([]byte{}, otherLeafPEM...), rootPEM(p)...)
	require.NoError(t, WriteTrustAnchor(chain, f.adminCertPath, f.anchorPath))

	raw, err := os.ReadFile(f.anchorPath)
	require.NoError(t, err)
	require.Equal(t, rootPEM(p), raw, "only the verified issuing chain is written")
}

func TestWriteTrustAnchor_ExistingAnchorUntouched(t *testing.T) {
	p := newPKI(t)
	_, adminPEM, _ := p.adminLeaf(t)
	f := newAnchorFixture(t, adminPEM)
	require.NoError(t, os.MkdirAll(filepath.Dir(f.anchorPath), 0o755))
	existing := []byte("existing anchor written by quicbaas\n")
	require.NoError(t, os.WriteFile(f.anchorPath, existing, 0o644))

	require.NoError(t, WriteTrustAnchor(rootPEM(p), f.adminCertPath, f.anchorPath))

	raw, err := os.ReadFile(f.anchorPath)
	require.NoError(t, err)
	require.Equal(t, existing, raw)
}

func TestWriteTrustAnchor_UnrelatedChainRejected(t *testing.T) {
	p := newPKI(t)
	other := newPKI(t)
	_, adminPEM, _ := p.adminLeaf(t)
	f := newAnchorFixture(t, adminPEM)

	err := WriteTrustAnchor(rootPEM(other), f.adminCertPath, f.anchorPath)
	requireChainRejected(t, err, f.anchorPath)
}

func TestWriteTrustAnchor_AdminCertMissingRejected(t *testing.T) {
	p := newPKI(t)
	f := newAnchorFixture(t, nil)

	err := WriteTrustAnchor(rootPEM(p), f.adminCertPath, f.anchorPath)
	requireChainRejected(t, err, f.anchorPath)
	require.NotNil(t, errors.Unwrap(err), "the cause is wrapped")
}

func TestWriteTrustAnchor_AdminCertUnparsableRejected(t *testing.T) {
	p := newPKI(t)
	f := newAnchorFixture(t, []byte("not a certificate"))

	err := WriteTrustAnchor(rootPEM(p), f.adminCertPath, f.anchorPath)
	requireChainRejected(t, err, f.anchorPath)
}

func TestWriteTrustAnchor_NonAdminCommonNameRejected(t *testing.T) {
	p := newPKI(t)
	_, operatorPEM, _ := p.issue(t, leafOptions{
		commonName: "operator",
		spiffeURI:  "spiffe://example.internal/tenant/system/user/operator",
	})
	f := newAnchorFixture(t, operatorPEM)

	err := WriteTrustAnchor(rootPEM(p), f.adminCertPath, f.anchorPath)
	requireChainRejected(t, err, f.anchorPath)
}

func TestWriteTrustAnchor_EmptyChainRejected(t *testing.T) {
	p := newPKI(t)
	_, adminPEM, _ := p.adminLeaf(t)
	f := newAnchorFixture(t, adminPEM)

	err := WriteTrustAnchor(nil, f.adminCertPath, f.anchorPath)
	requireChainRejected(t, err, f.anchorPath)
}

func TestWriteTrustAnchor_NoSelfSignedRootRejected(t *testing.T) {
	p := newPKI(t)
	_, adminPEM, _ := p.adminLeaf(t)
	_, leafPEM, _ := p.issue(t, leafOptions{commonName: "ca-leaf"})
	f := newAnchorFixture(t, adminPEM)

	err := WriteTrustAnchor(leafPEM, f.adminCertPath, f.anchorPath)
	requireChainRejected(t, err, f.anchorPath)
}

func TestErrAnchorChainRejected_MessageNamesPathOnly(t *testing.T) {
	err := ErrAnchorChainRejected{Path: "/data/certs/ca-chain.crt", Cause: errors.New("detail")}
	require.Contains(t, err.Error(), "/data/certs/ca-chain.crt")
	require.NotContains(t, err.Error(), "detail")
	require.Equal(t, "detail", errors.Unwrap(err).Error())
}
