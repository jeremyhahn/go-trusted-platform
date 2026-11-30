package adminclaim

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
)

// WriteTrustAnchor writes the admin-claim trust anchor at anchorPath from
// chainPEM (a CA bundle, leaf to root), but only after proving that the
// chain issued the first-boot admin certificate at adminCertPath: the
// certificate must verify for TLS client auth under the chain's
// self-signed root and carry CN common.AdminUsername.
//
// An existing anchorPath is left untouched (an anchor written by quicbaas
// or an earlier boot wins, and so does one another writer creates while
// this call runs). On any failure nothing is written and an
// ErrAnchorChainRejected is returned, so the claim routes stay off.
// Only public certificates are written: the verified issuing chain minus
// the admin leaf, mode 0644.
func WriteTrustAnchor(chainPEM []byte, adminCertPath, anchorPath string) error {
	if _, err := os.Lstat(anchorPath); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return ErrAnchorChainRejected{Path: anchorPath, Cause: err}
	}
	reject := func(cause error) error {
		return ErrAnchorChainRejected{Path: anchorPath, Cause: cause}
	}

	roots := x509.NewCertPool()
	intermediates := x509.NewCertPool()
	var certs, selfSigned int
	rest := chainPEM
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return reject(fmt.Errorf("unparseable chain certificate: %w", err))
		}
		certs++
		if isSelfSigned(cert) {
			selfSigned++
			roots.AddCert(cert)
		} else {
			intermediates.AddCert(cert)
		}
	}
	if certs == 0 {
		return reject(errors.New("chain carries no certificate"))
	}
	if selfSigned == 0 {
		return reject(errors.New("chain carries no self-signed root"))
	}

	adminPEM, err := os.ReadFile(adminCertPath)
	if err != nil {
		return reject(fmt.Errorf("read admin certificate: %w", err))
	}
	adminCert, err := parseCertificatePEM(adminPEM)
	if err != nil {
		return reject(err)
	}
	if adminCert.Subject.CommonName != common.AdminUsername {
		return reject(errors.New("admin certificate does not name the admin"))
	}
	chains, err := adminCert.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		return reject(fmt.Errorf("admin certificate does not verify under the chain: %w", err))
	}
	if len(chains) == 0 || len(chains[0]) < 2 {
		return reject(errors.New("no issuing chain for the admin certificate"))
	}

	var out bytes.Buffer
	for _, c := range chains[0][1:] {
		if err := pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}); err != nil {
			return reject(err)
		}
	}
	if err := writeFileAtomic(anchorPath, out.Bytes(), 0o644); err != nil {
		return reject(err)
	}
	return nil
}

// isSelfSigned reports whether cert names itself as issuer and its
// signature verifies under its own key.
func isSelfSigned(cert *x509.Certificate) bool {
	if !bytes.Equal(cert.RawIssuer, cert.RawSubject) {
		return false
	}
	return cert.CheckSignatureFrom(cert) == nil
}

// writeFileAtomic writes data to a temp file in path's directory and
// publishes it with a same-directory hard link, so a reader never sees a
// partial anchor. It never replaces an existing file at path (an anchor
// that is already there wins and nil is returned), and it leaves no temp
// file behind.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".ca-chain-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Chmod(tmpName, mode); err != nil {
		cleanup()
		return err
	}
	linkErr := os.Link(tmpName, path)
	cleanup()
	if errors.Is(linkErr, fs.ErrExist) {
		// Another writer published first: its anchor wins, untouched.
		return nil
	}
	return linkErr
}
