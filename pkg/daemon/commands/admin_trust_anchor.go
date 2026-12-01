package commands

import (
	"path/filepath"

	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/adminclaim"
)

// trustAnchorBundler is the slice of the platform CA the admin-claim
// trust-anchor write needs: its issuing chain, leaf to root, as PEM.
type trustAnchorBundler interface {
	CABundle() ([]byte, error)
}

// ensureAdminTrustAnchor writes the admin-claim trust anchor on embedded
// nodes (Q16 (b)): the embedded quicbaas server in external-CA mode never
// writes <data-dir>/certs/ca-chain.crt, so platformd writes the CA's
// issuing chain there, but only once adminclaim.WriteTrustAnchor has
// proven it issued <data-dir>/admin/admin.crt. Every failure is logged
// and startup continues: with no anchor the claim routes stay
// unregistered (fail closed).
func ensureAdminTrustAnchor(embedded bool, ca trustAnchorBundler, dataDir, anchorPath string,
	warn func(msg string, args ...any)) {
	if !embedded || ca == nil || dataDir == "" || anchorPath == "" {
		return
	}
	bundle, err := ca.CABundle()
	if err != nil {
		warn("admin claim: CA bundle unavailable; trust anchor not written, claim routes stay off",
			"error", err)
		return
	}
	adminCertPath := filepath.Join(dataDir, "admin", "admin.crt")
	if err := adminclaim.WriteTrustAnchor(bundle, adminCertPath, anchorPath); err != nil {
		warn("admin claim: trust anchor not written, claim routes stay off", "error", err)
	}
}
