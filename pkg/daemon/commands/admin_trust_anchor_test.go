package commands

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

type fakeTrustAnchorBundler struct {
	bundle []byte
	err    error
	calls  int
}

func (f *fakeTrustAnchorBundler) CABundle() ([]byte, error) {
	f.calls++
	return f.bundle, f.err
}

func TestEnsureAdminTrustAnchor(t *testing.T) {
	tests := []struct {
		name       string
		embedded   bool
		bundler    *fakeTrustAnchorBundler
		noAnchor   bool
		wantCalls  int
		wantWarned bool
	}{
		{name: "embedded off: no write", embedded: false, bundler: &fakeTrustAnchorBundler{}},
		{name: "CA nil: no write", embedded: true, bundler: nil},
		{name: "anchor path empty: no write", embedded: true, bundler: &fakeTrustAnchorBundler{}, noAnchor: true},
		{
			name:       "CABundle error: logged, no write",
			embedded:   true,
			bundler:    &fakeTrustAnchorBundler{err: errors.New("bundle unavailable")},
			wantCalls:  1,
			wantWarned: true,
		},
		{
			name:       "chain rejected: logged, no write",
			embedded:   true,
			bundler:    &fakeTrustAnchorBundler{bundle: []byte("not a chain")},
			wantCalls:  1,
			wantWarned: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dataDir := t.TempDir()
			anchorPath := filepath.Join(dataDir, "certs", "ca-chain.crt")
			if tc.noAnchor {
				anchorPath = ""
			}
			var warned []string
			warn := func(msg string, _ ...any) { warned = append(warned, msg) }

			var bundler trustAnchorBundler
			if tc.bundler != nil {
				bundler = tc.bundler
			}
			ensureAdminTrustAnchor(tc.embedded, bundler, dataDir, anchorPath, warn)

			if tc.bundler != nil {
				require.Equal(t, tc.wantCalls, tc.bundler.calls)
			}
			require.Equal(t, tc.wantWarned, len(warned) > 0)
			_, err := os.Stat(filepath.Join(dataDir, "certs", "ca-chain.crt"))
			require.True(t, os.IsNotExist(err), "no anchor may be written")
		})
	}
}
