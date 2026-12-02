package arch

import (
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// dottedQuad matches a candidate IPv4 literal; isolatedQuad and
// netip.Addr.IsPrivate confirm it before the guard reports it.
var dottedQuad = regexp.MustCompile(`\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}`)

// isolatedQuad reports whether the match at line[start:end] stands alone, so a
// longer dotted version string such as 1.10.0.0.1 is not read as an address.
func isolatedQuad(line string, start, end int) bool {
	isPart := func(c byte) bool { return c == '.' || (c >= '0' && c <= '9') }
	if start > 0 && isPart(line[start-1]) {
		return false
	}
	if end < len(line) {
		c := line[end]
		if c >= '0' && c <= '9' {
			return false
		}
		if c == '.' && end+1 < len(line) && line[end+1] >= '0' && line[end+1] <= '9' {
			return false
		}
	}
	return true
}

// TestJSSDKCarriesNoPrivateAddresses refuses any RFC 1918 IPv4 literal in the
// JS SDK sources: the repository is public, so examples and fixtures use
// RFC 5737 documentation addresses (public hygiene, #2350 row 2).
func TestJSSDKCarriesNoPrivateAddresses(t *testing.T) {
	root := repoRoot(t)
	files := 0
	err := filepath.WalkDir(filepath.Join(root, "sdk", "javascript", "src"), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "node_modules" || d.Name() == "dist" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".ts") {
			return nil
		}
		files++
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		for i, line := range strings.Split(string(data), "\n") {
			for _, loc := range dottedQuad.FindAllStringIndex(line, -1) {
				if !isolatedQuad(line, loc[0], loc[1]) {
					continue
				}
				match := line[loc[0]:loc[1]]
				addr, parseErr := netip.ParseAddr(match)
				if parseErr != nil || !addr.Is4() || !addr.IsPrivate() {
					continue
				}
				t.Errorf("%s:%d: RFC 1918 address %q; use an RFC 5737 documentation address", rel, i+1, match)
			}
		}
		return nil
	})
	require.NoError(t, err)
	require.NotZero(t, files, "no .ts files found under sdk/javascript/src")
}
