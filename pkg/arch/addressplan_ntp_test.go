package arch

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// ntpAddressFiles are the NTP package tests whose example addresses must
// come from the documentation ranges.
var ntpAddressFiles = []string{
	"pkg/ntp/benchmark_test.go",
	"pkg/ntp/chronyconf_test.go",
	"pkg/ntp/config_test.go",
	"pkg/ntp/control_test.go",
	"pkg/ntp/servename_test.go",
	"pkg/ntp/service_test.go",
}

func TestNTPCarriesNoPrivateAddresses(t *testing.T) {
	root := repoRoot(t)
	var findings []string
	for _, name := range ntpAddressFiles {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
		require.NoError(t, err)
		findings = append(findings, privateAddressFindings(name, string(data))...)
	}
	require.Empty(t, findings, "NTP package fixtures and comments must use RFC 5737 or RFC 2544 addresses, not RFC 1918")
}
