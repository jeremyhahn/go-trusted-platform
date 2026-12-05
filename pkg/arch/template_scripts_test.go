// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package arch

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestTemplateScripts runs the template test scripts of the carried
// ci-template v1.81.1 and code-review v5.15.2 releases against this
// repository's workflows: ci-trigger-gate-name-tests.py (no labeled or
// unlabeled trigger, the gate named CI Gate) and code-review-v5152-tests.py
// (a task:ready removal starts no review; it loads the v5.13.0 and v5.12.10
// suites beside it). It skips where python3 is absent, unless
// CI_REQUIRE_PYTHON3=1 is set: then a missing python3 fails the test
// (ci-template v1.78). ci.yml's template-harness job sets it on a hosted
// runner through TEMPLATE_HARNESS_TEST, so CI never passes on a skip.
func TestTemplateScripts(t *testing.T) {
	root := repoRoot(t)
	ci := filepath.Join(root, ".github", "workflows", "ci.yml")
	cr := filepath.Join(root, ".github", "workflows", "code-review.yml")
	cases := [][]string{
		{"ci-trigger-gate-name-tests.py", ci},
		{"code-review-v5152-tests.py", cr},
	}
	const script = "the template test scripts"
	py, err := exec.LookPath("python3")
	if err != nil {
		if os.Getenv("CI_REQUIRE_PYTHON3") == "1" {
			t.Fatalf("python3 not found and CI_REQUIRE_PYTHON3=1: %s must run (ci-template v1.78)", script)
		}
		t.Skipf("python3 not found; %s needs it", script)
	}
	for _, c := range cases {
		t.Run(c[0], func(t *testing.T) {
			args := []string{"-I", "-B", filepath.Join(root, "testdata", c[0]), c[1]}
			out, err := exec.CommandContext(t.Context(), py, args...).CombinedOutput()
			if err != nil {
				t.Fatalf("%s: err %v, want exit 0; output:\n%s", c[0], err, out)
			}
		})
	}
}
