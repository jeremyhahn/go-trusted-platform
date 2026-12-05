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

// Guards the CI BuildKit builders (DS-11377, after #2672).
//
// Every job of ci.yml and scans.yml that creates a docker-container builder
// must:
//
//   - pin the BuildKit image by digest at create (ciBuildKitImage), keeping
//     cgroup-parent=ci.slice, default-load=true and network=host;
//   - name its builder for itself: BUILDX_BUILDER in the job env carries the
//     run id, the run attempt, the job id and the matrix leg, so no two jobs
//     or legs share a builder;
//   - remove the builder at job end even on failure: an `if: always()` step
//     runs `docker buildx rm "$BUILDX_BUILDER"`.

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

const (
	// ciBuildKitImage is the BuildKit image every CI builder runs, by digest.
	ciBuildKitImage = "moby/buildkit:v0.35.1@sha256:baf6138eb8c37644800c7c913fba051e840ebb9ba13eaf92d92ef9a1712d0b4c"

	// ciBuildxCreate starts a builder in a step's run script.
	ciBuildxCreate = "docker buildx create"

	// ciBuildxRemove removes the job's builder at job end.
	ciBuildxRemove = `docker buildx rm "$BUILDX_BUILDER"`
)

// ciBuildKitDriverOpts must all be on every builder create.
var ciBuildKitDriverOpts = []string{
	"--driver docker-container",
	"--driver-opt image=" + ciBuildKitImage,
	"--driver-opt cgroup-parent=ci.slice",
	"--driver-opt default-load=true",
	"--driver-opt network=host",
}

// ciBuildKitNameParts must all be in a builder job's BUILDX_BUILDER.
var ciBuildKitNameParts = []string{
	"${{ github.run_id }}",
	"${{ github.run_attempt }}",
	"${{ github.job }}",
	"${{ strategy.job-index }}",
}

type ciBuildKitStep struct {
	Name string `yaml:"name"`
	If   string `yaml:"if"`
	Run  string `yaml:"run"`
}

type ciBuildKitJob struct {
	Env   map[string]string `yaml:"env"`
	Steps []ciBuildKitStep  `yaml:"steps"`
}

type ciBuildKitWorkflow struct {
	Jobs map[string]ciBuildKitJob `yaml:"jobs"`
}

// ciBuildKitProblems returns one line per builder rule a workflow breaks, and
// the number of jobs that create a builder.
func ciBuildKitProblems(file string, data []byte) ([]string, int, error) {
	var wf ciBuildKitWorkflow
	if err := yaml.Unmarshal(data, &wf); err != nil {
		return nil, 0, err
	}
	var problems []string
	ids := make([]string, 0, len(wf.Jobs))
	for id := range wf.Jobs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	builders := 0
	for _, id := range ids {
		job := wf.Jobs[id]
		where := file + " job " + id
		creates := 0
		for _, step := range job.Steps {
			for _, line := range strings.Split(step.Run, "\n") {
				if !strings.Contains(line, ciBuildxCreate) {
					continue
				}
				creates++
				for _, opt := range ciBuildKitDriverOpts {
					if !strings.Contains(line, opt) {
						problems = append(problems, where+" step "+step.Name+": builder create lacks "+opt)
					}
				}
				if !strings.Contains(line, `--name "$BUILDX_BUILDER"`) {
					problems = append(problems, where+" step "+step.Name+`: builder create is not named "$BUILDX_BUILDER"`)
				}
			}
		}
		if creates == 0 {
			continue
		}
		builders++
		name := job.Env["BUILDX_BUILDER"]
		for _, part := range ciBuildKitNameParts {
			if !strings.Contains(name, part) {
				problems = append(problems, where+": BUILDX_BUILDER "+name+" lacks "+part)
			}
		}
		removed := false
		for _, step := range job.Steps {
			if strings.TrimSpace(step.If) == "always()" && strings.Contains(step.Run, ciBuildxRemove) {
				removed = true
			}
		}
		if !removed {
			problems = append(problems, where+": no if: always() step runs "+ciBuildxRemove)
		}
	}
	return problems, builders, nil
}

// TestCIBuildKitBuilders checks ci.yml's and scans.yml's builder jobs.
func TestCIBuildKitBuilders(t *testing.T) {
	root := repoRoot(t)
	want := map[string]int{ciWorkflowFile: 7, scansWorkflowFile: 1}
	for file, jobs := range want {
		data, err := os.ReadFile(filepath.Join(root, file))
		require.NoError(t, err)
		problems, builders, err := ciBuildKitProblems(file, data)
		require.NoError(t, err)
		require.Empty(t, problems)
		require.Equal(t, jobs, builders, "%s: jobs that create a BuildKit builder", file)
	}
}

// TestCIBuildKitBuildersCatchBreaks feeds the checker workflows that break
// each rule.
func TestCIBuildKitBuildersCatchBreaks(t *testing.T) {
	const good = `jobs:
  build:
    env:
      BUILDX_BUILDER: p-${{ github.run_id }}-${{ github.run_attempt }}-${{ github.job }}-${{ strategy.job-index }}
    steps:
      - name: Prepare
        run: |
          docker buildx create --name "$BUILDX_BUILDER" --driver docker-container --driver-opt image=` + ciBuildKitImage + ` --driver-opt cgroup-parent=ci.slice --driver-opt default-load=true --driver-opt network=host
      - name: Tear down
        if: always()
        run: |
          docker buildx rm "$BUILDX_BUILDER" >/dev/null 2>&1 || true
`
	problems, builders, err := ciBuildKitProblems("good.yml", []byte(good))
	require.NoError(t, err)
	require.Empty(t, problems)
	require.Equal(t, 1, builders)

	cases := []struct {
		name, from, to, want string
	}{
		{"unpinned image", "--driver-opt image=" + ciBuildKitImage + " ", "", "lacks --driver-opt image="},
		{"tag without digest", ciBuildKitImage, "moby/buildkit:v0.35.1", "lacks --driver-opt image="},
		{"other digest", "baf6138e", "00000000", "lacks --driver-opt image="},
		{"no ci.slice", " --driver-opt cgroup-parent=ci.slice", "", "lacks --driver-opt cgroup-parent=ci.slice"},
		{"shared builder name", "p-${{ github.run_id }}-${{ github.run_attempt }}-${{ github.job }}-${{ strategy.job-index }}", "p-ci-slice", "lacks ${{ github.run_id }}"},
		{"no matrix leg", "-${{ strategy.job-index }}", "", "lacks ${{ strategy.job-index }}"},
		{"rm not always", "        if: always()\n", "", "no if: always() step"},
		{"prune not rm", `docker buildx rm "$BUILDX_BUILDER"`, `docker buildx prune --builder "$BUILDX_BUILDER"`, "no if: always() step"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bad := strings.Replace(good, tc.from, tc.to, 1)
			require.NotEqual(t, good, bad)
			problems, _, err := ciBuildKitProblems("bad.yml", []byte(bad))
			require.NoError(t, err)
			require.NotEmpty(t, problems)
			require.Contains(t, strings.Join(problems, "\n"), tc.want)
		})
	}
}
