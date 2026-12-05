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
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// ci-template v1.81 (Tenant Agent order 2026-12-04 12:40Z): the failure-issue
// job and ci.yml's pull-request-only cancel.
const (
	// failureIssueJob is the v1.81 job that calls failure-issue.yml on a
	// schedule run. It is a reusable-workflow caller (`uses:`), so GitHub
	// allows it no runs-on, no timeout-minutes and no steps, and it needs
	// every job, ci-gate too, so it is outside ci-gate's needs. Only this
	// job, calling exactly failureIssueWorkflow with no runs-on and no
	// steps, is exempt from the runner, runner-selection, tier and gate
	// rules; failureIssueFindings holds it to its own.
	failureIssueJob      = "failure-issue"
	failureIssueWorkflow = "./.github/workflows/failure-issue.yml"
	// failureIssueIf runs the job after every job, whatever they returned,
	// on a github.com schedule run only: never on a pull_request,
	// merge_group, push or dispatch run.
	failureIssueIf = "${{ always() && github.server_url == 'https://github.com' && github.event_name == 'schedule' }}"
	// failureIssueNeedsInput hands failure-issue.yml every job's result.
	failureIssueNeedsInput = "${{ toJSON(needs) }}"

	// ciCancelInProgress is ci.yml's cancel-in-progress since ci-template
	// v1.81: true on a pull request only, so a superseded pull request run
	// is cancelled and a push, merge_group or schedule run never is (a
	// cancelled schedule run would open no failure issue). ci.yml must carry
	// exactly this; every other pull_request workflow keeps the literal true.
	ciCancelInProgress = "${{ github.event_name != 'push' && github.event_name != 'merge_group' && github.event_name != 'schedule' }}"
)

// failureIssueKeys are the only keys ci-template v1.81's failure-issue job
// carries. Anything else (runs-on, steps, timeout-minutes, secrets, env,
// container, strategy) is refused: the job runs failure-issue.yml's own job
// and nothing of its own.
var failureIssueKeys = []string{"name", "needs", "if", "permissions", "uses", "with"}

// isFailureIssueCaller reports whether a job is ci-template v1.81's
// failure-issue job calling failure-issue.yml. No other name and no other
// workflow is the caller.
func isFailureIssueCaller(name, uses string) bool {
	return name == failureIssueJob && uses == failureIssueWorkflow
}

// failureIssueExempt reports whether a parsed ci.yml job is the
// failure-issue caller with no runner and no steps of its own, the only job
// the tier and gate rules skip.
func failureIssueExempt(j ciJob) bool {
	return isFailureIssueCaller(j.ID, j.Uses) && j.RunsOn == "" && len(j.Steps) == 0
}

// failureIssueFindings holds ci.yml's v1.81 failure-issue job to its rules:
// it calls exactly failure-issue.yml with only `issues: write`, runs on a
// github.com schedule run only, needs every other job exactly once, ci-gate
// included, hands the callee its needs and ci-gate's id, and is in no job's
// needs and no gate check line, so it never decides a merge.
func failureIssueFindings(wf ciWorkflow) []error {
	var findings []error
	fail := func(line int, job, reason string) {
		findings = append(findings, CITierError{File: wf.File, Line: line, Job: job, Reason: reason})
	}
	var caller ciJob
	found := false
	for _, j := range wf.Jobs {
		if j.ID == failureIssueJob {
			caller, found = j, true
		}
	}
	if !found {
		fail(0, failureIssueJob, "the workflow has no "+failureIssueJob+" job (ci-template v1.81): a failed schedule run would be silent")
		return findings
	}
	def := mappingValue(mappingValue(wf.Doc, "jobs"), failureIssueJob)

	if caller.Uses != failureIssueWorkflow {
		fail(caller.Line, failureIssueJob, fmt.Sprintf("uses %q, want %s", caller.Uses, failureIssueWorkflow))
	}
	if caller.If != failureIssueIf {
		fail(caller.Line, failureIssueJob, fmt.Sprintf("if is %q, want %q: it runs on a github.com schedule run only", caller.If, failureIssueIf))
	}
	for i := 0; i+1 < len(def.Content); i += 2 {
		if key := def.Content[i]; !slices.Contains(failureIssueKeys, key.Value) {
			fail(key.Line, failureIssueJob, "carries "+key.Value+", which ci-template v1.81's caller does not: it runs failure-issue.yml's job and nothing of its own")
		}
	}

	var others []string
	for _, j := range wf.Jobs {
		if j.ID != failureIssueJob {
			others = append(others, j.ID)
		}
	}
	needs := slices.Clone(caller.Needs)
	slices.Sort(needs)
	slices.Sort(others)
	if !slices.Equal(needs, others) {
		fail(caller.Line, failureIssueJob, fmt.Sprintf("needs %v, want every other job exactly once, ci-gate included: %v", caller.Needs, others))
	}

	perms := mappingValue(def, "permissions")
	if perms == nil || len(perms.Content) != 2 || perms.Content[0].Value != "issues" || perms.Content[1].Value != "write" {
		fail(caller.Line, failureIssueJob, "permissions must be exactly `issues: write`, the grant failure-issue.yml needs and no more")
	}

	with := mappingValue(def, "with")
	needsInput, gateInput := mappingValue(with, "needs"), mappingValue(with, "gate-job")
	if with == nil || len(with.Content) != 4 || needsInput == nil || needsInput.Value != failureIssueNeedsInput || gateInput == nil || gateInput.Value != ciGateJobID {
		fail(caller.Line, failureIssueJob, fmt.Sprintf("with must be exactly needs: %s and gate-job: %s", failureIssueNeedsInput, ciGateJobID))
	}

	for _, j := range wf.Jobs {
		if slices.Contains(j.Needs, failureIssueJob) {
			fail(j.Line, j.ID, "needs "+failureIssueJob+", which runs after every job and decides no merge")
		}
		if j.ID != ciGateJobID {
			continue
		}
		if step, ok := gateCheckStep(j); ok {
			checks, _ := parseGateChecks(wf.File, step)
			for _, c := range checks {
				if c.Job == failureIssueJob {
					fail(c.Line, ciGateJobID, "has a check line for "+failureIssueJob+", which is not in its needs and decides no merge")
				}
			}
		}
	}
	return findings
}

// TestCIWorkflowFilesAFailureIssue holds the real ci.yml's failure-issue job
// to its rules (ci-template v1.81).
func TestCIWorkflowFilesAFailureIssue(t *testing.T) {
	wf := loadCIWorkflow(t, repoRoot(t), ciWorkflowFile)
	for _, finding := range failureIssueFindings(wf) {
		t.Error(finding)
	}
	jobs := make(map[string]ciJob, len(wf.Jobs))
	for _, j := range wf.Jobs {
		jobs[j.ID] = j
	}
	require.True(t, failureIssueExempt(jobs[failureIssueJob]), "ci.yml's %s job is not the exempt caller of %s", failureIssueJob, failureIssueWorkflow)
}

// TestCIWorkflowCancelsOnlyPullRequestRuns pins ci.yml's v1.81
// cancel-in-progress, read from ci.yml itself.
func TestCIWorkflowCancelsOnlyPullRequestRuns(t *testing.T) {
	wf := loadCIWorkflow(t, repoRoot(t), ciWorkflowFile)
	cancel := mappingValue(mappingValue(wf.Doc, "concurrency"), "cancel-in-progress")
	require.NotNil(t, cancel, "ci.yml has no concurrency.cancel-in-progress")
	require.Equal(t, ciCancelInProgress, cancel.Value, "ci.yml's cancel-in-progress is not ci-template v1.81's")
	require.Equal(t, "!!str", cancel.ShortTag(), "ci.yml's cancel-in-progress is not an expression")
}

// failureIssueFixtureJob is the fixture's failure-issue caller: every
// fixture job, ci-gate included, in its needs.
const failureIssueFixtureJob = `  failure-issue:
    needs: [lint, preflight, build, race, fips, soak, image, ci-gate]
    if: ` + failureIssueIf + `
    permissions:
      issues: write
    uses: ` + failureIssueWorkflow + `
    with:
      needs: ` + failureIssueNeedsInput + `
      gate-job: ci-gate
`

// failureIssueFixture is fixtureTieredCI with the failure-issue caller.
const failureIssueFixture = fixtureTieredCI + failureIssueFixtureJob

func TestCITierFindingsAcceptTheFailureIssueCaller(t *testing.T) {
	wf := parseFixture(t, failureIssueFixture)
	require.Empty(t, ciTierFindings(wf))
	require.Empty(t, failureIssueFindings(wf))
}

// Each case breaks the caller once. The exemption must not outlive any of
// them: a caller that is not exactly the v1.81 one falls back to the tier and
// gate rules, and failureIssueFindings names what drifted.
func TestCITierFindingsHoldTheFailureIssueCaller(t *testing.T) {
	cases := []struct {
		name string
		old  string
		new  string
		want string
	}{
		{"calls another workflow", "    uses: " + failureIssueWorkflow + "\n", "    uses: ./.github/workflows/scans.yml\n", "failure-issue: uses \"./.github/workflows/scans.yml\""},
		{"calls another workflow, loses the tier exemption", "    uses: " + failureIssueWorkflow + "\n", "    uses: ./.github/workflows/scans.yml\n", "failure-issue: if: "},
		{"calls a remote copy of the workflow", "    uses: " + failureIssueWorkflow + "\n", "    uses: jeremyhahn/go-trusted-platform/.github/workflows/failure-issue.yml@main\n", "failure-issue: uses "},
		{"renamed", "  failure-issue:\n", "  failure-issue-x:\n", "failure-issue-x: if: "},
		{"on a runner", "    uses: " + failureIssueWorkflow + "\n", "    uses: " + failureIssueWorkflow + "\n    runs-on: bigdisk\n", "carries runs-on"},
		{"on a runner, loses the tier exemption", "    uses: " + failureIssueWorkflow + "\n", "    uses: " + failureIssueWorkflow + "\n    runs-on: bigdisk\n", "failure-issue: not in ci-gate's needs"},
		{"with steps of its own", "    uses: " + failureIssueWorkflow + "\n", "    uses: " + failureIssueWorkflow + "\n    steps:\n      - run: echo\n", "carries steps"},
		{"with a timeout", "    uses: " + failureIssueWorkflow + "\n", "    uses: " + failureIssueWorkflow + "\n    timeout-minutes: 5\n", "carries timeout-minutes"},
		{"inherits the secrets", "    uses: " + failureIssueWorkflow + "\n", "    uses: " + failureIssueWorkflow + "\n    secrets: inherit\n", "carries secrets"},
		{"off the schedule", "    if: " + failureIssueIf + "\n", "    if: ${{ always() }}\n", "failure-issue: if is"},
		{"on any server", "    if: " + failureIssueIf + "\n", "    if: ${{ always() && github.event_name == 'schedule' }}\n", "failure-issue: if is"},
		{"does not need ci-gate", "image, ci-gate]\n    if: " + failureIssueIf, "image]\n    if: " + failureIssueIf, "want every other job exactly once"},
		{"does not need a job", "[lint, preflight, build, race, fips, soak, image, ci-gate]", "[lint, preflight, build, fips, soak, image, ci-gate]", "want every other job exactly once"},
		{"needs a job twice", "[lint, preflight, build, race, fips, soak, image, ci-gate]", "[lint, lint, preflight, build, race, fips, soak, image, ci-gate]", "want every other job exactly once"},
		{"gate needs failure-issue", "needs: [lint, preflight, build, race, fips, soak, image]", "needs: [lint, preflight, build, race, fips, soak, image, failure-issue]", "ci-gate: needs failure-issue"},
		{"another job needs failure-issue", "    needs: lint\n  fips:", "    needs: [lint, failure-issue]\n  fips:", "race: needs failure-issue"},
		{"a gate check line for it", "          check main fips \"$RESULT_FIPS\"\n", "          check main fips \"$RESULT_FIPS\"\n          check pr failure-issue \"$RESULT_FIPS\"\n", "has a check line for failure-issue"},
		{"widened permissions", "      issues: write\n", "      issues: write\n      contents: write\n", "permissions must be exactly"},
		{"another permission", "      issues: write\n", "      pull-requests: write\n", "permissions must be exactly"},
		{"no permissions", "    permissions:\n      issues: write\n", "", "permissions must be exactly"},
		{"another gate job", "      gate-job: ci-gate\n", "      gate-job: lint\n", "with must be exactly"},
		{"a narrowed needs input", "      needs: " + failureIssueNeedsInput + "\n", "      needs: ${{ toJSON(needs.lint) }}\n", "with must be exactly"},
		{"an extra input", "      gate-job: ci-gate\n", "      gate-job: ci-gate\n      extra: x\n", "with must be exactly"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mutated := strings.Replace(failureIssueFixture, tc.old, tc.new, 1)
			require.NotEqual(t, failureIssueFixture, mutated, "the mutation did not apply")
			wf := parseFixture(t, mutated)

			var rendered []string
			for _, finding := range append(ciTierFindings(wf), failureIssueFindings(wf)...) {
				var tierErr CITierError
				require.ErrorAs(t, finding, &tierErr)
				rendered = append(rendered, finding.Error())
			}
			require.NotEmpty(t, rendered)
			require.True(t, slices.ContainsFunc(rendered, func(s string) bool { return strings.Contains(s, tc.want) }),
				"no finding contains %q:\n%s", tc.want, strings.Join(rendered, "\n"))
		})
	}
}

// A workflow without the caller fails the presence rule.
func TestFailureIssueFindingsRejectAMissingCaller(t *testing.T) {
	findings := failureIssueFindings(parseFixture(t, fixtureTieredCI))
	require.Len(t, findings, 1)
	require.Contains(t, findings[0].Error(), "has no failure-issue job")
}
