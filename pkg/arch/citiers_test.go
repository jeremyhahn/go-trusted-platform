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
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// ci.yml runs in two tiers (#852, ci-template v1.23). The PR tier runs on
// every pull_request; the full tier runs on push to main, on
// workflow_dispatch, and on a PR labelled `ci:full`. CI Gate is the one
// required check, so it alone decides whether a skipped job is the tier
// working or a job that silently never ran. These tests hold the three places
// a tier is written down — the job's `if:`, the gate's `needs`, and the gate's
// tagged `check` line — to one another. The docs tier (ci-template v1.24) is
// the PR-tier work a docs-only PR skips: those jobs need the `changes` job and
// skip when its docs_only output is `true`. A draft PR runs no CI
// (ci-template v1.26): every job's `if:` carries the draft guard, and the gate
// fails on a draft. The nightly tier (ci-template v1.27, ruling 135) runs on
// main's schedule and on a dispatch: its soak may skip only when the gate's
// NIGHTLY flag is not `true`. The main tier (#1411, ruling 297) runs on main,
// the schedule and dispatch, never on a pull request (DS-4613): FIPS is gated
// there, and its skip passes only when the gate's PULL_REQUEST flag is `true`.

const (
	ciWorkflowFile = ".github/workflows/ci.yml"
	ciGateJobID    = "ci-gate"
	// ciGateIf runs the gate after every job, failed or skipped (v1.53): on a
	// pull request and, since ci-template v1.64, on a merge queue entry
	// (merge_group) always(), so a cancelled PR or queue run still posts a red
	// gate and the queue never reads a skip as a pass; off those events
	// !cancelled(), so a main run a newer main push cancels posts no gate at
	// all. Never on a schedule run the schedule guard found busy (v1.29.3):
	// that run posts `skipped`, never a green nightly. ci-template v1.67: when
	// the repository variable CI_MERGE_QUEUE is `true` a pull request takes
	// !cancelled() too, since the queue's merge_group run (still always())
	// is what guards main.
	// v1.73 (item 408): under the merge queue a draft pull request's held
	// run skips the gate (the last clause).
	ciGateIf = "${{ ((github.event_name == 'merge_group' || (startsWith(github.event_name, 'pull_request') && vars.CI_MERGE_QUEUE != 'true')) && always() || !cancelled()) && (github.event_name != 'schedule' || needs.preflight.outputs.verdict != 'busy') && !(github.event_name == 'pull_request' && vars.CI_MERGE_QUEUE == 'true' && needs.preflight.result == 'success' && needs.preflight.outputs.verdict == 'held' && startsWith(needs.preflight.outputs.hold, 'draft')) }}"
	// ciGateIfV170 is the gate's if: before ci-template v1.73.
	ciGateIfV170 = "${{ ((github.event_name == 'merge_group' || (startsWith(github.event_name, 'pull_request') && vars.CI_MERGE_QUEUE != 'true')) && always() || !cancelled()) && (github.event_name != 'schedule' || needs.preflight.outputs.verdict != 'busy') }}"
	// ciGateIfV164 is the gate's if: before ci-template v1.67, kept so the
	// mutation tests prove it is refused if it comes back.
	ciGateIfV164 = "${{ ((startsWith(github.event_name, 'pull_request') || github.event_name == 'merge_group') && always() || !cancelled()) && (github.event_name != 'schedule' || needs.preflight.outputs.verdict != 'busy') }}"

	// scheduleGuardJobID is the job that, on a schedule run, reads whether a
	// main push run is in flight and sets `verdict` (v1.29.3, ruling
	// 255(10)/(11)(c)): the preflight job's guard step since ci-template
	// v1.34, which also refuses a dispatch off main and a checkpoint-branch
	// PR (v1.30).
	scheduleGuardJobID = "preflight"

	// bigdiskLabel is the runner label of the jobs the schedule guard holds.
	bigdiskLabel = "bigdisk"

	// scheduleGuardExpr is the clause every bigdisk job's `if:` carries: the
	// guard's `run` on every event (ci-template v1.30), so a schedule run
	// skips while main is busy and a refused run skips everywhere.
	scheduleGuardExpr = "needs.preflight.outputs.verdict == 'run'"
	// sameRepoExpr holds a job to pushes and same-repository pull requests.
	sameRepoExpr = "github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository"

	// prTierGuardedIf, docsOnlyGuardedIf, fullTierGuardedIf and
	// nightlyGuardedIf are the tier `if:`s of a bigdisk job, character for
	// character: the tier's own condition and the schedule guard.
	// docsOnlyGuardedIf (2026-11-10, m2406): race on the bigdisk runner.
	prTierGuardedIf   = "${{ " + draftGuard + " && (" + scheduleGuardExpr + ") }}"
	docsOnlyGuardedIf = "${{ needs.preflight.outputs.docs_only != 'true' && " + draftGuard + " && (" + scheduleGuardExpr + ") }}"
	// docsOnlyGuardedSameRepoIf is docsOnlyGuardedIf plus the fork guard
	// the image job carries (#2076): its waived self-hosted runner only
	// serves pushes and same-repository pull requests.
	docsOnlyGuardedSameRepoIf = "${{ needs.preflight.outputs.docs_only != 'true' && " + draftGuard + " && (" + scheduleGuardExpr + ") && (" + sameRepoExpr + ") }}"
	fullTierGuardedIf         = "${{ (" + fullTierExpr + ") && " + draftGuard + " && (" + scheduleGuardExpr + ") }}"
	// webFullTierGuardedIf is fullTierGuardedIf that also runs on a pull
	// request whose diff touches web/, pkg/api/rest/, pkg/api/daemon/ or
	// pkg/webservice/ (preflight's web_changed output,
	// Tenant 15:45Z 11-28): web-e2e runs the real-server Playwright specs in
	// a web PR's own run. It is a full-tier job: the gate lets its skip
	// through only off the full tier, and a run that fails fails the gate.
	webFullTierGuardedIf = "${{ (" + fullTierExpr + " || needs.preflight.outputs.web_changed == 'true') && " + draftGuard + " && (" + scheduleGuardExpr + ") }}"
	// integrationFullTierGuardedIf is fullTierGuardedIf that also skips a
	// ci:full pull request whose diff misses INTEGRATION_PATTERN (ci-template
	// v1.76, preflight's integration_paths, never false off a pull request):
	// the integration-image and integration jobs.
	integrationFullTierGuardedIf = "${{ (" + fullTierExpr + ") && " + draftGuard + " && (" + scheduleGuardExpr + ") && needs.preflight.outputs.integration_paths != 'false' }}"
	nightlyGuardedIf             = "${{ (" + nightlyExpr + ") && " + scheduleGuardExpr + " }}"

	// scheduleEnv and scheduleGuardEnv are the gate's schedule flag and the
	// guard's verdict: on a schedule run the gate fails on any verdict but
	// `run`.
	scheduleEnv           = "SCHEDULE"
	scheduleEnvValue      = "${{ github.event_name == 'schedule' }}"
	scheduleGuardEnv      = "SCHEDULE_GUARD"
	scheduleGuardEnvValue = "${{ needs.preflight.outputs.verdict }}"

	tierPR   = "pr"
	tierDocs = "docs"
	tierFull = "full"

	// tierNightly is the scheduled tier (ci-template v1.27, ruling 135): the
	// soak runs on main's schedule and on a dispatch, never on a PR or a push.
	tierNightly = "nightly"

	// tierDiff is the pull-request-diff tier (ci-template v1.80): gitleaks
	// scans a pull request's or a merge group's diff, so it runs on those two
	// events only, never on a push, a schedule or a dispatch.
	tierDiff = "diff"

	// diffTierGuardedIf is the v1.80 diff tier's `if:` (before its mq_skip
	// suffix): the two diff events, the draft guard and the schedule guard's
	// verdict.
	diffTierGuardedIf = "${{ (github.event_name == 'pull_request' || github.event_name == 'merge_group') && " + draftGuard + " && " + scheduleGuardExpr + " }}"

	// nightlyExpr selects the nightly tier. A PR event never matches it, so
	// the draft guard is not repeated in nightlyIf.
	nightlyExpr = "github.event_name == 'schedule' || github.event_name == 'workflow_dispatch'"

	// nightlyIf is the `if:` of every nightly-tier job, character for character.
	nightlyIf = "${{ " + nightlyExpr + " }}"

	// nightlyEnv is the gate's nightly flag: the gate lets a nightly-tier
	// job's skip through only when it reads anything but `true`.
	nightlyEnv      = "NIGHTLY"
	nightlyEnvValue = nightlyIf

	// tierMain is the tier of a job that runs on every event but a pull
	// request: push to main, the schedule and dispatch (#1411, ruling 297).
	// The gate lets its skip through only on a pull request.
	tierMain = "main"

	// pullRequestEnv is the gate's pull-request flag: the gate lets a
	// main-tier job's skip through only when it reads exactly `true`.
	pullRequestEnv      = "PULL_REQUEST"
	pullRequestEnvValue = "${{ github.event_name == 'pull_request' }}"

	// changesJobID is the job whose docs_only output selects the docs tier
	// (the preflight job's changed-files step since ci-template v1.34).
	changesJobID = "preflight"

	// draftGuard is in every job's `if:`: a draft PR runs no CI (v1.26).
	draftGuard = "!github.event.pull_request.draft"

	// prTierIf is the `if:` of every PR-tier job: the draft guard alone.
	prTierIf = "${{ " + draftGuard + " }}"

	// heldGuard skips a job on a run preflight held (ci-template v1.67: a
	// draft, a PR that conflicts with its base, or a hold label).
	heldGuard = "needs.preflight.outputs.verdict != 'held'"

	// prTierHeldIf is a PR-tier job that reads the runner selection preflight
	// skips on a held run (Signatures): the draft guard and heldGuard.
	prTierHeldIf = "${{ " + draftGuard + " && " + heldGuard + " }}"

	// preflightIf is preflight's own `if:` since ci-template v1.67: none, so
	// a draft's run reaches the hold step and CI Gate reports it HELD. It is
	// the PR tier, and only preflight may carry it.
	preflightIf = ""

	// docsOnlyIf is the condition every docs-tier job carries as its own
	// `if:`, character for character: it runs unless docs_only is `true`.
	docsOnlyIf = "${{ needs.preflight.outputs.docs_only != 'true' && " + draftGuard + " }}"

	// docsOnlyEnv is the gate's rendering of the changes job's output: the
	// gate lets a docs-tier job's skip through only when it reads exactly
	// `true` (and FULL_TIER exactly `false`).
	docsOnlyEnv      = "DOCS_ONLY"
	docsOnlyEnvValue = "${{ needs.preflight.outputs.docs_only }}"

	// fullTierExpr selects the full tier: every event but pull_request, and a
	// PR labelled ci:full. The workflow's CI_FULL_TIER env is this
	// expression; a job-level `if:` cannot read env, so each full-tier job
	// repeats it in fullTierIf.
	fullTierExpr = "github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'ci:full')"

	// fullTierIf is the condition every full-tier job carries as its own `if:`,
	// character for character.
	fullTierIf = "${{ (" + fullTierExpr + ") && " + draftGuard + " }}"

	// mainOnlyIf is the `if:` of every main-tier job: push to main, the
	// schedule and workflow_dispatch, never a pull request, `ci:full` or not
	// (m1355 / DS-3878, DS-4613; gated since #1411, ruling 297).
	mainOnlyIf = "${{ github.event_name != 'pull_request' }}"

	// mainOnlyGuardedIf is the `if:` of a main-tier job on the bigdisk pool:
	// mainOnlyIf and the schedule guard (m2475).
	mainOnlyGuardedIf = "${{ github.event_name != 'pull_request' && (" + scheduleGuardExpr + ") }}"

	// bigdiskRoute is the `runs-on:` that sends a push to main and a pull
	// request from this repository to the bigdisk pool, and every other
	// event (a fork's pull request, the schedule, workflow_dispatch) to
	// ubuntu-latest. The preflight job (the changed files and the schedule
	// guard, ci-template v1.34) cannot carry the schedule guard: it cannot
	// need itself, and it feeds the docs tier. On exactly this expression it
	// needs none, because a schedule run never reaches the pool (m2475).
	// Owner ruling 999 retired this route from ci.yml (every job there is on
	// ubuntu-latest unless a measured reason keeps it self-hosted); the
	// fixtures keep it so the rule above still holds for a job that takes it.
	bigdiskRoute = `${{ ((github.event_name == 'push' && github.ref == 'refs/heads/main') || (github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository)) && fromJSON('["self-hosted","linux","x64","bigdisk"]') || 'ubuntu-latest' }}`

	// ciFullTierEnv is the workflow-level env the steps and the gate read. It
	// is fullTierExpr less a workflow_dispatch off main (ci-template v1.30
	// fix 5): the guard refuses that run, and no job runs a full tier on a
	// PR branch.
	ciFullTierEnv      = "CI_FULL_TIER"
	ciFullTierEnvValue = "${{ (github.event_name != 'pull_request' && (github.event_name != 'workflow_dispatch' || github.ref == 'refs/heads/main')) || contains(github.event.pull_request.labels.*.name, 'ci:full') }}"

	// fullTierEnv is the gate's rendering of CI_FULL_TIER: the gate lets a
	// full-tier job's skip through only when it reads exactly `false`.
	fullTierEnv      = "FULL_TIER"
	fullTierEnvValue = "${{ env." + ciFullTierEnv + " }}"

	// draftEnv is the gate's draft flag: the gate fails when it reads `true`.
	draftEnv      = "DRAFT"
	draftEnvValue = "${{ github.event.pull_request.draft == true }}"

	// supersededGroup keys a run by workflow AND ref, so a push to a PR cancels
	// only that PR's older run (#510). On main it keys by event alone
	// (ci-template v1.53, `main-{event}`, ruling 1087): a newer main push
	// cancels the older main run in progress, and a dispatch never shares a
	// group with a push. Since ci-template v1.61 each push to main has its own
	// group, `main-push-{sha}`, so no main push cancels another; a dispatch
	// keeps `main-{event}`. A schedule
	// run keys by repository alone, tested first (v1.29.3, ruling
	// 255(10)/(11)(c)), so a repository has one schedule run at a time. Gitea
	// 1.27.1 evaluates expressions in `group`, not in `cancel-in-progress`.
	supersededGroup = "${{ github.workflow }}-${{ github.event_name == 'schedule' && format('schedule-{0}', github.repository) || github.ref == 'refs/heads/main' && github.event_name == 'push' && format('main-push-{0}', github.sha) || github.ref == 'refs/heads/main' && format('main-{0}', github.event_name) || github.ref }}"
)

// prTriggerTypes are ci.yml's pull_request activity types. `ci:full` takes
// effect on the PR's next push or update-branch: there is no `labeled`, see
// labelTypes. `ready_for_review` (handbook v1.35.3, DS-8545) starts the run
// when a draft is marked ready; there is no `edited`.
var prTriggerTypes = []string{"opened", "synchronize", "reopened", "ready_for_review"}

// labelTypes are the pull_request activity types a label change matches. Gitea
// 1.27.1 sends every label add AND remove as `label_updated`, which its
// matcher (modules/actions/workflows.go, matchPullRequestEvent) maps to
// `labeled` without looking at which label moved. A workflow that cancels
// superseded runs and triggers on one restarts the PR's whole run on every
// label change (#853), and a run whose jobs an `if:` skips posts `skipped`
// over the real run's contexts, the required CI Gate among them.
var labelTypes = []string{"labeled", "unlabeled"}

// tierByIf maps a job's `if:` to its tier. Any other condition, no `if:`
// included, belongs to no tier and is a finding.
var tierByIf = map[string]string{
	prTierIf:     tierPR,
	prTierHeldIf: tierPR,
	docsOnlyIf:   tierDocs,
	fullTierIf:   tierFull,
	nightlyIf:    tierNightly,
	mainOnlyIf:   tierMain,

	prTierGuardedIf:              tierPR,
	docsOnlyGuardedIf:            tierDocs,
	docsOnlyGuardedSameRepoIf:    tierDocs,
	fullTierGuardedIf:            tierFull,
	webFullTierGuardedIf:         tierFull,
	integrationFullTierGuardedIf: tierFull,
	mainOnlyGuardedIf:            tierMain,
	nightlyGuardedIf:             tierNightly,
	diffTierGuardedIf:            tierDiff,
}

// scheduleGuardedIf holds the `if:`s that read the schedule guard's verdict.
var scheduleGuardedIf = map[string]bool{
	prTierGuardedIf:              true,
	docsOnlyGuardedIf:            true,
	docsOnlyGuardedSameRepoIf:    true,
	fullTierGuardedIf:            true,
	webFullTierGuardedIf:         true,
	integrationFullTierGuardedIf: true,
	mainOnlyGuardedIf:            true,
	nightlyGuardedIf:             true,
	diffTierGuardedIf:            true,
}

// gatedTiers are the tiers a gate `check` line may carry.
var gatedTiers = []string{tierPR, tierDocs, tierFull, tierNightly, tierMain, tierDiff}

// tierLabel names a gated tier in a finding.
var tierLabel = map[string]string{
	tierPR:      "PR",
	tierDocs:    "docs",
	tierFull:    "full",
	tierNightly: "nightly",
	tierMain:    "main",
	tierDiff:    "diff",
}

// mqSkipExpr is ci-template v1.80's merge queue skip for one job: a merge
// group run whose preflight proved the job's result on the same tree lists
// it in mq_skip.
func mqSkipExpr(job string) string {
	return "contains(needs.preflight.outputs.mq_skip, '," + job + ",')"
}

// jobTierIf returns j's `if:` without the ci-template v1.80 suffix, so the
// rest is matched against tierByIf. The suffix is ` && !<mqSkipExpr(j)>`
// naming j itself, or, for a job that only feeds another (integration-image
// feeds integration), ` && !(<mqSkipExpr(j)> && <mqSkipExpr(dependent)>)`
// naming j and a job that needs it. A suffix naming any other job is left in
// place, so the `if:` is no tier.
func jobTierIf(j ciJob, jobs map[string]ciJob) string {
	const end = " }}"
	body, ok := strings.CutSuffix(j.If, end)
	if !ok {
		return j.If
	}
	if base, ok := strings.CutSuffix(body, " && !"+mqSkipExpr(j.ID)); ok {
		return base + end
	}
	for _, d := range jobs {
		if d.ID == ciGateJobID || !slices.Contains(d.Needs, j.ID) {
			continue
		}
		if base, ok := strings.CutSuffix(body, " && !("+mqSkipExpr(j.ID)+" && "+mqSkipExpr(d.ID)+")"); ok {
			return base + end
		}
	}
	return j.If
}

var (
	// gateCheckLineRe matches any `check` invocation in the gate's script, so
	// an untagged or malformed one is reported rather than overlooked.
	gateCheckLineRe = regexp.MustCompile(`^\s*check\s`)

	// gateCheckRe captures a well-formed `check <tier> <job> "$RESULT_X"`,
	// with an optional trailing shell comment (v1.80 tags its new line).
	gateCheckRe = regexp.MustCompile(`^\s*check\s+(\S+)\s+(\S+)\s+"\$(\w+)"\s*(?:#.*)?$`)
)

// CITierError reports one way ci.yml's tiers, jobs and gate disagree.
type CITierError struct {
	// File is the repo-relative workflow file.
	File string

	// Line is the 1-based line in File, or 0 when unknown.
	Line int

	// Job is the job id (or workflow key) the finding is about.
	Job string

	// Reason says what is wrong and what fixes it.
	Reason string
}

// Error renders the finding as a clickable file:line reference.
func (e CITierError) Error() string {
	return fmt.Sprintf("%s:%d: %s: %s", e.File, e.Line, e.Job, e.Reason)
}

// ciStep is one workflow step, reduced to what the tier check reads.
type ciStep struct {
	Env map[string]string
	Run string

	// RunLine is the 1-based file line of the script's first line.
	RunLine int
}

// ciJob is one workflow job, reduced to what the tier check reads.
type ciJob struct {
	ID     string
	Line   int
	If     string
	RunsOn string
	Needs  []string
	// Uses is the reusable workflow a caller job runs (ci-template v1.81's
	// failure-issue job), empty for a job with steps.
	Uses string
	// Env is the job-level env, which every step inherits.
	Env   map[string]string
	Steps []ciStep
}

// ciGateCheck is one tagged `check` line in the gate's script.
type ciGateCheck struct {
	Tier   string
	Job    string
	EnvVar string
	Line   int
}

// ciWorkflow is a parsed workflow file.
type ciWorkflow struct {
	File string

	// Doc is the top-level mapping, for checks that read beyond the jobs.
	Doc *yaml.Node

	PRTypes     []string
	PRTypesLine int

	// Jobs are in file order.
	Jobs []ciJob
}

// mappingValue returns the value under key in a YAML mapping, or nil when the
// node is nil, is not a mapping, or has no such key.
func mappingValue(node *yaml.Node, key string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return node.Content[i+1]
		}
	}
	return nil
}

// parseCIWorkflow parses a workflow file's bytes. It reads the YAML node tree
// rather than a struct so findings can carry line numbers, and so `on:` is
// read as the key it is rather than a YAML 1.1 boolean.
func parseCIWorkflow(file string, data []byte) (ciWorkflow, error) {
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return ciWorkflow{}, TestReachLoadError{File: file, Detail: "workflow is not valid YAML", Err: err}
	}
	if len(root.Content) != 1 || root.Content[0].Kind != yaml.MappingNode {
		return ciWorkflow{}, TestReachLoadError{File: file, Detail: "workflow is not a YAML mapping"}
	}
	wf := ciWorkflow{File: file, Doc: root.Content[0]}

	types := mappingValue(mappingValue(mappingValue(wf.Doc, "on"), "pull_request"), "types")
	if types != nil {
		wf.PRTypesLine = types.Line
		if err := types.Decode(&wf.PRTypes); err != nil {
			return ciWorkflow{}, TestReachLoadError{File: file, Line: types.Line, Detail: "on.pull_request.types is not a list", Err: err}
		}
	}

	jobs := mappingValue(wf.Doc, "jobs")
	if jobs == nil || jobs.Kind != yaml.MappingNode {
		return ciWorkflow{}, TestReachLoadError{File: file, Detail: "workflow has no jobs mapping"}
	}
	for i := 0; i+1 < len(jobs.Content); i += 2 {
		job, err := parseCIJob(file, jobs.Content[i], jobs.Content[i+1])
		if err != nil {
			return ciWorkflow{}, err
		}
		wf.Jobs = append(wf.Jobs, job)
	}
	return wf, nil
}

// parseCIJob decodes one job from its key and value nodes.
func parseCIJob(file string, key, value *yaml.Node) (ciJob, error) {
	var raw struct {
		If     string            `yaml:"if"`
		RunsOn yaml.Node         `yaml:"runs-on"`
		Needs  yaml.Node         `yaml:"needs"`
		Uses   string            `yaml:"uses"`
		Env    map[string]string `yaml:"env"`
		Steps  []struct {
			Env map[string]string `yaml:"env"`
			Run yaml.Node         `yaml:"run"`
		} `yaml:"steps"`
	}
	if err := value.Decode(&raw); err != nil {
		return ciJob{}, TestReachLoadError{File: file, Line: key.Line, Detail: "job " + key.Value + " does not decode", Err: err}
	}

	job := ciJob{ID: key.Value, Line: key.Line, If: raw.If, RunsOn: raw.RunsOn.Value, Uses: raw.Uses, Env: raw.Env}
	// A label list: every label, so a bigdisk label in it is seen.
	for _, label := range raw.RunsOn.Content {
		job.RunsOn += " " + label.Value
	}
	if raw.Needs.Kind == yaml.ScalarNode {
		job.Needs = []string{raw.Needs.Value}
	} else if raw.Needs.Kind != 0 {
		if err := raw.Needs.Decode(&job.Needs); err != nil {
			return ciJob{}, TestReachLoadError{File: file, Line: raw.Needs.Line, Detail: "job " + key.Value + ": needs is not a job id or a list", Err: err}
		}
	}

	for _, s := range raw.Steps {
		step := ciStep{Env: s.Env, Run: s.Run.Value, RunLine: s.Run.Line}
		// A block scalar's node sits on the `|` line; its text starts below.
		if s.Run.Style == yaml.LiteralStyle || s.Run.Style == yaml.FoldedStyle {
			step.RunLine++
		}
		job.Steps = append(job.Steps, step)
	}
	return job, nil
}

// loadCIWorkflow reads and parses a workflow file, failing the test on error.
func loadCIWorkflow(t *testing.T, root, rel string) ciWorkflow {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, rel))
	require.NoError(t, err)
	wf, err := parseCIWorkflow(rel, data)
	require.NoError(t, err)
	return wf
}

// gateCheckStep returns the gate step whose script carries the check lines.
func gateCheckStep(gate ciJob) (ciStep, bool) {
	for _, step := range gate.Steps {
		for _, line := range strings.Split(step.Run, "\n") {
			if gateCheckLineRe.MatchString(line) {
				return step, true
			}
		}
	}
	return ciStep{}, false
}

// parseGateChecks extracts the tagged check lines from the gate's script, and
// reports every `check` line that is not in the tagged form.
func parseGateChecks(file string, step ciStep) ([]ciGateCheck, []error) {
	var checks []ciGateCheck
	var findings []error
	for i, line := range strings.Split(step.Run, "\n") {
		if !gateCheckLineRe.MatchString(line) {
			continue
		}
		lineNo := step.RunLine + i
		m := gateCheckRe.FindStringSubmatch(line)
		if m == nil {
			findings = append(findings, CITierError{
				File: file, Line: lineNo, Job: ciGateJobID,
				Reason: "check line is not `check <pr|docs|full> <job> \"$RESULT_X\"`: " + strings.TrimSpace(line),
			})
			continue
		}
		checks = append(checks, ciGateCheck{Tier: m[1], Job: m[2], EnvVar: m[3], Line: lineNo})
	}
	return checks, findings
}

// checkLineFindings validates one tagged check line against the jobs and the
// gate step's env. seen holds the check lines already validated.
func checkLineFindings(file string, c ciGateCheck, jobs map[string]ciJob, env map[string]string, seen map[string]ciGateCheck) []error {
	var findings []error
	fail := func(reason string) {
		findings = append(findings, CITierError{File: file, Line: c.Line, Job: c.Job, Reason: reason})
	}
	if !slices.Contains(gatedTiers, c.Tier) {
		fail(fmt.Sprintf("tier tag %q is none of %q", c.Tier, gatedTiers))
	}
	if _, ok := jobs[c.Job]; !ok || c.Job == ciGateJobID {
		fail("ci-gate checks a job the workflow does not define")
	}
	if prev, dup := seen[c.Job]; dup {
		fail(fmt.Sprintf("checked twice; the first check is at line %d", prev.Line))
	}
	want := "${{ needs." + c.Job + ".result }}"
	if got := env[c.EnvVar]; got != want {
		fail(fmt.Sprintf("$%s is %q in the gate's env, want %q", c.EnvVar, got, want))
	}
	return findings
}

// gateFindings validates the gate job itself and returns its check lines,
// keyed by job id.
func gateFindings(wf ciWorkflow, gate ciJob, jobs map[string]ciJob) (map[string]ciGateCheck, []error) {
	var findings []error
	fail := func(line int, reason string) {
		findings = append(findings, CITierError{File: wf.File, Line: line, Job: ciGateJobID, Reason: reason})
	}
	if gate.If != ciGateIf {
		fail(gate.Line, fmt.Sprintf("if: is %q, want %q: without it a failed job skips the gate instead of failing it", gate.If, ciGateIf))
	}
	for _, need := range gate.Needs {
		if _, ok := jobs[need]; !ok {
			fail(gate.Line, "needs "+need+", which the workflow does not define")
		}
	}

	step, ok := gateCheckStep(gate)
	if !ok {
		fail(gate.Line, "the gate has no check lines")
		return nil, findings
	}
	if got := step.Env[fullTierEnv]; got != fullTierEnvValue {
		fail(step.RunLine, fmt.Sprintf("$%s is %q, want %q, the workflow's full-tier selection", fullTierEnv, got, fullTierEnvValue))
	}
	if got := step.Env[draftEnv]; got != draftEnvValue {
		fail(step.RunLine, fmt.Sprintf("$%s is %q, want %q: a draft PR's gate must fail, not pass on its skips", draftEnv, got, draftEnvValue))
	}
	if _, ok := jobs[scheduleGuardJobID]; !ok {
		fail(gate.Line, "the workflow has no "+scheduleGuardJobID+" job: a schedule run's bigdisk jobs would run while main is busy")
	}
	if got := step.Env[scheduleEnv]; got != scheduleEnvValue {
		fail(step.RunLine, fmt.Sprintf("$%s is %q, want %q: without it a schedule run passes on bigdisk jobs the guard skipped", scheduleEnv, got, scheduleEnvValue))
	}
	if got := step.Env[scheduleGuardEnv]; got != scheduleGuardEnvValue {
		fail(step.RunLine, fmt.Sprintf("$%s is %q, want %q: without it a schedule run passes on bigdisk jobs the guard skipped", scheduleGuardEnv, got, scheduleGuardEnvValue))
	}

	checks, parseErrs := parseGateChecks(wf.File, step)
	findings = append(findings, parseErrs...)
	checked := make(map[string]ciGateCheck, len(checks))
	for _, c := range checks {
		findings = append(findings, checkLineFindings(wf.File, c, jobs, step.Env, checked)...)
		if _, dup := checked[c.Job]; !dup {
			checked[c.Job] = c
		}
	}
	docsTagged := slices.ContainsFunc(checks, func(c ciGateCheck) bool { return c.Tier == tierDocs })
	if got := step.Env[docsOnlyEnv]; docsTagged && got != docsOnlyEnvValue {
		fail(step.RunLine, fmt.Sprintf("$%s is %q, want %q: a docs-tier skip passes only on the changes job's word", docsOnlyEnv, got, docsOnlyEnvValue))
	}
	nightlyTagged := slices.ContainsFunc(checks, func(c ciGateCheck) bool { return c.Tier == tierNightly })
	if got := step.Env[nightlyEnv]; nightlyTagged && got != nightlyEnvValue {
		fail(step.RunLine, fmt.Sprintf("$%s is %q, want %q: without it a nightly run passes on a skipped soak", nightlyEnv, got, nightlyEnvValue))
	}
	mainTagged := slices.ContainsFunc(checks, func(c ciGateCheck) bool { return c.Tier == tierMain })
	if got := step.Env[pullRequestEnv]; mainTagged && got != pullRequestEnvValue {
		fail(step.RunLine, fmt.Sprintf("$%s is %q, want %q: without it a push passes on a skipped main-tier job", pullRequestEnv, got, pullRequestEnvValue))
	}
	return checked, findings
}

// ciTierFindings reports every way ci.yml's triggers, job tiers and gate
// disagree. An empty result means every job is gated, tagged with the tier its
// `if:` gives it, and no PR-tier job waits on a full-tier one.
func ciTierFindings(wf ciWorkflow) []error {
	var findings []error
	if !slices.Equal(wf.PRTypes, prTriggerTypes) {
		findings = append(findings, CITierError{
			File: wf.File, Line: wf.PRTypesLine, Job: "on.pull_request",
			Reason: fmt.Sprintf("types are %v, want %v: ci:full takes effect on the next push, not on a label event", wf.PRTypes, prTriggerTypes),
		})
	}

	envNode := mappingValue(mappingValue(wf.Doc, "env"), ciFullTierEnv)
	if envNode == nil || envNode.Value != ciFullTierEnvValue {
		line, got := 0, ""
		if envNode != nil {
			line, got = envNode.Line, envNode.Value
		}
		findings = append(findings, CITierError{
			File: wf.File, Line: line, Job: "env",
			Reason: fmt.Sprintf("%s is %q, want %q, the full-tier jobs' `if:` without the draft guard", ciFullTierEnv, got, ciFullTierEnvValue),
		})
	}

	jobs := make(map[string]ciJob, len(wf.Jobs))
	for _, j := range wf.Jobs {
		jobs[j.ID] = j
	}
	gate, ok := jobs[ciGateJobID]
	if !ok {
		return append(findings, CITierError{File: wf.File, Job: ciGateJobID, Reason: "the workflow has no ci-gate job"})
	}
	checked, gateErrs := gateFindings(wf, gate, jobs)
	findings = append(findings, gateErrs...)
	// ci-template v1.81: the failure-issue caller is outside the tiers and
	// the gate (it needs ci-gate); wherever it is defined, it is held to its
	// own rules instead.
	if _, ok := jobs[failureIssueJob]; ok {
		findings = append(findings, failureIssueFindings(wf)...)
	}

	tiers := make(map[string]string, len(wf.Jobs))
	docsTier := false
	for _, j := range wf.Jobs {
		if j.ID == ciGateJobID || failureIssueExempt(j) {
			continue
		}
		tier, known := tierByIf[jobTierIf(j, jobs)]
		if !known && j.ID == scheduleGuardJobID && j.If == preflightIf {
			tier, known = tierPR, true
		}
		if !known {
			findings = append(findings, CITierError{
				File: wf.File, Line: j.Line, Job: j.ID,
				Reason: fmt.Sprintf("if: %q is no tier: a PR-tier job has exactly %q, a docs-tier job exactly %q, a full-tier job exactly %q, a nightly-tier job exactly %q, a main-tier job exactly %q, or on bigdisk %q", j.If, prTierIf, docsOnlyIf, fullTierIf, nightlyIf, mainOnlyIf, mainOnlyGuardedIf),
			})
			continue
		}
		tiers[j.ID] = tier
		docsTier = docsTier || tier == tierDocs
	}
	if _, ok := jobs[changesJobID]; !ok && docsTier {
		findings = append(findings, CITierError{File: wf.File, Job: changesJobID, Reason: "the docs tier has no changes job to read docs_only from"})
	}

	for _, j := range wf.Jobs {
		if j.ID == ciGateJobID || failureIssueExempt(j) {
			continue
		}
		fail := func(line int, reason string) {
			findings = append(findings, CITierError{File: wf.File, Line: line, Job: j.ID, Reason: reason})
		}
		tier, known := tiers[j.ID]
		c, gated := checked[j.ID]
		guarded := scheduleGuardedIf[jobTierIf(j, jobs)]
		// preflight (changes and the guard) cannot carry the guard; on bigdiskRoute,
		// and only on it, a schedule run never reaches the pool. ci-template
		// v1.65's poolPreflightRunsOn sends a schedule run to ubuntu-latest too,
		// so it is the other exemption; the v1.60 placement
		// (withdrawnPreflightRunsOn) is not one.
		routed := (j.ID == changesJobID || j.ID == scheduleGuardJobID) && (j.RunsOn == bigdiskRoute || j.RunsOn == poolPreflightRunsOn)
		if strings.Contains(j.RunsOn, bigdiskLabel) && !guarded && !routed {
			fail(j.Line, "a bigdisk job's if: carries the schedule guard `("+scheduleGuardExpr+")`: without it a schedule run fills the runner while main is busy")
		}
		if guarded && !slices.Contains(j.Needs, scheduleGuardJobID) {
			fail(j.Line, "its if: reads the schedule guard, so it needs "+scheduleGuardJobID+": without it the verdict does not render and a schedule run skips the job")
		}
		if !slices.Contains(gate.Needs, j.ID) {
			fail(j.Line, "not in ci-gate's needs: the gate cannot see its result")
		}
		if !gated {
			fail(j.Line, "no check line in ci-gate: add `check <tier> "+j.ID+" \"$RESULT_X\"`")
		} else if known && c.Tier != tier {
			fail(c.Line, fmt.Sprintf("tagged %s in ci-gate, but its if: puts it in the %s tier", c.Tier, tier))
		}
		if tier == tierDocs && !slices.Contains(j.Needs, changesJobID) {
			fail(j.Line, "a docs-tier job needs "+changesJobID+": without it, docs_only does not render and the job always runs")
		}
		for _, need := range j.Needs {
			if tier != tierMain && tiers[need] == tierMain {
				fail(j.Line, "a "+tierLabel[tier]+"-tier job needs main-tier job "+need+": skipped on every PR, it would skip this job too")
			}
			if (tier == tierPR || tier == tierDocs) && tiers[need] == tierFull {
				fail(j.Line, "a "+tierLabel[tier]+"-tier job needs full-tier job "+need+": skipped on every ordinary PR, it would skip this job too")
			}
			if tier == tierPR && tiers[need] == tierDocs {
				fail(j.Line, "a PR-tier job needs docs-tier job "+need+": skipped on every docs-only PR, it would skip this job too")
			}
			if tier != tierNightly && tiers[need] == tierNightly {
				fail(j.Line, "a "+tierLabel[tier]+"-tier job needs nightly-tier job "+need+": skipped on every PR and push, it would skip this job too")
			}
		}
	}
	return findings
}

// workflowTriggers lists the events a workflow's `on:` names, in any of its
// three forms (a scalar, a list, or a mapping).
func workflowTriggers(doc *yaml.Node) []string {
	on := mappingValue(doc, "on")
	if on == nil {
		return nil
	}
	if on.Kind == yaml.ScalarNode {
		return []string{on.Value}
	}
	var events []string
	step := 1
	if on.Kind == yaml.MappingNode {
		step = 2
	}
	for i := 0; i < len(on.Content); i += step {
		events = append(events, on.Content[i].Value)
	}
	return events
}

// concurrencyFindings reports a pull_request-triggered workflow that does not
// cancel its superseded PR runs, or that lets a push to main cancel the main
// run in progress. ci.yml's cancel-in-progress is ci-template v1.81's
// ciCancelInProgress exactly, so no push, merge_group or schedule run is
// ever cancelled; every other pull_request workflow keeps the literal true.
// pull_request_target is deliberately not held to
// this: its github.ref is the BASE branch, so a ref-keyed group would put every
// PR in one group and let each cancel the others; those workflows key by PR.
func concurrencyFindings(wf ciWorkflow) []error {
	if !slices.Contains(workflowTriggers(wf.Doc), "pull_request") {
		return nil
	}
	fail := func(line int, reason string) []error {
		return []error{CITierError{File: wf.File, Line: line, Job: "concurrency", Reason: reason}}
	}
	block := mappingValue(wf.Doc, "concurrency")
	if block == nil {
		return fail(0, "triggered by pull_request but has no concurrency block")
	}
	var findings []error
	if group := mappingValue(block, "group"); group == nil || group.Value != supersededGroup {
		findings = append(findings, fail(block.Line, "group must be "+supersededGroup+": one group per workflow and ref, so a PR push supersedes only its own run, and one per commit on main, so no push cancels a main run")...)
	}
	cancel := mappingValue(block, "cancel-in-progress")
	if filepath.Base(wf.File) == "ci.yml" {
		if cancel == nil || cancel.ShortTag() != "!!str" || cancel.Value != ciCancelInProgress {
			findings = append(findings, fail(block.Line, "cancel-in-progress must be ci-template v1.81's "+ciCancelInProgress+": a superseded pull request run is cancelled, a push, merge_group or schedule run never is")...)
		}
	} else if cancel == nil || cancel.ShortTag() != "!!bool" || cancel.Value != "true" {
		findings = append(findings, fail(block.Line, "cancel-in-progress must be the literal true: Gitea 1.27.1 does not evaluate an expression there")...)
	}
	for _, label := range labelTypes {
		if slices.Contains(wf.PRTypes, label) {
			findings = append(findings, CITierError{File: wf.File, Line: wf.PRTypesLine, Job: "on.pull_request",
				Reason: "types include " + label + ": Gitea 1.27.1 reports every label add and remove as labeled, so each label change cancels and restarts the PR's run"})
		}
	}
	return findings
}

// TestCIGateTiersMatchTheJobs is the ratchet on the real ci.yml.
func TestCIGateTiersMatchTheJobs(t *testing.T) {
	wf := loadCIWorkflow(t, repoRoot(t), ciWorkflowFile)
	for _, finding := range ciTierFindings(wf) {
		t.Error(finding)
	}
}

// TestCIGateRequiresTheHostedJobs pins the jobs the gate must require on a
// named tier and runner: web-e2e runs the real-server Playwright specs
// (ruling 1031) on the preflight runner_docker selection (DS-10475), which is
// GitHub-hosted unless the hosted pool is full on a push to main or a
// same-repository pull request.
func TestCIGateRequiresTheHostedJobs(t *testing.T) {
	wf := loadCIWorkflow(t, repoRoot(t), ciWorkflowFile)
	jobs := make(map[string]ciJob, len(wf.Jobs))
	for _, j := range wf.Jobs {
		jobs[j.ID] = j
	}
	gate, ok := jobs[ciGateJobID]
	if !ok {
		t.Fatal("the workflow has no ci-gate job")
	}
	checked, _ := gateFindings(wf, gate, jobs)
	for _, tc := range []struct {
		job, tier, runsOn string
	}{
		{job: "web-e2e", tier: tierFull, runsOn: selectionDocker},
	} {
		j, ok := jobs[tc.job]
		if !ok {
			t.Errorf("%s: the workflow has no such job", tc.job)
			continue
		}
		if got := tierByIf[jobTierIf(j, jobs)]; got != tc.tier {
			t.Errorf("%s: its if: puts it in tier %q, want %q", tc.job, got, tc.tier)
		}
		if j.RunsOn != tc.runsOn {
			t.Errorf("%s: runs-on is %q, want %q", tc.job, j.RunsOn, tc.runsOn)
		}
		if !slices.Contains(gate.Needs, tc.job) {
			t.Errorf("%s: not in ci-gate's needs", tc.job)
		}
		if c, ok := checked[tc.job]; !ok || c.Tier != tc.tier {
			t.Errorf("%s: ci-gate has no %s check line for it", tc.job, tc.tier)
		}
	}
}

// TestCIWorkflowRunsOnTheMergeQueue pins ci-template v1.64's merge queue
// trigger on the real ci.yml: `merge_group` with types [checks_requested] and
// no branch filter (the main ruleset scopes the queue), so each queue entry
// gets a run whose CI Gate the queue waits for. The workflow keeps its
// pull_request and push triggers; the concurrency group (supersededGroup)
// keys a queue run by its gh-readonly-queue ref, one group per entry.
func TestCIWorkflowRunsOnTheMergeQueue(t *testing.T) {
	wf := loadCIWorkflow(t, repoRoot(t), ciWorkflowFile)
	triggers := workflowTriggers(wf.Doc)
	for _, event := range []string{"push", "pull_request", "merge_group"} {
		require.Contains(t, triggers, event, "ci.yml's on: has no %s trigger", event)
	}
	on := mappingValue(wf.Doc, "on")
	require.NotNil(t, on)
	mg := mappingValue(on, "merge_group")
	require.NotNil(t, mg, "ci.yml's on.merge_group is not a mapping")
	types := mappingValue(mg, "types")
	require.NotNil(t, types, "on.merge_group has no types")
	var got []string
	for _, n := range types.Content {
		got = append(got, n.Value)
	}
	require.Equal(t, []string{"checks_requested"}, got, "on.merge_group types")
	require.Nil(t, mappingValue(mg, "branches"), "on.merge_group carries a branch filter; the ruleset scopes the queue")
}

// TestPullRequestWorkflowsCancelSupersededRuns holds every workflow a
// pull_request triggers to the ref-keyed, cancelling concurrency block.
func TestPullRequestWorkflowsCancelSupersededRuns(t *testing.T) {
	root := repoRoot(t)
	files, err := filepath.Glob(filepath.Join(root, workflowsDir, "*.yml"))
	require.NoError(t, err)
	require.NotEmpty(t, files)

	sawPullRequest := false
	for _, path := range files {
		rel, relErr := filepath.Rel(root, path)
		require.NoError(t, relErr)
		wf := loadCIWorkflow(t, root, rel)
		if slices.Contains(workflowTriggers(wf.Doc), "pull_request") {
			sawPullRequest = true
		}
		for _, finding := range concurrencyFindings(wf) {
			t.Error(finding)
		}
	}
	require.True(t, sawPullRequest, "no workflow is triggered by pull_request; the check measured nothing")
}

// TestCIGateScriptPassesASkipOnlyForAnUnselectedTier runs the real gate
// script under bash with the results a runner would hand it.
// loadGateStep returns ci.yml's gate step and its check lines.
func loadGateStep(t *testing.T) (ciStep, []ciGateCheck) {
	t.Helper()
	wf := loadCIWorkflow(t, repoRoot(t), ciWorkflowFile)
	gateIdx := slices.IndexFunc(wf.Jobs, func(j ciJob) bool { return j.ID == ciGateJobID })
	require.GreaterOrEqual(t, gateIdx, 0, "ci.yml has no ci-gate job")
	step, ok := gateCheckStep(wf.Jobs[gateIdx])
	require.True(t, ok, "ci-gate has no check lines")
	checks, findings := parseGateChecks(wf.File, step)
	require.Empty(t, findings)
	return step, checks
}

// TestCIGateScriptFailsAScheduleRunTheGuardDidNotClear runs ci.yml's gate
// script with every job green: a schedule run passes only on the schedule
// guard's `run` (v1.29.3), and a refused run (a dispatch off main or a
// checkpoint-branch PR, ci-template v1.30) fails on every event. A `busy`
// verdict never reaches the script, as the gate's if: skips it.
func TestCIGateScriptFailsAScheduleRunTheGuardDidNotClear(t *testing.T) {
	step, checks := loadGateStep(t)
	bash, err := exec.LookPath("bash")
	require.NoError(t, err)

	cases := []struct {
		name     string
		schedule string
		verdict  string
		wantPass bool
	}{
		{"a schedule run the guard cleared", "true", "run", true},
		{"a schedule run the guard could not read", "true", "unreadable", false},
		{"a schedule run whose verdict did not render", "true", "", false},
		{"a push, which the guard does not check", "false", "run", true},
		{"a push whose verdict did not render", "false", "", true},
		{"a dispatch off main the guard refused", "false", "refused", false},
		{"a schedule run the guard refused", "true", "refused", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := []string{
				"PATH=" + os.Getenv("PATH"),
				fullTierEnv + "=true",
				docsOnlyEnv + "=false",
				draftEnv + "=false",
				nightlyEnv + "=" + tc.schedule,
				scheduleEnv + "=" + tc.schedule,
				scheduleGuardEnv + "=" + tc.verdict,
			}
			for _, c := range checks {
				env = append(env, c.EnvVar+"=success")
			}
			// -eo pipefail is the runner's default bash invocation for `run:`.
			cmd := exec.CommandContext(t.Context(), bash, "-eo", "pipefail", "-c", step.Run)
			cmd.Env = env
			out, runErr := cmd.CombinedOutput()
			if tc.wantPass {
				require.NoError(t, runErr, string(out))
				return
			}
			var exitErr *exec.ExitError
			require.ErrorAs(t, runErr, &exitErr, "the gate passed:\n%s", out)
			require.Contains(t, string(out), "FAIL schedule-guard")
		})
	}
}

// TestCIGateScriptPassesAProvenMainPush runs ci.yml's gate script on a push
// whose tree already has a green full tier (ci-template v1.30, the `proven`
// verdict): every guarded job skipped, and the gate passes; a failed job, or
// a preflight that did not run, still fails it.
func TestCIGateScriptPassesAProvenMainPush(t *testing.T) {
	step, checks := loadGateStep(t)
	bash, err := exec.LookPath("bash")
	require.NoError(t, err)
	preflightIdx := slices.IndexFunc(checks, func(c ciGateCheck) bool { return c.Job == scheduleGuardJobID })
	require.GreaterOrEqual(t, preflightIdx, 0, "the gate checks no %s job", scheduleGuardJobID)
	preflightVar := checks[preflightIdx].EnvVar
	otherVar := checks[(preflightIdx+1)%len(checks)].EnvVar

	allSkipped := func(over map[string]string) map[string]string {
		results := map[string]string{}
		for _, c := range checks {
			results[c.EnvVar] = "skipped"
		}
		results[preflightVar] = "success"
		for k, v := range over {
			results[k] = v
		}
		return results
	}
	cases := []struct {
		name     string
		results  map[string]string
		wantPass bool
	}{
		{"every guarded job skipped", allSkipped(nil), true},
		{"a guarded job failed", allSkipped(map[string]string{otherVar: "failure"}), false},
		{"the preflight job skipped", allSkipped(map[string]string{preflightVar: "skipped"}), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := []string{
				fullTierEnv + "=true",
				docsOnlyEnv + "=false",
				draftEnv + "=false",
				nightlyEnv + "=false",
				pullRequestEnv + "=false",
				scheduleEnv + "=false",
				scheduleGuardEnv + "=proven",
			}
			runGateScript(t, bash, step, checks, env, tc.results, tc.wantPass)
		})
	}
}

func TestCIGateScriptPassesASkipOnlyForAnUnselectedTier(t *testing.T) {
	step, checks := loadGateStep(t)

	varOf := func(tier string) string {
		idx := slices.IndexFunc(checks, func(c ciGateCheck) bool { return c.Tier == tier })
		require.GreaterOrEqual(t, idx, 0, "the gate checks no %s-tier job", tier)
		return checks[idx].EnvVar
	}
	prVar, docsVar, fullVar, nightlyVar := varOf(tierPR), varOf(tierDocs), varOf(tierFull), varOf(tierNightly)

	// A PR skips the nightly tier alongside the full tier.
	everyFullSkipped := make(map[string]string)
	everyDocsAndFullSkipped := make(map[string]string)
	everySkipped := make(map[string]string)
	for _, c := range checks {
		everySkipped[c.EnvVar] = "skipped"
		if c.Tier == tierFull || c.Tier == tierDocs || c.Tier == tierNightly {
			everyDocsAndFullSkipped[c.EnvVar] = "skipped"
		}
		if c.Tier == tierFull || c.Tier == tierNightly {
			everyFullSkipped[c.EnvVar] = "skipped"
		}
	}

	bash, err := exec.LookPath("bash")
	require.NoError(t, err)

	cases := []struct {
		name     string
		fullTier string
		docsOnly string
		results  map[string]string
		wantPass bool
		draft    bool
		nightly  string
	}{
		{"every job succeeded on a full-tier run", "true", "false", map[string]string{nightlyVar: "skipped"}, true, false, "false"},
		{"every job succeeded on a nightly run", "true", "false", nil, true, false, "true"},
		{"a nightly-tier job skipped on a nightly run", "true", "false", map[string]string{nightlyVar: "skipped"}, false, false, "true"},
		{"a nightly-tier job failed on a nightly run", "true", "false", map[string]string{nightlyVar: "failure"}, false, false, "true"},
		{"a nightly-tier job failed on a push", "true", "false", map[string]string{nightlyVar: "failure"}, false, false, "false"},
		{"the full tier skipped on an ordinary PR", "false", "false", everyFullSkipped, true, false, "false"},
		{"the docs and full tiers skipped on a docs-only PR", "false", "true", everyDocsAndFullSkipped, true, false, "false"},
		{"a full-tier job skipped although the full tier was selected", "true", "false", map[string]string{fullVar: "skipped"}, false, false, "false"},
		{"a full-tier job skipped while FULL_TIER did not render", "", "false", map[string]string{fullVar: "skipped"}, false, false, "false"},
		{"a pr-tier job skipped", "false", "false", map[string]string{prVar: "skipped"}, false, false, "false"},
		{"a pr-tier job skipped on a docs-only PR", "false", "true", map[string]string{prVar: "skipped"}, false, false, "false"},
		{"a docs-tier job skipped on a PR that is not docs-only", "false", "false", map[string]string{docsVar: "skipped"}, false, false, "false"},
		{"a docs-tier job skipped while DOCS_ONLY did not render", "false", "", map[string]string{docsVar: "skipped"}, false, false, "false"},
		{"a docs-tier job skipped on a run that selected the full tier", "true", "true", map[string]string{docsVar: "skipped"}, false, false, "false"},
		{"a docs-tier job failed on a docs-only PR", "false", "true", map[string]string{docsVar: "failure"}, false, false, "false"},
		{"a full-tier job failed on an ordinary PR", "false", "false", map[string]string{fullVar: "failure"}, false, false, "false"},
		{"a result that did not render", "false", "false", map[string]string{prVar: ""}, false, false, "false"},
		{"a draft PR whose jobs all succeeded", "false", "false", nil, false, true, "false"},
		{"a draft PR whose every job skipped", "false", "false", everySkipped, false, true, "false"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := []string{
				fullTierEnv + "=" + tc.fullTier,
				docsOnlyEnv + "=" + tc.docsOnly,
				draftEnv + "=" + strconv.FormatBool(tc.draft),
				nightlyEnv + "=" + tc.nightly,
			}
			runGateScript(t, bash, step, checks, env, tc.results, tc.wantPass)
		})
	}
}

// runGateScript runs the gate's script under env, every check's result
// reading `success` unless results sets it, and asserts its verdict.
func runGateScript(t *testing.T, bash string, step ciStep, checks []ciGateCheck, env []string, results map[string]string, wantPass bool) {
	t.Helper()
	env = append([]string{"PATH=" + os.Getenv("PATH")}, env...)
	for _, c := range checks {
		result, set := results[c.EnvVar]
		if !set {
			result = "success"
		}
		env = append(env, c.EnvVar+"="+result)
	}
	// -eo pipefail is the runner's default bash invocation for `run:`.
	cmd := exec.CommandContext(t.Context(), bash, "-eo", "pipefail", "-c", step.Run)
	cmd.Env = env
	out, runErr := cmd.CombinedOutput()
	if wantPass {
		require.NoError(t, runErr, string(out))
		return
	}
	var exitErr *exec.ExitError
	require.ErrorAs(t, runErr, &exitErr, "the gate passed:\n%s", out)
}

// Since ci-template v1.70 (a Codex P1 on v1.67) a held run is CI Gate's
// first step, `Report a held run (v1.70)`: it runs only on a pull_request
// run whose preflight succeeded with verdict `held`, and passes only when the
// repository variable CI_MERGE_QUEUE is `true`. The check step runs only
// when it skipped.
const (
	gateHeldStep   = "Report a held run (v1.70)"
	gateHeldStepIf = "${{ github.event_name == 'pull_request' && needs.preflight.result == 'success' && needs.preflight.outputs.verdict == 'held' }}"
	gateCheckIf    = "${{ steps.held.outcome == 'skipped' }}"
)

// gateStepNodes returns CI Gate's steps from the real ci.yml.
func gateStepNodes(t *testing.T) []*yaml.Node {
	t.Helper()
	wf := loadCIWorkflow(t, repoRoot(t), ciWorkflowFile)
	steps := mappingValue(mappingValue(mappingValue(wf.Doc, "jobs"), ciGateJobID), "steps")
	require.NotNil(t, steps, "ci-gate has no steps")
	return steps.Content
}

// TestCIGateReportsAHeldRunFirst pins the v1.70 layout: the held step first,
// with its if: and its id, and the check step after it, skipped unless the
// held step skipped.
func TestCIGateReportsAHeldRunFirst(t *testing.T) {
	steps := gateStepNodes(t)
	require.GreaterOrEqual(t, len(steps), 2, "ci-gate has fewer than two steps")
	held := steps[0]
	require.Equal(t, gateHeldStep, mappingValue(held, "name").Value, "ci-gate's first step")
	require.Equal(t, "held", mappingValue(held, "id").Value, "the held step's id")
	require.Equal(t, gateHeldStepIf, mappingValue(held, "if").Value, "the held step's if:")
	env := mappingValue(held, "env")
	require.Equal(t, "${{ vars.CI_MERGE_QUEUE }}", mappingValue(env, "MERGE_QUEUE").Value)
	require.Equal(t, "${{ needs.preflight.outputs.hold }}", mappingValue(env, "HOLD_REASON").Value)
	check := steps[1]
	require.Equal(t, gateCheckIf, mappingValue(check, "if").Value, "the check step's if:")
	require.Contains(t, mappingValue(check, "run").Value, "check pr preflight", "the second step is not the check step")
}

// TestCIGateHeldStepPassesOnlyUnderTheMergeQueue runs the held step's script:
// HELD and a pass with CI_MERGE_QUEUE `true`, HELD and a failure otherwise.
func TestCIGateHeldStepPassesOnlyUnderTheMergeQueue(t *testing.T) {
	steps := gateStepNodes(t)
	require.NotEmpty(t, steps)
	script := mappingValue(steps[0], "run").Value
	bash, err := exec.LookPath("bash")
	require.NoError(t, err)
	for _, tc := range []struct {
		queue    string
		wantPass bool
	}{
		{"true", true},
		{"", false},
		{"false", false},
		{"True", false},
	} {
		t.Run("CI_MERGE_QUEUE="+tc.queue, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), bash, "-eo", "pipefail", "-c", script)
			cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "MERGE_QUEUE=" + tc.queue, "HOLD_REASON=label needs-owner"}
			out, runErr := cmd.CombinedOutput()
			require.Contains(t, string(out), "HELD label needs-owner")
			if tc.wantPass {
				require.NoError(t, runErr, string(out))
				return
			}
			var exitErr *exec.ExitError
			require.ErrorAs(t, runErr, &exitErr, "the held step passed:\n%s", out)
		})
	}
}

// TestCIGateCheckStepFailsAHeldVerdict runs the check step on a held
// verdict, as when preflight failed (the held step skipped): it reads no
// held verdict since v1.70 and fails on the skipped jobs, a pull request
// and a draft included.
func TestCIGateCheckStepFailsAHeldVerdict(t *testing.T) {
	step, checks := loadGateStep(t)
	bash, err := exec.LookPath("bash")
	require.NoError(t, err)
	results := map[string]string{}
	for _, c := range checks {
		results[c.EnvVar] = "skipped"
	}
	for _, draft := range []string{"false", "true"} {
		t.Run("draft="+draft, func(t *testing.T) {
			env := []string{
				fullTierEnv + "=false",
				docsOnlyEnv + "=false",
				draftEnv + "=" + draft,
				nightlyEnv + "=false",
				pullRequestEnv + "=true",
				scheduleEnv + "=false",
				scheduleGuardEnv + "=held",
			}
			runGateScript(t, bash, step, checks, env, results, false)
		})
	}
}

// TestCIGateScriptPassesAMainTierSkipOnlyOnAPullRequest runs the gate's
// script over a main-tier job (#1411): it skips on every pull request, so
// its skip passes there and nowhere else, and its failure never passes.
func TestCIGateScriptPassesAMainTierSkipOnlyOnAPullRequest(t *testing.T) {
	step, checks := loadGateStep(t)
	idx := slices.IndexFunc(checks, func(c ciGateCheck) bool { return c.Tier == tierMain })
	require.GreaterOrEqual(t, idx, 0, "the gate checks no main-tier job")
	mainVar := checks[idx].EnvVar

	bash, err := exec.LookPath("bash")
	require.NoError(t, err)

	cases := []struct {
		name        string
		pullRequest string
		result      string
		wantPass    bool
	}{
		{"a main-tier job skipped on a pull request", "true", "skipped", true},
		{"a main-tier job skipped on a push", "false", "skipped", false},
		{"a main-tier job skipped while PULL_REQUEST did not render", "", "skipped", false},
		{"a main-tier job failed on a push", "false", "failure", false},
		{"a main-tier job failed on a pull request", "true", "failure", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Every other job succeeds, so the tier flags read as on a push.
			env := []string{
				fullTierEnv + "=true",
				docsOnlyEnv + "=false",
				draftEnv + "=false",
				nightlyEnv + "=false",
				pullRequestEnv + "=" + tc.pullRequest,
			}
			runGateScript(t, bash, step, checks, env, map[string]string{mainVar: tc.result}, tc.wantPass)
		})
	}
}

// fixtureTieredCI is a minimal consistent tiered workflow the negative cases
// below each break in one place.
const fixtureTieredCI = `on:
  pull_request:
    types: [opened, synchronize, reopened, ready_for_review]
concurrency:
  group: ` + supersededGroup + `
  cancel-in-progress: ` + ciCancelInProgress + `
env:
  CI_FULL_TIER: ` + ciFullTierEnvValue + `
jobs:
  lint:
    if: ` + prTierIf + `
    runs-on: x
  preflight:
    if: ` + prTierIf + `
    runs-on: x
  build:
    if: ` + docsOnlyIf + `
    needs: [preflight]
  race:
    if: ` + fullTierIf + `
    needs: lint
  fips:
    if: ` + mainOnlyIf + `
  soak:
    if: ` + nightlyIf + `
  image:
    if: ` + prTierGuardedIf + `
    needs: [preflight]
    runs-on: ${{ github.server_url == 'https://github.com' && 'ubuntu-latest' || 'bigdisk' }}
  ci-gate:
    if: ` + ciGateIf + `
    needs: [lint, preflight, build, race, fips, soak, image]
    steps:
      - env:
          FULL_TIER: ` + fullTierEnvValue + `
          DOCS_ONLY: ` + docsOnlyEnvValue + `
          DRAFT: ` + draftEnvValue + `
          NIGHTLY: ` + nightlyEnvValue + `
          PULL_REQUEST: ` + pullRequestEnvValue + `
          SCHEDULE: ` + scheduleEnvValue + `
          SCHEDULE_GUARD: ` + scheduleGuardEnvValue + `
          RESULT_LINT: ${{ needs.lint.result }}
          RESULT_PREFLIGHT: ${{ needs.preflight.result }}
          RESULT_IMAGE: ${{ needs.image.result }}
          RESULT_BUILD: ${{ needs.build.result }}
          RESULT_RACE: ${{ needs.race.result }}
          RESULT_FIPS: ${{ needs.fips.result }}
          RESULT_SOAK: ${{ needs.soak.result }}
        run: |
          check pr lint "$RESULT_LINT"
          check pr preflight "$RESULT_PREFLIGHT"
          check pr image "$RESULT_IMAGE"
          check docs build "$RESULT_BUILD"
          check full race "$RESULT_RACE"
          check nightly soak "$RESULT_SOAK"
          check main fips "$RESULT_FIPS"
`

func parseFixture(t *testing.T, data string) ciWorkflow {
	t.Helper()
	wf, err := parseCIWorkflow("ci.yml", []byte(data))
	require.NoError(t, err)
	return wf
}

func TestCITierFindingsAcceptAConsistentWorkflow(t *testing.T) {
	wf := parseFixture(t, fixtureTieredCI)
	require.Empty(t, ciTierFindings(wf))
	require.Empty(t, concurrencyFindings(wf))
}

// The fixture's fips and preflight jobs, as the bigdisk rows replace them.
const (
	fixtureFipsJob      = "  fips:\n    if: " + mainOnlyIf + "\n"
	fixturePreflightJob = "  preflight:\n    if: " + prTierIf + "\n    runs-on: x\n"
)

// A main-tier job on the bigdisk route carries the guarded main `if:` and
// needs preflight; preflight (the changed files and the schedule guard,
// ci-template v1.34) rides the same route with no guard, because a schedule
// run never reaches the pool on it (m2475).
func TestCITierFindingsAcceptTheBigdiskRoute(t *testing.T) {
	cases := []struct {
		name string
		old  string
		new  string
	}{
		{"a guarded main-tier job", fixtureFipsJob, "  fips:\n    needs: preflight\n    if: " + mainOnlyGuardedIf + "\n    runs-on: " + bigdiskRoute + "\n"},
		{"the preflight job", fixturePreflightJob, "  preflight:\n    if: " + prTierIf + "\n    runs-on: " + bigdiskRoute + "\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mutated := strings.Replace(fixtureTieredCI, tc.old, tc.new, 1)
			require.NotEqual(t, fixtureTieredCI, mutated, "the mutation did not apply")
			require.Empty(t, ciTierFindings(parseFixture(t, mutated)))
		})
	}
}

// ci-template v1.67: preflight takes no `if:` (a draft reaches its hold
// step), and a PR-tier job may carry heldGuard beside the draft guard.
func TestCITierFindingsAcceptTheHeldRun(t *testing.T) {
	cases := []struct {
		name string
		old  string
		new  string
	}{
		{"preflight with no if:", fixturePreflightJob, "  preflight:\n    runs-on: x\n"},
		{"a pr-tier job that skips on a held run", "  lint:\n    if: " + prTierIf + "\n", "  lint:\n    if: " + prTierHeldIf + "\n"},
		{"a pr-tier job with its v1.80 merge queue skip", "  lint:\n    if: " + prTierIf + "\n", "  lint:\n    if: ${{ " + draftGuard + " && !" + mqSkipExpr("lint") + " }}\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mutated := strings.Replace(fixtureTieredCI, tc.old, tc.new, 1)
			require.NotEqual(t, fixtureTieredCI, mutated, "the mutation did not apply")
			require.Empty(t, ciTierFindings(parseFixture(t, mutated)))
		})
	}
}

func TestCITierFindingsRejectEachInconsistency(t *testing.T) {
	cases := []struct {
		name string
		old  string
		new  string
		want string
	}{
		{"a full-tier job tagged pr", `check full race`, `check pr race`, "race: tagged pr in ci-gate, but its if: puts it in the full tier"},
		{"a pr-tier job tagged full", `check pr lint`, `check full lint`, "lint: tagged full in ci-gate, but its if: puts it in the pr tier"},
		{"an untagged check line", `check pr lint "$RESULT_LINT"`, `check lint "$RESULT_LINT"`, "check line is not"},
		{"an unknown tier tag", `check pr lint`, `check fast lint`, `tier tag "fast" is none of`},
		{"a job with no check line", "          check pr lint \"$RESULT_LINT\"\n", "", "lint: no check line in ci-gate"},
		{"a job missing from the gate's needs", `race, fips,`, `fips,`, "race: not in ci-gate's needs"},
		{"a docs-tier job tagged pr", `check docs build`, `check pr build`, "build: tagged pr in ci-gate, but its if: puts it in the docs tier"},
		{"a pr-tier job tagged docs", `check pr lint`, `check docs lint`, "lint: tagged docs in ci-gate, but its if: puts it in the pr tier"},
		{"a docs-only if: that drifted", "!= 'true' &&", "!= true &&", "build: if: "},
		{"a docs-tier job that does not need preflight", "    needs: [preflight]\n", "    needs: [lint]\n", "build: a docs-tier job needs preflight"},
		{"a docs tier without a preflight job", fixturePreflightJob, "", "the docs tier has no changes job"},
		{"a preflight job missing from the gate's needs", `needs: [lint, preflight, build`, `needs: [lint, build`, "preflight: not in ci-gate's needs"},
		{"a preflight job with no check line", "          check pr preflight \"$RESULT_PREFLIGHT\"\n", "", "preflight: no check line in ci-gate"},
		{"a DOCS_ONLY that reads another output", `DOCS_ONLY: ${{ needs.preflight.outputs.docs_only }}`, `DOCS_ONLY: ${{ needs.preflight.outputs.docs }}`, "$DOCS_ONLY is"},
		{"a DOCS_ONLY that is missing", "          DOCS_ONLY: " + docsOnlyEnvValue + "\n", "", "$DOCS_ONLY is \"\""},
		{"a pr-tier job needing a docs-tier job", "    runs-on: x\n  preflight:", "    runs-on: x\n    needs: build\n  preflight:", "a PR-tier job needs docs-tier job build"},
		{"a docs-tier job needing a full-tier job", "    needs: [preflight]\n", "    needs: [preflight, race]\n", "a docs-tier job needs full-tier job race"},
		{"a full-tier if: that drifted", "'ci:full'))", "'ci-full'))", "race: if: "},
		{"a pr-tier job needing a full-tier job", "    runs-on: x\n  preflight:", "    runs-on: x\n    needs: race\n  preflight:", "a PR-tier job needs full-tier job race"},
		{"a check reading another job's result", `RESULT_RACE: ${{ needs.race.result }}`, `RESULT_RACE: ${{ needs.lint.result }}`, "$RESULT_RACE is"},
		{"a FULL_TIER that does not read CI_FULL_TIER", fullTierEnvValue, `${{ github.event_name == 'push' }}`, "$FULL_TIER is"},
		{"a CI_FULL_TIER that drifted from the jobs' if:", "CI_FULL_TIER: ${{ (github.event_name != 'pull_request'", "CI_FULL_TIER: ${{ (github.event_name == 'push'", "env: CI_FULL_TIER is"},
		{"a CI_FULL_TIER that selects a dispatch off main", ciFullTierEnvValue, "${{ " + fullTierExpr + " }}", "env: CI_FULL_TIER is"},
		{"a workflow without CI_FULL_TIER", "env:\n  CI_FULL_TIER: " + ciFullTierEnvValue + "\n", "", "env: CI_FULL_TIER is \"\""},
		{"a gate without the draft flag", "          DRAFT: " + draftEnvValue + "\n", "", "$DRAFT is \"\""},
		{"a draft flag that never reads true", draftEnvValue, `${{ github.event.pull_request.draft == 'true' }}`, "$DRAFT is"},
		{"a pr-tier job without the draft guard", "  lint:\n    if: " + prTierIf + "\n", "  lint:\n", `lint: if: "" is no tier`},
		{"a docs-tier job without the draft guard", "!= 'true' && " + draftGuard, "!= 'true'", "build: if: "},
		{"a full-tier job without the draft guard", "    if: " + fullTierIf + "\n    needs: lint", "    if: ${{ " + fullTierExpr + " }}\n    needs: lint", "race: if: "},
		{"a gate that does not always run", "if: " + ciGateIf, `if: success()`, `if: is "success()"`},
		{"a gate that runs on a busy schedule", "if: " + ciGateIf, `if: always()`, `if: is "always()"`},
		{"a merge queue gate that skips on cancel (v1.53, before v1.64)", "if: " + ciGateIf, "if: ${{ (startsWith(github.event_name, 'pull_request') && always() || !cancelled()) && (github.event_name != 'schedule' || needs.preflight.outputs.verdict != 'busy') }}", `if: is "${{ (startsWith(github.event_name, 'pull_request') && always() || !cancelled())`},
		{"a queue repository's pull request gate on always() (v1.64, before v1.67)", "if: " + ciGateIf, "if: " + ciGateIfV164, `if: is "` + ciGateIfV164 + `"`},
		{"a queue repository's draft run that runs the gate (v1.70, before v1.73)", "if: " + ciGateIf, "if: " + ciGateIfV170, `if: is "` + ciGateIfV170 + `"`},
		{"a held guard on a job other than preflight with no if:", "  lint:\n    if: " + prTierIf + "\n", "  lint:\n    if: ${{ " + heldGuard + " }}\n", "lint: if: "},
		{"a pull request gate that skips on cancel", "if: " + ciGateIf, "if: ${{ !cancelled() && (github.event_name != 'schedule' || needs.preflight.outputs.verdict != 'busy') }}", `if: is "${{ !cancelled() && (github.event_name != 'schedule' || needs.preflight.outputs.verdict != 'busy') }}"`},
		{"a bigdisk job without the schedule guard", "    if: " + prTierGuardedIf + "\n    needs: [preflight]", "    if: " + prTierIf + "\n    needs: [preflight]", "image: a bigdisk job's if: carries the schedule guard"},
		{"a bigdisk job whose guard drifted", "needs.preflight.outputs.verdict == 'run') }}\n    needs: [preflight]", "needs.preflight.outputs.verdict != 'busy') }}\n    needs: [preflight]", "image: if: "},
		{"a bigdisk job that does not need the schedule guard", "    needs: [preflight]\n    runs-on: ${{ github.server_url", "    needs: [lint]\n    runs-on: ${{ github.server_url", "image: its if: reads the schedule guard, so it needs preflight"},
		{"a bigdisk job guarded only on a schedule run", "(needs.preflight.outputs.verdict == 'run') }}\n    needs: [preflight]", "(github.event_name != 'schedule' || needs.preflight.outputs.verdict == 'run') }}\n    needs: [preflight]", "image: if: "},
		{"a workflow without the preflight job", fixturePreflightJob, "", "the workflow has no preflight job"},
		{"a gate without the schedule flag", "          SCHEDULE: " + scheduleEnvValue + "\n", "", "$SCHEDULE is \"\""},
		{"a schedule flag that reads another event", "SCHEDULE: " + scheduleEnvValue, "SCHEDULE: ${{ github.event_name == 'push' }}", "$SCHEDULE is"},
		{"a gate without the schedule guard's verdict", "          SCHEDULE_GUARD: " + scheduleGuardEnvValue + "\n", "", "$SCHEDULE_GUARD is \"\""},
		{"a verdict that reads the guard's result", "SCHEDULE_GUARD: " + scheduleGuardEnvValue, "SCHEDULE_GUARD: ${{ needs.preflight.result }}", "$SCHEDULE_GUARD is"},
		{"a gate checking an undefined job", `check full race "$RESULT_RACE"`, "check full race \"$RESULT_RACE\"\n          check pr ghost \"$RESULT_RACE\"", "ghost: ci-gate checks a job the workflow does not define"},
		{"pull_request with the labeled type", `ready_for_review]`, `ready_for_review, labeled]`, "not on a label event"},
		{"pull_request without the ready_for_review type", `, ready_for_review]`, `]`, "types are [opened synchronize reopened]"},
		{"pull_request without the synchronize type", `synchronize, `, ``, "types are [opened reopened ready_for_review]"},
		{"a main-tier job missing from the gate's needs", `race, fips, soak,`, `race, soak,`, "fips: not in ci-gate's needs"},
		{"a main-tier job without a check line", "          check main fips \"$RESULT_FIPS\"\n", "", "fips: no check line in ci-gate"},
		{"a main-tier job tagged full", `check main fips`, `check full fips`, "fips: tagged full in ci-gate, but its if: puts it in the main tier"},
		{"a full-tier job tagged main", `check full race`, `check main race`, "race: tagged main in ci-gate, but its if: puts it in the full tier"},
		{"a main if: that drifted", "  fips:\n    if: " + mainOnlyIf + "\n", "  fips:\n    if: github.event_name == 'push'\n", "fips: if: "},
		{"a gate without the pull-request flag", "          PULL_REQUEST: " + pullRequestEnvValue + "\n", "", "$PULL_REQUEST is \"\""},
		{"a pull-request flag that reads another event", "PULL_REQUEST: " + pullRequestEnvValue, "PULL_REQUEST: ${{ github.event_name == 'push' }}", "$PULL_REQUEST is"},
		{"a full-tier job needing a main-tier job", "    needs: lint\n  fips:", "    needs: [lint, fips]\n  fips:", "race: a full-tier job needs main-tier job fips"},
		{"a nightly-tier job tagged full", `check nightly soak`, `check full soak`, "soak: tagged full in ci-gate, but its if: puts it in the nightly tier"},
		{"a full-tier job tagged nightly", `check full race`, `check nightly race`, "race: tagged nightly in ci-gate, but its if: puts it in the full tier"},
		{"a nightly if: that drifted", "  soak:\n    if: " + nightlyIf + "\n", "  soak:\n    if: ${{ github.event_name == 'schedule' }}\n", "soak: if: "},
		{"a nightly-tier job missing from the gate's needs", `fips, soak,`, `fips,`, "soak: not in ci-gate's needs"},
		{"a gate without the nightly flag", "          NIGHTLY: " + nightlyEnvValue + "\n", "", "$NIGHTLY is \"\""},
		{"a nightly flag that reads another event", "NIGHTLY: " + nightlyEnvValue, "NIGHTLY: ${{ github.event_name == 'push' }}", "$NIGHTLY is"},
		{"a main-tier job routed to bigdisk without the schedule guard", fixtureFipsJob, "  fips:\n    if: " + mainOnlyIf + "\n    runs-on: " + bigdiskRoute + "\n", "fips: a bigdisk job's if: carries the schedule guard"},
		{"a guarded main-tier job that does not need the schedule guard", fixtureFipsJob, "  fips:\n    if: " + mainOnlyGuardedIf + "\n    runs-on: " + bigdiskRoute + "\n", "fips: its if: reads the schedule guard, so it needs preflight"},
		{"a preflight job on a literal bigdisk runner", fixturePreflightJob, "  preflight:\n    if: " + prTierIf + "\n    runs-on: bigdisk\n", "preflight: a bigdisk job's if: carries the schedule guard"},
		{"a preflight job on a bigdisk label list", fixturePreflightJob, "  preflight:\n    if: " + prTierIf + "\n    runs-on: [self-hosted, bigdisk]\n", "preflight: a bigdisk job's if: carries the schedule guard"},
		{"another unguarded job on the bigdisk route", "  lint:\n    if: " + prTierIf + "\n    runs-on: x\n", "  lint:\n    if: " + prTierIf + "\n    runs-on: " + bigdiskRoute + "\n", "lint: a bigdisk job's if: carries the schedule guard"},
		{"a full-tier job needing a nightly-tier job", "    needs: lint\n  fips:", "    needs: [lint, soak]\n  fips:", "a full-tier job needs nightly-tier job soak"},
		{"a v1.80 merge queue skip naming another job", "  lint:\n    if: " + prTierIf + "\n", "  lint:\n    if: ${{ " + draftGuard + " && !" + mqSkipExpr("race") + " }}\n", "lint: if: "},
		{"a v1.80 merge queue skip pair not naming the job itself", "  lint:\n    if: " + prTierIf + "\n", "  lint:\n    if: ${{ " + draftGuard + " && !(" + mqSkipExpr("race") + " && " + mqSkipExpr("race") + ") }}\n", "lint: if: "},
		{"a diff-tier job tagged pr", "  lint:\n    if: " + prTierIf + "\n", "  lint:\n    if: " + diffTierGuardedIf + "\n    needs: [preflight]\n", "lint: tagged pr in ci-gate, but its if: puts it in the diff tier"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mutated := strings.Replace(fixtureTieredCI, tc.old, tc.new, 1)
			require.NotEqual(t, fixtureTieredCI, mutated, "the mutation did not apply")

			var rendered []string
			for _, finding := range ciTierFindings(parseFixture(t, mutated)) {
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

func TestCITierFindingsPointAtTheMisTaggedLine(t *testing.T) {
	mutated := strings.Replace(fixtureTieredCI, `check full race`, `check pr race`, 1)
	findings := ciTierFindings(parseFixture(t, mutated))
	require.Len(t, findings, 1)
	var tierErr CITierError
	require.ErrorAs(t, findings[0], &tierErr)
	// The race check is the fixture's third-to-last line; the soak and fips
	// checks follow it.
	require.Equal(t, strings.Count(fixtureTieredCI, "\n")-2, tierErr.Line)
}

// fixtureCancel is the fixture's (ci.yml's) v1.81 cancel-in-progress line.
const (
	fixtureCancel   = "cancel-in-progress: " + ciCancelInProgress
	wantCIYMLCancel = "cancel-in-progress must be ci-template v1.81's"
)

func TestConcurrencyFindingsRejectAnUncancellableGroup(t *testing.T) {
	cases := []struct {
		name string
		old  string
		new  string
		want string
	}{
		// ci-template v1.81: the fixture is ci.yml, so only ciCancelInProgress
		// passes; every other value, v1.80's literal true included, is refused.
		{"an expression for cancel-in-progress", fixtureCancel, `cancel-in-progress: ${{ true }}`, wantCIYMLCancel},
		{"a main-only expression for cancel-in-progress", fixtureCancel, `cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}`, wantCIYMLCancel},
		{"cancel-in-progress false", fixtureCancel, `cancel-in-progress: false`, wantCIYMLCancel},
		{"v1.80's literal true in ci.yml", fixtureCancel, `cancel-in-progress: true`, wantCIYMLCancel},
		{"the v1.81 cancel without the schedule clause", fixtureCancel, `cancel-in-progress: ${{ github.event_name != 'push' && github.event_name != 'merge_group' }}`, wantCIYMLCancel},
		{"the v1.81 cancel without the merge_group clause", fixtureCancel, `cancel-in-progress: ${{ github.event_name != 'push' && github.event_name != 'schedule' }}`, wantCIYMLCancel},
		{"the v1.81 cancel quoted as a string true", fixtureCancel, `cancel-in-progress: 'true'`, wantCIYMLCancel},
		{"no cancel-in-progress", "  cancel-in-progress: " + ciCancelInProgress + "\n", "", wantCIYMLCancel},
		{"a group with no ref", supersededGroup, `${{ github.workflow }}`, "group must be"},
		{"a ref-only group lets a main push cancel main", supersededGroup, `${{ github.workflow }}-${{ github.ref }}`, "group must be"},
		{"a sha-only group never supersedes a PR run", supersededGroup, `${{ github.workflow }}-${{ github.sha }}`, "group must be"},
		{"a run_id group on main", supersededGroup, `${{ github.workflow }}-${{ github.ref == 'refs/heads/main' && github.run_id || github.ref }}`, "group must be"},
		{"a main group without the event", "format('main-{0}', github.event_name)", "'main'", "group must be"},
		{"a per-commit main group that never cancels an older main run", "format('main-{0}', github.event_name)", "format('main-{0}-{1}', github.event_name, github.sha)", "group must be"},
		{"a per-commit group on a branch other than main", `'refs/heads/main'`, `'refs/heads/dev'`, "group must be"},
		{"a per-ref group on main with a per-commit group elsewhere", supersededGroup, `${{ github.workflow }}-${{ github.ref != 'refs/heads/main' && github.sha || github.ref }}`, "group must be"},
		{"a schedule run that takes a main or ref group", supersededGroup, `${{ github.workflow }}-${{ github.ref == 'refs/heads/main' && format('main-{0}', github.event_name) || github.ref }}`, "group must be"},
		{"a schedule group keyed by commit", "format('schedule-{0}', github.repository)", "format('schedule-{0}-{1}', github.repository, github.sha)", "group must be"},
		{"a schedule group tested after the main group", supersededGroup, `${{ github.workflow }}-${{ github.ref == 'refs/heads/main' && format('main-{0}', github.event_name) || github.event_name == 'schedule' && format('schedule-{0}', github.repository) || github.ref }}`, "group must be"},
		{"no concurrency block", "concurrency:\n  group: " + supersededGroup + "\n  cancel-in-progress: " + ciCancelInProgress + "\n", "", "has no concurrency block"},
		{"a labeled trigger", `ready_for_review]`, `ready_for_review, labeled]`, "types include labeled"},
		{"an unlabeled trigger", `ready_for_review]`, `ready_for_review, unlabeled]`, "types include unlabeled"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mutated := strings.Replace(fixtureTieredCI, tc.old, tc.new, 1)
			require.NotEqual(t, fixtureTieredCI, mutated, "the mutation did not apply")
			findings := concurrencyFindings(parseFixture(t, mutated))
			require.Len(t, findings, 1)
			require.Contains(t, findings[0].Error(), tc.want)
		})
	}
}

// A pull_request workflow other than ci.yml keeps the literal true: v1.81's
// expression is ci.yml's alone, and no other value passes there.
func TestConcurrencyFindingsHoldOtherWorkflowsToTheLiteralTrue(t *testing.T) {
	other := "on:\n  pull_request:\n    types: [opened, synchronize, reopened, ready_for_review]\nconcurrency:\n  group: " + supersededGroup + "\n  cancel-in-progress: true\njobs:\n  a:\n    runs-on: x\n"
	parse := func(data string) ciWorkflow {
		wf, err := parseCIWorkflow(".github/workflows/x.yml", []byte(data))
		require.NoError(t, err)
		return wf
	}
	require.Empty(t, concurrencyFindings(parse(other)))
	for _, cancel := range []string{ciCancelInProgress, "${{ true }}", "false", "'true'"} {
		mutated := strings.Replace(other, "cancel-in-progress: true", "cancel-in-progress: "+cancel, 1)
		require.NotEqual(t, other, mutated, "the mutation did not apply")
		findings := concurrencyFindings(parse(mutated))
		require.Len(t, findings, 1, cancel)
		require.Contains(t, findings[0].Error(), "must be the literal true", cancel)
	}
}

func TestConcurrencyFindingsIgnoreWorkflowsWithoutAPullRequestTrigger(t *testing.T) {
	for _, on := range []string{"on: workflow_dispatch", "on: [push, workflow_dispatch]", "on:\n  pull_request_target:\n    types: [opened]"} {
		wf := parseFixture(t, on+"\njobs:\n  a:\n    runs-on: x\n")
		require.Empty(t, concurrencyFindings(wf), on)
	}
}

func TestParseCIWorkflowRejectsInvalidInput(t *testing.T) {
	cases := []struct {
		name string
		data string
		want string
	}{
		{"not YAML", "jobs: [unclosed", "not valid YAML"},
		{"empty", "", "not a YAML mapping"},
		{"a list", "- a\n- b\n", "not a YAML mapping"},
		{"no jobs", "on: push\n", "no jobs mapping"},
		{"needs not a list", "jobs:\n  a:\n    needs: {x: y}\n", "needs is not a job id or a list"},
		{"types not a list", "on:\n  pull_request:\n    types: {a: b}\njobs:\n  a: {}\n", "on.pull_request.types is not a list"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseCIWorkflow("ci.yml", []byte(tc.data))
			var loadErr TestReachLoadError
			require.ErrorAs(t, err, &loadErr)
			require.Contains(t, err.Error(), tc.want)
		})
	}
}
