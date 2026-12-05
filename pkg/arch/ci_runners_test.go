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
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const (
	// hostedRunner is where every ci.yml job runs unless it is waived off
	// (ruling 1006): the standard GitHub-hosted runner.
	hostedRunner = "ubuntu-latest"
	// selfHostedWaiver opens the waiver a job that leaves hostedRunner
	// carries in its runs-on line comment, followed by a category and a
	// measured reason.
	selfHostedWaiver = "# self-hosted: "
)

// waiverCategories are the categories a ci.yml waiver may name: the job
// needs specific hardware, or it needs more than a standard hosted runner's
// 4 vCPU, 16 GB memory, about 14 GB free disk or 6 hours. `credential:` is
// only for the Codex review job in code-review.yml, never in ci.yml.
var waiverCategories = []string{"hardware", "oversize"}

// runnerJob is one ci.yml job's runs-on node.
type runnerJob struct {
	name   string
	runsOn *yaml.Node
	cond   string // the job-level if:, "" when there is none
	uses   string // the reusable workflow a caller job runs, "" when none
	steps  bool   // the job has a steps key
}

// isFailureIssueRunner reports whether j is ci-template v1.81's
// failure-issue caller: exactly that job, calling exactly
// failureIssueWorkflow, with no runs-on and no steps of its own. GitHub
// allows a `uses:` caller no runs-on; failure-issue.yml's own job runs on
// hostedRunner. Any other job without runs-on is still refused, and the
// caller is held to its own rules by failureIssueFindings.
func isFailureIssueRunner(j runnerJob) bool {
	return isFailureIssueCaller(j.name, j.uses) && j.runsOn == nil && !j.steps
}

// runnerJobs parses ci.yml and returns its jobs in order, or a problem.
func runnerJobs(body []byte) ([]runnerJob, string) {
	var doc yaml.Node
	if err := yaml.Unmarshal(body, &doc); err != nil || len(doc.Content) == 0 {
		return nil, "ci.yml does not parse: " + errString(err)
	}
	jobs := mapValue(doc.Content[0], "jobs")
	if jobs == nil || len(jobs.Content) == 0 {
		return nil, "ci.yml has no jobs"
	}
	var out []runnerJob
	for i := 0; i+1 < len(jobs.Content); i += 2 {
		j := runnerJob{name: jobs.Content[i].Value, runsOn: mapValue(jobs.Content[i+1], "runs-on")}
		if c := mapValue(jobs.Content[i+1], "if"); c != nil {
			j.cond = c.Value
		}
		if u := mapValue(jobs.Content[i+1], "uses"); u != nil {
			j.uses = u.Value
		}
		j.steps = mapValue(jobs.Content[i+1], "steps") != nil
		out = append(out, j)
	}
	return out, ""
}

// waiverProblem checks the self-hosted waiver in a runs-on line comment and
// returns "" when it names an allowed category and a non-empty reason.
func waiverProblem(comment string) string {
	i := strings.Index(comment+" ", strings.TrimSpace(selfHostedWaiver)+" ")
	if i < 0 {
		return "carries no `" + selfHostedWaiver + "hardware: <reason>` or `" + selfHostedWaiver + "oversize: <reason>` waiver"
	}
	rest := strings.TrimSpace(comment[i+len(strings.TrimSpace(selfHostedWaiver)):])
	category, reason, ok := strings.Cut(rest, ":")
	category = strings.TrimSpace(category)
	switch {
	case ok && category == "credential":
		return "has a credential: waiver, which only the Codex review job in code-review.yml may carry"
	case !ok || !slices.Contains(waiverCategories, category):
		return "has a waiver that names no category: want `" + selfHostedWaiver + "hardware: <reason>` or `" + selfHostedWaiver + "oversize: <reason>`, got " + strconv.Quote(comment)
	case strings.TrimSpace(reason) == "":
		return "has a " + category + ": waiver with an empty reason"
	}
	return ""
}

// runnerProblems lists every ci.yml job whose runs-on breaks the runner
// rule, given the workflow's text: a job runs on hostedRunner, or on a
// self-hosted label with a categorised waiver, and never on an expression,
// which can pick a self-hosted label.
func runnerProblems(body []byte) []string {
	jobs, problem := runnerJobs(body)
	if problem != "" {
		return []string{problem}
	}
	var problems []string
	for _, j := range jobs {
		where := "job " + j.name
		switch {
		case isFailureIssueRunner(j):
			// ci-template v1.81: the failure-issue caller runs no runner of
			// its own; failure-issue.yml's job is hosted.
		case j.runsOn == nil:
			problems = append(problems, where+" has no runs-on")
		case j.runsOn.Kind != yaml.ScalarNode:
			problems = append(problems, where+" runs on a label list; every job runs on "+hostedRunner+" or one self-hosted label with a waiver")
			if p := waiverProblem(j.runsOn.LineComment); p != "" {
				problems = append(problems, where+" "+p)
			}
		case isSelectionRunsOn(j.runsOn.Value):
			// The preflight selection; its step keeps fork pull requests hosted.
		case isHostedGitleaks(j):
			// ci-template v1.80: hosted on github.com; the label after || is
			// the off-github.com fallback, and the job runs on a pull request
			// or merge group diff only.
		case isPoolPreflight(j):
			// ci-template v1.65: hosted unless CI_RUNNER_POOL is balanced, and
			// then only a push to main or a same-repository pull request
			// leaves the hosted runner, so no fork reaches it.
		case strings.Contains(j.runsOn.Value, "${{"):
			problems = append(problems, where+" runs on an expression, which can pick a self-hosted label: "+strconv.Quote(j.runsOn.Value))
		case j.runsOn.Value != hostedRunner:
			if p := waiverProblem(j.runsOn.LineComment); p != "" {
				problems = append(problems, where+" runs on "+strconv.Quote(j.runsOn.Value)+" and "+p)
			}
		}
		// A self-hosted runner is persistent: fork pull requests must
		// never reach it, so the job's if: carries the same-repository guard.
		if j.runsOn != nil && (j.runsOn.Kind != yaml.ScalarNode || (j.runsOn.Value != hostedRunner && !isSelectionRunsOn(j.runsOn.Value) && !isPoolPreflight(j) && !isHostedGitleaks(j))) &&
			!strings.Contains(j.cond, sameRepoExpr) {
			problems = append(problems, where+": self-hosted runner without the fork guard")
		}
	}
	return problems
}

const (
	// gitleaksRunsOn is ci-template v1.80's gitleaks runner: hosted on
	// github.com, as template-harness; 'batch' is the off-github.com fallback.
	gitleaksRunsOn = "${{ github.server_url == 'https://github.com' && 'ubuntu-latest' || 'batch' }}"

	// gitleaksIfPrefix opens gitleaks' if:: a pull request or merge group
	// diff, never a draft, so no push, schedule or dispatch runs it.
	gitleaksIfPrefix = "${{ (github.event_name == 'pull_request' || github.event_name == 'merge_group') && !github.event.pull_request.draft && "
)

// isHostedGitleaks is the named allow for the v1.80 gitleaks job: exactly
// that job, on exactly gitleaksRunsOn, under exactly its diff-only if:. Any
// other job on that expression, or gitleaks on another event, is refused.
func isHostedGitleaks(j runnerJob) bool {
	return j.name == "gitleaks" && j.runsOn != nil && j.runsOn.Kind == yaml.ScalarNode &&
		j.runsOn.Value == gitleaksRunsOn && strings.HasPrefix(j.cond, gitleaksIfPrefix)
}

// gosecNightlyProblems checks that v1.80 moved gosec out of ci.yml: ci.yml
// has no gosec job, and nightly.yml's scans job calls scans.yml, whose
// `make security-novuln` step runs gosec.
func gosecNightlyProblems(ci, nightly, scans []byte) []string {
	var problems []string
	jobsOf := func(file string, body []byte) *yaml.Node {
		var doc yaml.Node
		if err := yaml.Unmarshal(body, &doc); err != nil || len(doc.Content) == 0 {
			problems = append(problems, file+" does not parse: "+errString(err))
			return nil
		}
		return mapValue(doc.Content[0], "jobs")
	}
	if mapValue(jobsOf("ci.yml", ci), "gosec") != nil {
		problems = append(problems, "ci.yml has a gosec job; v1.80 runs gosec nightly in scans.yml")
	}
	call := mapValue(mapValue(jobsOf("nightly.yml", nightly), "scans"), "uses")
	if call == nil || call.Value != "./.github/workflows/scans.yml" {
		problems = append(problems, "nightly.yml has no scans job calling ./.github/workflows/scans.yml")
	}
	found := false
	if steps := mapValue(mapValue(jobsOf("scans.yml", scans), "scans"), "steps"); steps != nil {
		for _, st := range steps.Content {
			if r := mapValue(st, "run"); r != nil && strings.Contains(r.Value, "make security-novuln") {
				found = true
			}
		}
	}
	if !found {
		problems = append(problems, "scans.yml's scans job has no `make security-novuln` step (gosec)")
	}
	return problems
}

// isPoolPreflight reports whether j is the preflight job on exactly the
// ci-template v1.65 expression; on any other job, or any other expression,
// the runner rule refuses it.
func isPoolPreflight(j runnerJob) bool {
	return j.name == "preflight" && j.runsOn != nil && j.runsOn.Kind == yaml.ScalarNode && j.runsOn.Value == poolPreflightRunsOn
}

// mapValue returns the value of key in the mapping n, or nil.
func mapValue(n *yaml.Node, key string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

func errString(err error) string {
	if err == nil {
		return "empty document"
	}
	return err.Error()
}

func readCI(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatalf("read ci.yml: %v", err)
	}
	return b
}

// TestCIRunsHostedFirst holds the runner rule on ci.yml: every job runs on
// hostedRunner, or on one self-hosted label whose runs-on line carries a
// categorised waiver.
func TestCIRunsHostedFirst(t *testing.T) {
	for _, p := range runnerProblems(readCI(t)) {
		t.Error(p)
	}
}

// The runner selection (ci-template v1.60): the preflight step `Balanced
// runner pool (ruling 1137)` decides once per run whether its jobs run on the
// GitHub-hosted default or the self-hosted pool, and every job that reads
// the selection takes that decision. Off github.com each job keeps its label.
const (
	selectionStep      = "Balanced runner pool (ruling 1137)"
	selectionRunner    = "${{ github.server_url == 'https://github.com' && fromJSON(needs.preflight.outputs.runner) || 'ubuntu-latest' }}"
	selectionDocker    = "${{ github.server_url == 'https://github.com' && fromJSON(needs.preflight.outputs.runner_docker) || 'ubuntu-latest' }}"
	selectionGate      = "${{ github.server_url == 'https://github.com' && fromJSON(needs.preflight.outputs.runner || '\"ubuntu-latest\"') || 'ubuntu-latest' }}"
	selectionForkGuard = `if [ "$HEAD_REPO" != "$REPO" ]; then`
	// DS-10475: the event case is an allow-list; a push counts only on
	// refs/heads/main and every other event takes the hosted default.
	selectionEventCase   = "case \"$EVENT\" in\n"
	selectionMainGuard   = `if [ "$REF" != refs/heads/main ]; then`
	selectionOtherEvents = "  *)\n    hosted_only "
	// v1.66: a merge_group run reaches the balance only on its queue ref.
	selectionQueueGuard = "refs/heads/gh-readonly-queue/*) ;;\n"
	selectionTie        = `[ "$SQ" -le "$HQ" ] && pick=self`
	// selectionPoolGate is ci-template v1.64's hosted default: unless the
	// repository variable CI_RUNNER_POOL is `balanced` the step emits the
	// hosted label for both outputs and exits, before the event case, the
	// v1.63 main-only labels or any API call.
	selectionPoolGate = `if [ "${POOL:-}" != balanced ]; then`
	// ci-template v1.67: preflight's first step holds a pull request run
	// (a draft, a conflict with the base, a hold label); the guard follows
	// it and sets `held`, and the selection, after both, skips on `held`.
	holdStep         = "Hold a pull request run (v1.67)"
	holdStepIf       = "${{ github.event_name == 'pull_request' }}"
	guardStep        = "Is a main push run of this workflow in flight?"
	selectionHeldIf  = "${{ steps.guard.outputs.verdict != 'held' }}"
	selectionQueueQL = "${{ vars.CI_QUEUE_RUNNER_LABEL }}"
	selectionPoolEnv = "${{ vars.CI_RUNNER_POOL }}"
	// withdrawnPreflightRunsOn is preflight's runs-on before ci-template
	// v1.64 (v1.60, #2387): the bigdisk pool, or CI_PREFLIGHT_RUNS_ON, on a
	// push to main or a same-repository pull request, whatever the pool.
	// v1.65 reads it only under CI_RUNNER_POOL=balanced (poolPreflightRunsOn);
	// the bare expression is kept here only so the mutation tests prove it
	// is refused if it comes back.
	// poolPreflightRunsOn is preflight's runs-on since ci-template v1.66
	// (handbook #172): when CI_RUNNER_POOL is `balanced`, ubuntu-latest on a
	// push to main with both main-only labels non-empty (v1.65 spliced the
	// raw label in; v1.66 never reads the value), otherwise bigdisk or
	// CI_PREFLIGHT_RUNS_ON for a push to main, a same-repository pull request
	// and a merge_group run, ubuntu-latest for every other event and a fork
	// pull request; without `balanced`, ubuntu-latest on every event, as in
	// v1.64. Only preflight may carry it.
	poolPreflightRunsOn      = `${{ vars.CI_RUNNER_POOL == 'balanced' && (github.server_url == 'https://github.com' && github.event_name == 'push' && github.ref == 'refs/heads/main' && vars.CI_MAIN_RUNNER_LABEL && vars.CI_MAIN_RUNNER_LABEL_DOCKER && 'ubuntu-latest' || github.server_url == 'https://github.com' && ((github.event_name == 'push' && github.ref == 'refs/heads/main') || (github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository) || github.event_name == 'merge_group') && fromJSON(vars.CI_PREFLIGHT_RUNS_ON || '["self-hosted","linux","x64","bigdisk"]') || 'ubuntu-latest') || 'ubuntu-latest' }}`
	withdrawnPreflightRunsOn = `${{ github.server_url == 'https://github.com' && ((github.event_name == 'push' && github.ref == 'refs/heads/main') || (github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository)) && fromJSON(vars.CI_PREFLIGHT_RUNS_ON || '["self-hosted","linux","x64","bigdisk"]') || 'ubuntu-latest' }}`
)

// selectionEventArms are the arms of the selection step's event case, in
// order: nothing but a push, a pull request and (ci-template v1.66) a
// merge_group run on its queue ref may reach the API count.
var selectionEventArms = []string{"push", "pull_request", "merge_group", "*"}

// eventArms returns the patterns of the arms of the `case "$EVENT" in` block
// of run, an arm being a line at the case's indent plus two that ends its
// pattern with `)`; nil when run has no such block.
func eventArms(run string) []string {
	start := strings.Index(run, selectionEventCase)
	if start < 0 {
		return nil
	}
	lineStart := strings.LastIndex(run[:start], "\n") + 1
	indent := run[lineStart:start]
	if strings.TrimSpace(indent) != "" {
		return nil
	}
	armIndent := indent + "  "
	var arms []string
	for _, l := range strings.Split(run[start+len(selectionEventCase):], "\n") {
		if strings.TrimSpace(l) == "esac" && strings.HasPrefix(l, indent+"esac") {
			return arms
		}
		if !strings.HasPrefix(l, armIndent) || strings.HasPrefix(l, armIndent+" ") {
			continue
		}
		if pattern, _, ok := strings.Cut(strings.TrimPrefix(l, armIndent), ")"); ok {
			arms = append(arms, pattern)
		}
	}
	return nil
}

// selectionRunsOn is the runs-on every job of ci.yml carries under v1.48:
// a job whose steps run Docker reads runner_docker, CI Gate reads runner with
// the hosted fallback, the others read runner. preflight takes
// poolPreflightRunsOn (ci-template v1.65: hostedRunner on every event unless
// CI_RUNNER_POOL is balanced; v1.64 had hostedRunner alone, v1.60 the
// withdrawnPreflightRunsOn expression); image and build-go read
// runner_docker since CI audit item 2 split the oversize serial image job.
var selectionRunsOn = map[string]string{
	"preflight": hostedRunner, // v1.76: poolPreflightRunsOn withdrawn
	"lint":      selectionDocker,
	"vet":       selectionDocker,
	// v1.80: gosec left ci.yml for nightly.yml's scans (gosecRunsNightly).
	"image":      selectionDocker,
	"build-go":   selectionDocker,
	"lint-gates": selectionRunner,
	"sdkjs":      selectionRunner,
	"race":       selectionRunner,
	"coverage":   selectionRunner,
	"web":        selectionRunner,
	// DS-10475: its `playwright install --with-deps` (sudo) and apt steps
	// run on a GitHub-hosted runner only.
	"web-e2e":           selectionDocker,
	"integration-image": selectionDocker,
	"integration":       selectionDocker,
	"soak":              selectionDocker,
	"fips":              selectionRunner,
	"signatures":        selectionRunner,
	"template-harness":  hostedRunner,   // v1.78: hosted on every event, as preflight
	"gitleaks":          gitleaksRunsOn, // v1.80: hosted on github.com, PR diff only
	"ci-gate":           selectionGate,
}

// isSelectionRunsOn reports whether runsOn is one of the v1.48 forms.
func isSelectionRunsOn(runsOn string) bool {
	return runsOn == selectionRunner || runsOn == selectionDocker || runsOn == selectionGate
}

// selectionProblems lists every way ci.yml departs from the v1.48 runner
// selection.
func selectionProblems(body []byte) []string {
	var doc yaml.Node
	if err := yaml.Unmarshal(body, &doc); err != nil || len(doc.Content) == 0 {
		return []string{"ci.yml does not parse: " + errString(err)}
	}
	root := doc.Content[0]
	var problems []string
	env := mapValue(root, "env")
	for _, key := range []string{"HOSTED_JOBS_PER_REPO", "HOSTED_QUEUE_GRACE_SECONDS"} {
		if mapValue(env, key) != nil {
			problems = append(problems, "env "+key+" is a v1.48 limit; the limits are repository variables")
		}
	}
	jobs := mapValue(root, "jobs")
	if jobs == nil {
		return append(problems, "ci.yml has no jobs")
	}
	seen := map[string]bool{}
	for i := 0; i+1 < len(jobs.Content); i += 2 {
		name, job := jobs.Content[i].Value, jobs.Content[i+1]
		seen[name] = true
		// ci-template v1.81: the failure-issue caller reads no selection; it
		// has no runs-on, and failure-issue.yml's job is hosted.
		if uses := mapValue(job, "uses"); uses != nil && isFailureIssueRunner(runnerJob{name: name, uses: uses.Value, runsOn: mapValue(job, "runs-on"), steps: mapValue(job, "steps") != nil}) {
			continue
		}
		want, known := selectionRunsOn[name]
		if !known {
			problems = append(problems, "job "+name+" has no v1.48 runner in this test")
			continue
		}
		runsOn := mapValue(job, "runs-on")
		if runsOn == nil || runsOn.Kind != yaml.ScalarNode || runsOn.Value != want {
			got := "<none>"
			if runsOn != nil {
				got = runsOn.Value
			}
			problems = append(problems, "job "+name+" runs on "+strconv.Quote(got)+", want "+strconv.Quote(want))
		}
		if !isSelectionRunsOn(want) {
			continue
		}
		needsPreflight := false
		if needs := mapValue(job, "needs"); needs != nil {
			needsPreflight = needs.Value == "preflight"
			for _, n := range needs.Content {
				needsPreflight = needsPreflight || n.Value == "preflight"
			}
		}
		if !needsPreflight {
			problems = append(problems, "job "+name+" reads needs.preflight.outputs but does not need preflight")
		}
	}
	for name := range selectionRunsOn {
		if !seen[name] {
			problems = append(problems, "job "+name+" is missing")
		}
	}
	preflight := mapValue(jobs, "preflight")
	outputs := mapValue(preflight, "outputs")
	for key, want := range map[string]string{
		"runner":        "${{ steps.runner.outputs.runner }}",
		"runner_docker": "${{ steps.runner.outputs.runner_docker }}",
	} {
		if v := mapValue(outputs, key); v == nil || v.Value != want {
			problems = append(problems, "preflight output "+key+" is not "+want)
		}
	}
	if p := mapValue(mapValue(preflight, "permissions"), "actions"); p == nil || p.Value != "read" {
		problems = append(problems, "preflight lacks actions: read")
	}
	if p := mapValue(mapValue(preflight, "permissions"), "pull-requests"); p == nil || p.Value != "read" {
		problems = append(problems, "preflight lacks pull-requests: read, which the v1.67 hold step reads the live PR with")
	}
	steps := mapValue(preflight, "steps")
	if steps == nil || len(steps.Content) == 0 {
		return append(problems, "preflight has no steps")
	}
	// v1.67: hold, guard, selection, then the first checkout.
	stepAt := func(name string) int {
		for i, st := range steps.Content {
			if n := mapValue(st, "name"); n != nil && n.Value == name {
				return i
			}
		}
		return -1
	}
	checkout := len(steps.Content)
	for i, st := range steps.Content {
		if u := mapValue(st, "uses"); u != nil && strings.HasPrefix(u.Value, "actions/checkout@") {
			checkout = i
			break
		}
	}
	hold, guard, sel := stepAt(holdStep), stepAt(guardStep), stepAt(selectionStep)
	if hold != 0 {
		problems = append(problems, "preflight's first step is not "+strconv.Quote(holdStep)+" (ci-template v1.67)")
	} else if v := mapValue(steps.Content[0], "if"); v == nil || v.Value != holdStepIf {
		problems = append(problems, "the hold step's if: is not "+holdStepIf)
	}
	if sel < 0 {
		return append(problems, "preflight has no step "+strconv.Quote(selectionStep))
	}
	if guard < 0 || guard > sel || sel > checkout {
		problems = append(problems, "the selection step does not follow the guard and come before any checkout (ci-template v1.67)")
	}
	selNode := steps.Content[sel]
	if v := mapValue(selNode, "if"); v == nil || v.Value != selectionHeldIf {
		problems = append(problems, "the selection step's if: is not "+selectionHeldIf+": a held run makes no selection (ci-template v1.67)")
	}
	if v := mapValue(mapValue(selNode, "env"), "QL"); v == nil || v.Value != selectionQueueQL {
		problems = append(problems, "the selection step's env QL is not "+selectionQueueQL+" (ci-template v1.67)")
	}
	if id := mapValue(selNode, "id"); id == nil || id.Value != "runner" {
		problems = append(problems, "the selection step's id is not runner")
	}
	run := ""
	if r := mapValue(selNode, "run"); r != nil {
		run = r.Value
	}
	// ci-template v1.68: the queue label's own `case "$EVENT" in` (a
	// merge_group arm) comes before the v1.64 hosted default, so the event
	// allow-list is the event case after that default (allowList).
	pool := strings.Index(run, selectionPoolGate)
	allowList := ""
	if pool >= 0 {
		allowList = run[pool:]
	}
	for _, want := range []string{selectionEventCase, selectionMainGuard, selectionForkGuard, selectionOtherEvents, selectionQueueGuard, selectionTie, `emit "$(selfhosted bigdisk)" "$(selfhosted bigdisk-docker)"`} {
		if !strings.Contains(allowList, want) {
			problems = append(problems, "the selection step's run lacks "+strconv.Quote(want))
		}
	}
	if v := mapValue(mapValue(selNode, "env"), "POOL"); v == nil || v.Value != selectionPoolEnv {
		problems = append(problems, "the selection step's env POOL is not "+selectionPoolEnv+" (ci-template v1.64)")
	}
	if pool < 0 || !strings.Contains(allowList, selectionEventCase) {
		problems = append(problems, "the selection step's run lacks "+strconv.Quote(selectionPoolGate)+" before its event case: unless CI_RUNNER_POOL is balanced every job is hosted (ci-template v1.64)")
	} else if gate, _, _ := strings.Cut(run[pool:], "\nfi\n"); !strings.Contains(gate, `emit "$HOSTED" "$HOSTED"`) || !strings.Contains(gate, "exit 0") {
		problems = append(problems, "the selection step's v1.64 hosted default does not emit the hosted label and exit")
	}
	if arms := eventArms(allowList); !slices.Equal(arms, selectionEventArms) {
		problems = append(problems, fmt.Sprintf("the selection step's event case has the arms %q, want %q: only a push to refs/heads/main, a pull request from this repository or a merge queue run may reach a self-hosted runner (DS-10475, v1.66)", arms, selectionEventArms))
	}
	return problems
}

func TestCIJobsReadThePreflightRunnerSelection(t *testing.T) {
	for _, p := range selectionProblems(readCI(t)) {
		t.Error(p)
	}
}

// TestGosecRunsNightly pins ci-template v1.80's move of gosec from a ci.yml
// job to nightly.yml's scans, and that each way of losing it is refused.
func TestGosecRunsNightly(t *testing.T) {
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		return string(b)
	}
	ci, nightly, scans := read("ci.yml"), read("nightly.yml"), read("scans.yml")
	if p := gosecNightlyProblems([]byte(ci), []byte(nightly), []byte(scans)); len(p) != 0 {
		t.Fatalf("the workflows themselves have problems: %v", p)
	}
	for _, c := range []struct {
		name               string
		ci, nightly, scans string
		want               string
	}{
		{"a gosec job back in ci.yml", strings.Replace(ci, "\n  gitleaks:\n", "\n  gosec:\n    runs-on: ubuntu-latest\n  gitleaks:\n", 1), nightly, scans, "ci.yml has a gosec job"},
		{"nightly without the scans call", ci, strings.Replace(nightly, "uses: ./.github/workflows/scans.yml", "uses: ./.github/workflows/other.yml", 1), scans, "nightly.yml has no scans job"},
		{"scans without make security-novuln", ci, nightly, strings.ReplaceAll(scans, "make security-novuln", "make vuln"), "no `make security-novuln` step"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.ci == ci && c.nightly == nightly && c.scans == scans {
				t.Fatal("the mutation changed nothing")
			}
			p := gosecNightlyProblems([]byte(c.ci), []byte(c.nightly), []byte(c.scans))
			if !slices.ContainsFunc(p, func(s string) bool { return strings.Contains(s, c.want) }) {
				t.Fatalf("want a problem containing %q, got %v", c.want, p)
			}
		})
	}
}

// Codex P1 on #2382: a self-hosted web-e2e runner installs chromium without
// --with-deps (no sudo), so its image must carry chromium's system
// libraries. The job proves it with a launch check before the specs run.
const (
	webE2EJob            = "web-e2e"
	selfHostedIf         = "runner.environment != 'github-hosted'"
	selfHostedInstall    = "Install the Playwright chromium"
	chromiumLaunchCheck  = "Check the Playwright chromium launches on this runner"
	realServerSpecs      = "Real-server Playwright specs"
	chromiumLaunchErrMsg = "::error::chromium does not launch on this self-hosted runner"
)

// webE2EChromiumProblems reports what keeps the web-e2e job from checking,
// on a self-hosted runner, that chromium launches before the specs run.
func webE2EChromiumProblems(body []byte) []string {
	var doc struct {
		Jobs map[string]struct {
			Steps []struct {
				Name string `yaml:"name"`
				If   string `yaml:"if"`
				Run  string `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(body, &doc); err != nil {
		return []string{"ci.yml does not parse: " + err.Error()}
	}
	job, ok := doc.Jobs[webE2EJob]
	if !ok {
		return []string{"ci.yml has no " + webE2EJob + " job"}
	}
	install, check, specs := -1, -1, -1
	for i, s := range job.Steps {
		switch s.Name {
		case selfHostedInstall:
			install = i
		case chromiumLaunchCheck:
			check = i
		case realServerSpecs:
			specs = i
		}
	}
	var out []string
	if install < 0 || specs < 0 {
		return append(out, fmt.Sprintf("%s: steps %q and %q must both exist", webE2EJob, selfHostedInstall, realServerSpecs))
	}
	if check < 0 {
		return append(out, fmt.Sprintf("%s: no step %q checks chromium launches on a self-hosted runner", webE2EJob, chromiumLaunchCheck))
	}
	if install >= check || check >= specs {
		out = append(out, fmt.Sprintf("%s: step %q must run after %q and before %q", webE2EJob, chromiumLaunchCheck, selfHostedInstall, realServerSpecs))
	}
	s := job.Steps[check]
	if strings.TrimSpace(s.If) != selfHostedIf {
		out = append(out, fmt.Sprintf("%s: step %q needs if: %s, has %q", webE2EJob, chromiumLaunchCheck, selfHostedIf, s.If))
	}
	for _, want := range []string{"chromium", "launch(", "executablePath()", "ldd", "not found", chromiumLaunchErrMsg, "exit 1"} {
		if !strings.Contains(s.Run, want) {
			out = append(out, fmt.Sprintf("%s: step %q run does not contain %q", webE2EJob, chromiumLaunchCheck, want))
		}
	}
	return out
}

func TestWebE2EChecksChromiumLaunchesSelfHosted(t *testing.T) {
	for _, p := range webE2EChromiumProblems(readCI(t)) {
		t.Error(p)
	}
}

func TestSelectionProblems_Mutations(t *testing.T) {
	body := string(readCI(t))
	if p := selectionProblems([]byte(body)); len(p) != 0 {
		t.Fatalf("ci.yml itself has problems: %v", p)
	}
	for _, c := range []struct {
		name   string
		mutate func(string) string
		want   string
	}{
		{"a hosted job back on a plain label", func(b string) string { return replaceJobRunner(t, b, "race", hostedRunner) }, "job race runs on"},
		{"a Docker job reading runner", func(b string) string { return replaceJobRunner(t, b, "integration", selectionRunner) }, "job integration runs on"},
		{"the gate without its fallback", func(b string) string { return replaceJobRunner(t, b, "ci-gate", selectionRunner) }, "job ci-gate runs on"},
		{"a v1.48 limit put back", func(b string) string {
			return strings.Replace(b, "\njobs:\n", "\n  HOSTED_JOBS_PER_REPO: 12\n\njobs:\n", 1)
		}, "env HOSTED_JOBS_PER_REPO is a v1.48 limit"},
		{"the event case dropped", func(b string) string {
			return inSelectionStep(t, b, "case \"$EVENT\" in\n            push)", "case \"$EVENT:$REF\" in\n            push)")
		}, "lacks"},
		{"a tie back to hosted", func(b string) string { return strings.Replace(b, selectionTie, `[ "$SQ" -lt "$HQ" ] && pick=self`, 1) }, "lacks"},
		{"the fork guard dropped", func(b string) string { return strings.Replace(b, selectionForkGuard, "if false; then", 1) }, "lacks"},
		{"the step renamed", func(b string) string { return strings.Replace(b, "name: "+selectionStep, "name: Runner", 1) }, "preflight has no step"},
		// ci-template v1.67: the hold step first, the selection skips on held.
		{"the hold step renamed", func(b string) string { return strings.Replace(b, "name: "+holdStep, "name: Hold", 1) }, "first step is not"},
		{"the selection without its held guard", func(b string) string {
			return inSelectionStep(t, b, "if: "+selectionHeldIf, "if: ${{ true }}")
		}, "the selection step's if: is not"},
		{"the queue runner label from another variable", func(b string) string {
			return inSelectionStep(t, b, "QL: "+selectionQueueQL, "QL: ${{ vars.CI_QUEUE_LABEL }}")
		}, "env QL is not"},
		{"preflight without pull-requests: read", func(b string) string {
			return strings.Replace(b, "      pull-requests: read     # v1.67: the hold step reads the live PR\n", "", 1)
		}, "lacks pull-requests: read"},
		// ci-template v1.64: preflight hosted on every event, the hosted
		// default unless CI_RUNNER_POOL is balanced.
		{"preflight back on the v1.60 placement", func(b string) string {
			return replaceJobRunner(t, b, "preflight", withdrawnPreflightRunsOn)
		}, "job preflight runs on"},
		// ci-template v1.76 (item 412): preflight runs on ubuntu-latest on
		// every event; the v1.65/v1.66 balanced expression is withdrawn.
		{"preflight back on the v1.66 balanced expression", func(b string) string {
			return replaceJobRunner(t, b, "preflight", poolPreflightRunsOn)
		}, "job preflight runs on"},
		{"the hosted default dropped", func(b string) string {
			return inSelectionStep(t, b, selectionPoolGate, "if false; then")
		}, "before its event case"},
		{"the hosted default that no longer exits", func(b string) string {
			return inSelectionStep(t, b, "emit \"$HOSTED\" \"$HOSTED\"\n            exit 0\n          fi\n          # v1.52", "emit \"$HOSTED\" \"$HOSTED\"\n          fi\n          # v1.52")
		}, "does not emit the hosted label and exit"},
		{"POOL read from another variable", func(b string) string {
			return inSelectionStep(t, b, "POOL: "+selectionPoolEnv, "POOL: ${{ vars.CI_RUNNER_POOL_X }}")
		}, "env POOL is not"},
		// DS-10475: no event but a push to main and a same-repository
		// pull request may leave the hosted path.
		{"the push/main condition dropped", func(b string) string {
			return inSelectionStep(t, b, selectionMainGuard, "if false; then")
		}, "lacks"},
		{"a schedule run let through with the push", func(b string) string {
			return inSelectionStep(t, b, "push)\n", "push|schedule)\n")
		}, "event case has the arms"},
		{"a workflow_dispatch run let through", func(b string) string {
			return inSelectionStep(t, b, "            *)\n", "            workflow_dispatch) ;;\n            *)\n")
		}, "event case has the arms"},
		{"pull_request_target let through with the fork check", func(b string) string {
			return inSelectionStep(t, b, "pull_request)\n", "pull_request|pull_request_target)\n")
		}, "event case has the arms"},
		// v1.66: a merge_group run off its queue ref stays hosted.
		{"the merge_group queue-ref guard dropped", func(b string) string {
			return inSelectionStep(t, b, "refs/heads/gh-readonly-queue/*) ;;\n", "refs/heads/gh-readonly-queue/* | *) ;;\n")
		}, "lacks"},
		{"the other events no longer hosted", func(b string) string {
			return inSelectionStep(t, b, "*)\n              hosted_only ", "*)\n              : hosted_only ")
		}, "lacks"},
		// ci-template v1.81: only the failure-issue job calling exactly
		// failure-issue.yml, with no runner, skips the selection.
		{"failure-issue calling another workflow", func(b string) string {
			return strings.Replace(b, "    uses: "+failureIssueWorkflow+"\n", "    uses: ./.github/workflows/scans.yml\n", 1)
		}, "job failure-issue has no v1.48 runner"},
		{"failure-issue on a runner", func(b string) string {
			return strings.Replace(b, "    uses: "+failureIssueWorkflow+"\n", "    uses: "+failureIssueWorkflow+"\n    runs-on: bigdisk\n", 1)
		}, "job failure-issue has no v1.48 runner"},
		{"failure-issue with steps", func(b string) string {
			return strings.Replace(b, "    uses: "+failureIssueWorkflow+"\n", "    uses: "+failureIssueWorkflow+"\n    steps:\n      - run: echo\n", 1)
		}, "job failure-issue has no v1.48 runner"},
		{"another job calling failure-issue.yml", func(b string) string {
			return strings.Replace(b, "\n  failure-issue:\n", "\n  failure-issue-x:\n", 1)
		}, "job failure-issue-x has no v1.48 runner"},
	} {
		t.Run(c.name, func(t *testing.T) {
			mutated := c.mutate(body)
			if mutated == body {
				t.Fatal("the mutation changed nothing")
			}
			p := selectionProblems([]byte(mutated))
			if !slices.ContainsFunc(p, func(s string) bool { return strings.Contains(s, c.want) }) {
				t.Fatalf("want a problem containing %q, got %v", c.want, p)
			}
		})
	}
}

// TestRunnerProblems_Mutations shows that runnerProblems reports each
// regression of ci.yml's runners, and accepts a categorised waiver.
func TestRunnerProblems_Mutations(t *testing.T) {
	body := string(readCI(t))
	if p := runnerProblems([]byte(body)); len(p) != 0 {
		t.Fatalf("ci.yml itself has problems: %v", p)
	}
	lint := func(runsOn string) func(string) string {
		return func(b string) string { return replaceJobRunner(t, b, "lint", runsOn) }
	}
	guarded := func(mutate func(string) string) func(string) string {
		return func(b string) string { return replaceJobIf(t, mutate(b), "lint", "${{ "+sameRepoExpr+" }}") }
	}
	const split = `${{ ((github.event_name == 'push' && github.ref == 'refs/heads/main') || (github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository)) && fromJSON('["self-hosted","linux","x64","bigdisk-docker"]') || 'ubuntu-latest' }}`
	for _, c := range []struct {
		name   string
		mutate func(string) string
		want   string // "" when the mutation is allowed
	}{
		{"a job sent to a self-hosted label", lint("bigdisk"), "job lint runs on \"bigdisk\" and carries no"},
		{"a job sent to a self-hosted label list", lint("[self-hosted, linux, x64, bigdisk]"), "job lint runs on a label list"},
		{"the event expression put back", func(b string) string {
			return replaceJobRunner(t, b, "race", split+"  "+selfHostedWaiver+"oversize: measured 24.2 GB")
		}, "job race runs on an expression"},
		{"preflight's withdrawn expression on another job", lint(withdrawnPreflightRunsOn), "job lint runs on an expression"},
		{"gitleaks' v1.80 expression on another job", func(b string) string {
			return replaceJobIf(t, lint(gitleaksRunsOn)(b), "lint", gitleaksIfPrefix+"needs.preflight.outputs.verdict == 'run' }}")
		}, "job lint runs on an expression"},
		{"gitleaks on a push as well", func(b string) string {
			return replaceJobIf(t, b, "gitleaks", "${{ !github.event.pull_request.draft && needs.preflight.outputs.verdict == 'run' }}")
		}, "job gitleaks runs on an expression"},
		{"gitleaks on another fallback label", func(b string) string {
			return replaceJobRunner(t, b, "gitleaks", `${{ github.server_url == 'https://github.com' && 'ubuntu-latest' || 'bigdisk' }}`)
		}, "job gitleaks runs on an expression"},
		{"preflight's v1.65 expression on another job", lint(poolPreflightRunsOn), "job lint runs on an expression"},
		{"preflight's withdrawn expression back on preflight", func(b string) string {
			return replaceJobRunner(t, b, "preflight", withdrawnPreflightRunsOn)
		}, "job preflight runs on an expression"},
		{"the Gitea release arm put back", func(b string) string {
			return replaceJobRunner(t, b, "web", `${{ github.server_url == 'https://github.com' && 'ubuntu-latest' || 'release' }}`)
		}, "job web runs on an expression"},
		{"a bare waiver", lint("bigdisk  " + selfHostedWaiver + "needs a big disk"), "names no category"},
		{"a credential waiver", lint("bigdisk  " + selfHostedWaiver + "credential: the token is here"), "credential: waiver"},
		{"a waiver with an empty reason", lint("bigdisk  " + selfHostedWaiver + "hardware: "), "hardware: waiver with an empty reason"},
		{"a waiver with an empty oversize reason", lint("bigdisk  " + selfHostedWaiver + "oversize:"), "oversize: waiver with an empty reason"},
		{"a waiver with neither category nor reason", lint("bigdisk  " + selfHostedWaiver), "names no category"},
		{"a hardware waiver is allowed", guarded(lint("gpu  " + selfHostedWaiver + "hardware: needs the GPU host")), ""},
		{"an oversize waiver is allowed", guarded(lint("bigdisk  " + selfHostedWaiver + "oversize: measured 40 GB of disk")), ""},
		// CI audit item 2: image reads the selection now, so the
		// self-hosted fork-guard cases pin lint to an oversize label first.
		{"a self-hosted job without the fork guard", func(b string) string {
			return replaceJobIf(t, lint("bigdisk-docker  "+selfHostedWaiver+"oversize: measured 24.2 GB")(b), "lint", docsOnlyGuardedIf)
		}, "job lint: self-hosted runner without the fork guard"},
		{"a self-hosted job on bigdisk-docker without the fork guard", func(b string) string {
			return replaceJobIf(t, lint("bigdisk-docker  "+selfHostedWaiver+"oversize: measured 40 GB of disk")(b), "lint", "${{ github.event_name != 'schedule' }}")
		}, "job lint: self-hosted runner without the fork guard"},
		{"a self-hosted job with only the fork guard is allowed", func(b string) string {
			return replaceJobIf(t, lint("bigdisk-docker  "+selfHostedWaiver+"oversize: measured 24.2 GB")(b), "lint", "${{ "+sameRepoExpr+" }}")
		}, ""},
		// ci-template v1.81: the failure-issue exemption is exactly that job,
		// calling exactly failure-issue.yml, with no runs-on and no steps.
		{"failure-issue calling another workflow", func(b string) string {
			return strings.Replace(b, "    uses: "+failureIssueWorkflow+"\n", "    uses: ./.github/workflows/scans.yml\n", 1)
		}, "job failure-issue has no runs-on"},
		{"failure-issue renamed", func(b string) string {
			return strings.Replace(b, "\n  failure-issue:\n", "\n  failure-issue-x:\n", 1)
		}, "job failure-issue-x has no runs-on"},
		{"failure-issue with steps of its own", func(b string) string {
			return strings.Replace(b, "    uses: "+failureIssueWorkflow+"\n", "    uses: "+failureIssueWorkflow+"\n    steps:\n      - run: echo\n", 1)
		}, "job failure-issue has no runs-on"},
		{"failure-issue on a self-hosted runner", func(b string) string {
			return strings.Replace(b, "    uses: "+failureIssueWorkflow+"\n", "    uses: "+failureIssueWorkflow+"\n    runs-on: bigdisk\n", 1)
		}, "job failure-issue runs on \"bigdisk\" and carries no"},
		{"failure-issue on an expression", func(b string) string {
			return strings.Replace(b, "    uses: "+failureIssueWorkflow+"\n", "    uses: "+failureIssueWorkflow+"\n    runs-on: ${{ vars.X || 'bigdisk' }}\n", 1)
		}, "job failure-issue runs on an expression"},
	} {
		t.Run(c.name, func(t *testing.T) {
			mutated := c.mutate(body)
			if mutated == body {
				t.Fatal("the mutation changed nothing")
			}
			p := runnerProblems([]byte(mutated))
			if c.want == "" {
				if len(p) != 0 {
					t.Fatalf("want no problem, got %v", p)
				}
				return
			}
			if !slices.ContainsFunc(p, func(s string) bool { return strings.Contains(s, c.want) }) {
				t.Fatalf("want a problem containing %q, got %v", c.want, p)
			}
		})
	}
}

// TestRunnerProblems_Unparsable shows a broken or empty workflow is reported.
func TestRunnerProblems_Unparsable(t *testing.T) {
	for in, want := range map[string]string{"jobs: [": "does not parse", "on: push\n": "has no jobs"} {
		if p := runnerProblems([]byte(in)); len(p) != 1 || !strings.Contains(p[0], want) {
			t.Errorf("runnerProblems(%q) = %v; want one problem containing %q", in, p, want)
		}
	}
}

// replaceJobRunner replaces the runs-on line of job in the workflow text.
func replaceJobRunner(t *testing.T, body, job, runsOn string) string {
	t.Helper()
	start := strings.Index(body, "\n  "+job+":\n")
	if start < 0 {
		t.Fatalf("ci.yml has no job %s", job)
	}
	i := strings.Index(body[start:], "    runs-on: ") + start
	end := strings.Index(body[i:], "\n") + i
	return body[:i] + "    runs-on: " + runsOn + body[end:]
}

// inSelectionStep replaces the first old after the selection step's name in
// the ci.yml body with repl.
func inSelectionStep(t *testing.T, body, old, repl string) string {
	t.Helper()
	start := strings.Index(body, "name: "+selectionStep)
	if start < 0 {
		t.Fatalf("ci.yml has no step %q", selectionStep)
	}
	if !strings.Contains(body[start:], old) {
		t.Fatalf("the selection step has no %q", old)
	}
	return body[:start] + strings.Replace(body[start:], old, repl, 1)
}

// replaceJobIf sets (or adds) the job-level if: of job in the ci.yml body.
func replaceJobIf(t *testing.T, body, job, cond string) string {
	t.Helper()
	start := strings.Index(body, "\n  "+job+":\n")
	if start < 0 {
		t.Fatalf("ci.yml has no job %s", job)
	}
	lines := strings.Split(body[start+1:], "\n")
	for k, l := range lines[1:] {
		if strings.HasPrefix(l, "  ") && !strings.HasPrefix(l, "   ") {
			break // the next job
		}
		if strings.HasPrefix(l, "    if: ") {
			lines[k+1] = "    if: " + cond
			return body[:start+1] + strings.Join(lines, "\n")
		}
	}
	// No job-level if: yet, so add one under the job name.
	return body[:start+1] + lines[0] + "\n    if: " + cond + "\n" + strings.Join(lines[1:], "\n")
}
