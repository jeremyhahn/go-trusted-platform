"""code-review-v5130-tests.py -- the regression tests for code-review.yml
v5.13.0 (Tenant Agent order 21:20Z, 2026-11-30: a review needs no hosted
slot).

On GitHub, for a head in this repository, the codex job carries the supersede
step, the scope job's two steps and the gate's two steps, byte-for-byte the
hosted jobs' run bodies, and carries the required name `Code Review (codex)`.
A fork head and Gitea keep the hosted supersede, scope and gate jobs.

  V. THE VERSION: line 1 and the v5.13.0 changelog entry.
  L. THE LAYOUT, evaluated (the v5.12.10 evaluator) over GitHub and Gitea, a
     head in this repository and a fork head, every event, draft or not, and
     every label: exactly one job that runs is named `Code Review (codex)` on
     a non-draft PR and none on a draft; a GitHub head in this repository
     runs the codex job alone (no hosted job); a fork head never runs the
     codex job and runs the hosted scope and gate; Gitea runs as v5.12.18.
  F. THE FOLD: the folded steps' run bodies equal the hosted ones; each runs
     in the root-only directory and has its `if:`; the codex job's
     permissions; the guard's `if:` (v5.9.4's conditions, the scope outputs
     from the steps first) evaluated; the budget keeps 540 s; the clock.
  G. THE GROUPS: the codex job's group per event; a labeled event that
     requests no review has its own `code-review-gate-codex-` group.
  T. THE TWIN RULE (the gate step's jq, run by jq): a codex job before its
     gate step that may still review is a twin; one at its gate step or
     whose guard was skipped is not.
  H. THE HANDOFF (its jq, run by jq): a red codex job is re-run only when
     its gate step failed; a codex job before its gate step is left to read
     the approval itself; a hosted gate is handled as before.
  N. Negative controls: v5.12.18's file fails L; a codex job named
     `Code Review (codex)` on a fork head fails L.

This file also holds the fold view the older suites use (fold_ran): on a
v5.13.0 file, the codex job's steps stand for the hosted jobs they replace.
"""

import copy
import itertools
import json
import pathlib
import re
import shutil
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
REQUIRED = "Code Review (codex)"
NOT_REQUESTED = "Code Review (not requested)"
GH = "https://github.com"
GITEA = "https://gitea.example.test"
REPO = "o/r"

SUPERSEDE_STEP = "Cancel this PR's runs on an older head"
CODE_STEP = "Does the change touch code, and is it a SPEC row PR?"
SCOPE_STEP = "Is the change CI/SDLC-only and inside InfoSec's guard?"
GUARD_STEP = "Check the container, the request, the head and any standing verdict"
GATE_STEP = "Require a Codex approval of the head, or a no-review change"
HANDOFF_STEP = "Re-run a newer twin's failed gate on this head"
FOLDED = (("supersede", SUPERSEDE_STEP), ("scope", CODE_STEP), ("scope", SCOPE_STEP),
          ("gate", GATE_STEP), ("gate", HANDOFF_STEP))


# --- The fold view (also used by the v5.12.x suites) -----------------------

def job_text(src, name):
    m = re.search(r"\n  " + re.escape(name) + r":\n(.*?)(?=\n  [a-z][a-z0-9-]*:\n|\Z)", src, re.S)
    return m.group(1) if m else None


def job_key(text, k):
    """A job-level key: one line, or a `>-` block folded to one line."""
    m = re.search(r"\n    " + k + r": >-\n((?:      [^\n]*\n?)+)", "\n" + text)
    if m:
        return " ".join(line.strip() for line in m.group(1).splitlines() if line.strip())
    m = re.search(r"\n    " + k + r": ([^\n]*)", "\n" + text)
    return m.group(1).split(" #")[0].strip() if m else None


def step_text(job, name):
    m = re.search(r"\n      - name: " + re.escape(name) + r"\n(.*?)(?=\n      - name: |\n      #|\Z)", "\n" + job, re.S)
    return m.group(1) if m else None


def step_if(step):
    m = re.search(r"\n        if: >-\n((?:          [^\n]*\n?)+)", "\n" + step)
    if m:
        return " ".join(line.strip() for line in m.group(1).splitlines() if line.strip())
    m = re.search(r"\n        if: ([^\n]*)", "\n" + step)
    return m.group(1).strip() if m else None


def run_body(step):
    m = re.search(r"\n        run: \|\n(.*)", "\n" + step, re.S)
    if not m:
        return None
    # The body ends at the first line indented less than it (a comment
    # between jobs or steps); blank lines inside it stay.
    out = []
    for line in m.group(1).split("\n"):
        if line.strip() and not line.startswith("          "):
            break
        out.append(line)
    return "\n".join(out).rstrip("\n")


def folded_name(src, ctx, evaluate):
    """The codex job's name for ctx: REQUIRED when the fold applies."""
    name = job_key(job_text(src, "review"), "name") or ""
    if not re.fullmatch(r"\$\{\{(.*)\}\}", name, re.S):
        return name
    return evaluate(name, ctx)[0]


def fold_ran(src, ctx, ran, evaluate, truthy):
    """v5.13.0: map the codex job's folded steps onto the jobs they replace.

    Returns (ran, folded). When the codex job ran under the required name,
    supersede, scope and gate count as run when their folded step's `if:`
    holds, and review counts as run when the guard step's `if:` holds (a
    review is requested). On an older file, or off the fold, ran is as given.
    """
    out = dict(ran)
    if not ran.get("review") or folded_name(src, ctx, evaluate) != REQUIRED:
        return out, False
    review = job_text(src, "review")
    sctx = copy.deepcopy(ctx)
    sctx["env"] = {"FORGE": "github"}
    outs = copy.deepcopy(((sctx.get("needs") or {}).get("scope") or {}).get("outputs") or {})
    sctx["steps"] = {"code": {"outputs": outs}, "scope": {"outputs": outs}}

    def on(name):
        cond = step_if(step_text(review, name) or "")
        return True if cond is None else truthy(evaluate(cond, sctx, True)[0])

    out["supersede"] = ran.get("supersede", False) or on(SUPERSEDE_STEP)
    out["scope"] = ran.get("scope", False) or on(CODE_STEP)
    out["gate"] = ran.get("gate", False) or on(GATE_STEP)
    out["review"] = on(GUARD_STEP)
    return out, True


def with_results(ctx, jid, ran):
    """needs.<jid>.result as GitHub sets it, for the jobs after it."""
    ctx.setdefault("needs", {}).setdefault(jid, {})["result"] = "success" if ran else "skipped"


# --- The tests ---------------------------------------------------------------

FAILS = []


def fatal(msg):
    print(f"FATAL: {msg}")
    sys.exit(9)


def check(ok, what):
    print(("ok   " if ok else "FAIL ") + what)
    if not ok:
        FAILS.append(what)


def load_ev(workflow):
    ev = {"__name__": "v51210", "__file__": str(HERE / "code-review-v51210-tests.py")}
    text = (HERE / "code-review-v51210-tests.py").read_text()
    if not text.rstrip().endswith("\nmain()"):
        fatal("code-review-v51210-tests.py no longer ends in main(); load its evaluator another way")
    saved = sys.argv[:]
    sys.argv = [ev["__file__"], str(workflow)]
    try:
        exec(compile(text.rstrip()[:-len("main()")], ev["__file__"], "exec"), ev)
    finally:
        sys.argv = saved
    return ev


EVENTS = ("opened", "reopened", "synchronize", "labeled", "ready_for_review")
LABELS = ("code-review", "task:ready", "dept:software", "ci:full", "agent:opencode", "task:in-progress",
          "needs-owner", "needs-coordinator", "model:x", "effort:high")


def context(action, draft, labels, label=None, server=GH, fork=False, state="open", skip="false",
            code="true", row="true", trusted="true"):
    pr = {"number": 7, "state": state, "draft": draft, "labels": [{"name": n} for n in labels],
          "head": {"repo": {"full_name": "x/r" if fork else REPO}, "sha": "a" * 40}, "base": {"ref": "main"}}
    event = {"action": action, "pull_request": pr}
    if label is not None:
        event["label"] = {"name": label}
    return {"github": {"server_url": server, "repository": REPO, "event": event},
            "needs": {"scope": {"outputs": {"skip": skip, "code": code, "row": row, "trusted": trusted}},
                      "review": {"outputs": {"agent": "opencode" if label == "agent:opencode" else ""}}}}


def jobs_of(src):
    body = src.split("\njobs:\n", 1)[1]
    out = []
    for j in re.findall(r"\n  ([a-z][a-z0-9-]*):\n", "\n" + body):
        text = job_text(src, j)
        needs = job_key(text, "needs") or ""
        out.append((j, job_key(text, "if"), [n.strip() for n in needs.strip("[]").split(",") if n.strip()]))
    return out


def simulate(ev, jobs, ctx):
    ran = {}
    for jid, cond, needs in jobs:
        ok_needs = all(ran.get(n, False) for n in needs)
        if cond is None:
            ran[jid] = ok_needs
        else:
            v, used = ev["evaluate"](cond, ctx, status=ok_needs)
            ran[jid] = ev["truthy"](v) and (used or ok_needs)
        with_results(ctx, jid, ran[jid])
    return ran


def names(ev, src, ctx):
    out = {}
    for j, _, _ in jobs_of(src):
        n = job_key(job_text(src, j), "name") or j
        out[j] = ev["evaluate"](n, ctx)[0] if re.fullmatch(r"\$\{\{(.*)\}\}", n, re.S) else n
    return out


def layout_problems(ev, src):
    jobs = jobs_of(src)
    bad, n = [], 0
    for server, fork, action, draft in itertools.product((GH, GITEA), (False, True), EVENTS, (False, True)):
        for base in ((), ("code-review", "task:ready")):
            for lab in (LABELS if action == "labeled" else (None,)):
                labels = tuple(sorted(set(base) | ({lab} if lab else set())))
                ctx = context(action, draft, labels, lab, server, fork)
                ran = simulate(ev, jobs, ctx)
                nm = names(ev, src, ctx)
                n += 1
                tag = f"{server.split('//')[1]} fork={fork} {action} draft={draft} label={lab} labels={','.join(labels)}"
                required = [j for j in ran if ran[j] and nm[j] == REQUIRED]
                if draft:
                    if any(ran.values()) or REQUIRED in nm.values():
                        bad.append(f"{tag}: a draft ran {[j for j in ran if ran[j]]} names {nm}")
                    continue
                if len(required) != 1:
                    bad.append(f"{tag}: {len(required)} jobs that run are named {REQUIRED} ({required})")
                if fork and ran["review"]:
                    bad.append(f"{tag}: a fork head ran the codex job")
                if server == GH and not fork:
                    hosted = [j for j in ("supersede", "scope", "gate") if ran[j]]
                    if required != ["review"] or hosted:
                        bad.append(f"{tag}: the codex job is not the gate alone (required={required}, hosted={hosted})")
                else:
                    if required != ["gate"] or not ran["scope"]:
                        bad.append(f"{tag}: the hosted scope and gate do not carry it (required={required}, scope={ran['scope']})")
                    sup = server == GH and action in ("synchronize", "reopened")
                    if ran["supersede"] != sup:
                        bad.append(f"{tag}: supersede ran={ran['supersede']}, want {sup}")
                # v5.15.0: review-opencode runs on GitHub too (no server_url
                # fence); never without the codex job, never for a fork head.
                if ran["review-opencode"] and (fork or not ran["review"]):
                    bad.append(f"{tag}: review-opencode ran")
    return bad, n


def jq(filt, doc, *args):
    p = subprocess.run(["jq", *args, filt], input=json.dumps(doc), capture_output=True, text=True, check=False)
    return p.returncode, p.stdout.strip()


def codex_job(status, guard=None, gate=None, conclusion=None, jid=900):
    steps = []
    if guard is not None:
        steps.append({"name": GUARD_STEP, "status": guard[0], "conclusion": guard[1]})
    if gate is not None:
        steps.append({"name": GATE_STEP, "status": gate[0], "conclusion": gate[1]})
    return {"id": jid, "name": REQUIRED, "labels": ["codex"], "status": status, "conclusion": conclusion, "steps": steps}


def hosted_gate(status, conclusion=None, jid=800):
    return {"id": jid, "name": REQUIRED, "labels": ["ubuntu-latest"], "status": status, "conclusion": conclusion,
            "steps": [{"name": GATE_STEP, "status": status, "conclusion": conclusion}]}


def main():
    for tool in ("jq", "bash"):
        if shutil.which(tool) is None:
            fatal(f"{tool} is not on PATH")
    workflow = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else HERE.parent / "code-review.yml"
    src = workflow.read_text()
    ev = load_ev(workflow)
    review = job_text(src, "review")
    gate = job_text(src, "gate")

    # V
    check(re.match(r"# code-review-template: v5\.(1[3-9]|[2-9]\d)\.\d+ ", src) is not None, "V1 line 1 is v5.13.0 or later")
    head = src.split("\njobs:\n", 1)[0]
    check("\n# v5.13.0 (2026-11-30, Tenant Agent order 21:20Z" in head, "V2 the header has the v5.13.0 entry")

    # L
    bad, n = layout_problems(ev, src)
    check(not bad, f"L1 one running job carries {REQUIRED} on every non-draft case, none on a draft; "
                   f"a head in this repository on GitHub runs the codex job alone; a fork head never runs it "
                   f"({n} cases; {len(bad)} bad: {bad[:2]})")
    ctx = context("labeled", False, ("code-review", "task:ready", "dept:software"), "dept:software")
    nm = names(ev, src, ctx)
    check(nm["review"] == REQUIRED and nm["gate"] == NOT_REQUESTED,
          f"L2 GitHub, this repository: the codex job is {REQUIRED}, the skipped hosted gate {NOT_REQUESTED} ({nm})")
    ctx = context("opened", False, (), fork=True)
    nm = names(ev, src, ctx)
    check(nm["review"] == "Codex review" and nm["gate"] == REQUIRED, f"L3 a fork head: the hosted gate is {REQUIRED} ({nm})")
    ctx = context("opened", False, (), server=GITEA)
    nm = names(ev, src, ctx)
    check(nm["review"] == "Codex review" and nm["gate"] == REQUIRED, f"L4 Gitea: the hosted gate is {REQUIRED} ({nm})")
    ctx = context("opened", True, ())
    nm = names(ev, src, ctx)
    check(REQUIRED not in nm.values() and nm["gate"] == NOT_REQUESTED, f"L5 a draft: no job is {REQUIRED} ({nm})")
    check("runs-on: codex " in review and "\n    container:" not in review, "L6 the codex job runs on the codex label alone")
    hosted_runs_on = "runs-on: ${{ github.server_url == 'https://github.com' && 'ubuntu-latest' || 'bigdisk' }}"
    check(all(hosted_runs_on in job_text(src, j) for j in ("supersede", "scope", "gate")),
          "L7 supersede, scope and gate keep their hosted runs-on")
    for j in ("supersede", "scope", "gate"):
        check("github.event.pull_request.head.repo.full_name != github.repository" in job_key(job_text(src, j), "if"),
              f"L8 the hosted {j} runs for a fork head on GitHub")
    check(job_key(review, "if").startswith("!cancelled() && github.event.pull_request.draft != true "
                                           "&& github.event.pull_request.head.repo.full_name == github.repository "),
          "L9 the codex job's if: never a draft, never a fork head, never in a cancelled run")
    ctx = context("labeled", False, ("code-review", "task:ready", "agent:opencode"), "agent:opencode", GITEA)
    ran = simulate(ev, jobs_of(src), ctx)
    check(ran["review"] and ran["review-opencode"], "L10 agent:opencode on Gitea still runs review-opencode")

    # F
    for j, s in FOLDED:
        hosted, folded = step_text(job_text(src, j), s), step_text(review, s)
        check(hosted is not None and folded is not None and run_body(hosted) is not None
              and run_body(hosted) == run_body(folded), f"F1 the folded `{s}` run body is the {j} job's, byte for byte")
        check(folded is not None and "        working-directory: ${{ steps.clock.outputs.dir }}\n" in folded
              and "env.FORGE == 'github'" in (step_if(folded) or ""),
              f"F2 the folded `{s}` runs on GitHub alone, in the root-only directory")
    order = [review.find("\n      - name: " + s + "\n") for s in
             ("Start the job's clock and a root-only directory for the API steps", SUPERSEDE_STEP, CODE_STEP,
              SCOPE_STEP, GUARD_STEP, "Review the head with codex as uid 1000", "Remove the credential header and the review files",
              GATE_STEP, HANDOFF_STEP, "Remove the API steps' directory")]
    check(-1 not in order and order == sorted(order),
          f"F3 the step order: clock, supersede, code, scope, guard, codex, cleanup, gate, handoff, API cleanup ({order})")
    perms = re.search(r"\n    permissions:\n((?:      [^\n]*\n)+)", review)
    perms = dict(re.findall(r"^      ([a-z-]+): ([a-z]+)$", perms.group(1), re.M)) if perms else {}
    check(perms == {"contents": "read", "actions": "write", "pull-requests": "read"},
          f"F4 the codex job's permissions are the hosted gate's ({perms})")
    for s, want in ((SUPERSEDE_STEP, "continue-on-error: true"), (SCOPE_STEP, "continue-on-error: true")):
        check(want in step_text(review, s), f"F5 the folded `{s}` keeps {want}")
    check("continue-on-error" not in step_text(review, CODE_STEP), "F5 the folded code step fails the job, as it failed the scope job")
    gs = step_text(review, GATE_STEP)
    check("SCOPE_RESULT: ${{ steps.code.conclusion }}" in gs and "REVIEW_RESULT: ${{ steps.guard.conclusion }}" in gs
          and "HEAD_REF: ${{ github.event.pull_request.head.ref }}" in gs and step_if(gs) == "env.FORGE == 'github'",
          "F6 the folded gate reads this job's steps for the hosted gate's needs, and runs only after them all succeeded")
    check(step_if(step_text(review, HANDOFF_STEP)) == "success() && env.FORGE == 'github'",
          "F7 the folded handoff runs only after a passing gate step")
    guard = step_text(review, GUARD_STEP)
    gif = step_if(guard)
    check("CODE: ${{ steps.code.outputs.code || needs.scope.outputs.code }}" in guard
          and "JOB_START: ${{ steps.clock.outputs.start }}" in guard, "F8 the guard reads the code step, else the scope job")

    def guard_runs(ctx):
        c = copy.deepcopy(ctx)
        outs = c["needs"]["scope"]["outputs"]
        c["steps"] = {"code": {"outputs": dict(outs)}, "scope": {"outputs": dict(outs)}}
        c["needs"] = {"scope": {"outputs": {}}}
        c["env"] = {"FORGE": "github"}
        return ev["truthy"](ev["evaluate"](gif, c)[0])

    ready = ("code-review", "task:ready")

    def gctx(action, labels, label=None, **kw):
        return context(action, False, labels, label, **kw)

    for want, what, ctx in (
            (True, "a labelled code row PR", gctx("synchronize", ready)),
            (True, "a labeled code-review event", gctx("labeled", ready, "code-review")),
            (True, "a trusted non-code PR without labels", gctx("opened", (), code="false")),
            (False, "an unrelated label", gctx("labeled", ready + ("dept:software",), "dept:software")),
            (False, "a hold label", gctx("labeled", ready + ("needs-owner",), "needs-owner")),
            (False, "no labels", gctx("synchronize", ())),
            (False, "task:in-progress", gctx("synchronize", ready + ("task:in-progress",))),
            (False, "scope skip=true", gctx("synchronize", ready, skip="true")),
            (False, "a code PR off a row branch", gctx("synchronize", ready, row="false")),
            (False, "an untrusted non-code PR without labels", gctx("opened", (), code="false", trusted="false")),
            (False, "a closed PR", gctx("synchronize", ready, state="closed"))):
        check(guard_runs(ctx) == want, f"F9 the guard's if: {what} {'reviews' if want else 'requests no review'}")
    c = gctx("synchronize", ready, skip="true")
    c["steps"] = {"code": {"outputs": {"code": "true", "row": "true", "trusted": "true"}}, "scope": {"outputs": {}}}
    c["env"] = {"FORGE": "gitea"}
    check(ev["truthy"](ev["evaluate"](gif, c)[0]) is False, "F10 on Gitea the guard's if reads the scope job's skip")
    lib = guard.split("cat > \"$WORK/lib.sh\" <<'LIB'", 1)[-1]
    check("JOB_BUDGET=$(( 75 * 60 ))\n" in lib and '[ "${FORGE:-}" != github ] || JOB_BUDGET=$(( JOB_BUDGET - 540 ))' in lib,
          "F11 on GitHub the review's budget leaves 540 s for the gate steps (3 + 6 minutes)")
    check(int(re.search(r"timeout-minutes: (\d+)", step_text(review, GATE_STEP)).group(1))
          + int(re.search(r"timeout-minutes: (\d+)", step_text(review, HANDOFF_STEP)).group(1)) == 9,
          "F12 the gate steps' timeouts are the 540 s the budget keeps")
    check('if [[ ${JOB_START:-} =~ ^[0-9]+$ ]]; then echo "$JOB_START" > "$WORK/job-start"; fi' in guard,
          "F13 the guard's clock is the job's start on GitHub")
    clock = step_text(review, "Start the job's clock and a root-only directory for the API steps")
    check('echo "start=$(date +%s)"' in clock and "chmod 0700" in clock and "mktemp -d /tmp/code-review-api." in clock,
          "F14 the clock step's start and its 0700 directory")
    rm = step_text(review, "Remove the API steps' directory")
    check(step_if(rm) == "always() && steps.clock.outputs.dir != ''" and "/tmp/code-review-api.*) rm -rf" in rm,
          "F15 the API directory is removed whatever the job's end")
    for v in ("REPO_API", "PR_NUM", "EVENT_SHA", "BASE_REF", "FORGE", "REVIEWER", "NON_CODE_PATHS"):
        check(re.search(r"\n(  |      )" + v + r": ", "\n" + src.split("\njobs:\n")[0] + "\n" + review.split("\n    steps:\n")[0]) is not None,
              f"F16 {v} is set for the folded steps")

    # G
    grp = job_key(review, "concurrency") or ""
    gm = re.search(r"\n    concurrency:\n      group: >-\n((?:        [^\n]*\n)+)", review)
    gexpr = " ".join(l.strip() for l in gm.group(1).splitlines()) if gm else ""
    sha = "a" * 40
    for want, ctx in ((f"code-review-7-{sha}", context("opened", False, ())),
                      (f"code-review-7-{sha}", context("synchronize", False, ready)),
                      (f"code-review-7-{sha}", context("labeled", False, ready, "code-review")),
                      (f"code-review-7-{sha}", context("labeled", False, ready, "agent:opencode")),
                      (f"code-review-gate-codex-7-{sha}", context("labeled", False, ready + ("dept:software",), "dept:software")),
                      (f"code-review-gate-codex-7-{sha}", context("labeled", False, ready + ("needs-owner",), "needs-owner")),
                      (f"code-review-7-{sha}", context("labeled", False, ready + ("dept:software",), "dept:software", GITEA)),
                      # v5.15.2 (go-xkms PR #2518): a removal other than needs-owner gates only, in the gate group;
                      # the needs-owner removal starts a review in the review's group.
                      (f"code-review-gate-codex-7-{sha}", context("unlabeled", False, ready, "dept:software")),
                      (f"code-review-gate-codex-7-{sha}", context("unlabeled", False, ready, "owner-resume")),
                      (f"code-review-gate-codex-7-{sha}", context("unlabeled", False, ("task:ready",), "code-review")),
                      (f"code-review-7-{sha}", context("unlabeled", False, ready, "needs-owner")),
                      (f"code-review-7-{sha}", context("unlabeled", False, ready, "dept:software", GITEA))):
        g = ev["evaluate"](gexpr, ctx)[0] if gexpr else None
        a = ctx["github"]["event"]
        check(g == want, f"G1 {a['action']} {a.get('label', {}).get('name', '')} on {ctx['github']['server_url'].split('//')[1]}: group {g!r}")
    check("cancel-in-progress: false" in review.split("\n    permissions:")[0], "G2 the codex job never cancels in progress")
    check(grp is not None and "code-review-gate-{0}-{1}" in gate, "G3 the hosted gate keeps its own group")

    # T. The gate step's twin read, run by jq.
    m = re.search(r"jq -e '\n(\s*def step\(\$n\).*?)' >/dev/null", step_text(review, GATE_STEP), re.S)
    twin = m.group(1) if m else ""
    check(bool(twin), "T0 the twin read's jq is found")
    if twin:
        for want, what, jobs in (
                (True, "a Codex review job in progress (Gitea name)", [{"name": "Codex review", "status": "in_progress"}]),
                (True, "a codex job queued", [codex_job("queued")]),
                (True, "a codex job waiting on its group", [codex_job("waiting")]),
                (True, "a codex job pending", [codex_job("pending")]),
                (True, "a codex job in its guard", [codex_job("in_progress", guard=("in_progress", None))]),
                (True, "a codex job reviewing (guard passed)", [codex_job("in_progress", guard=("completed", "success"),
                                                                         gate=("pending", None))]),
                (True, "a codex job before its first step", [codex_job("in_progress")]),
                (False, "a codex job whose guard was skipped", [codex_job("in_progress", guard=("completed", "skipped"),
                                                                         gate=("pending", None))]),
                (False, "a codex job at its gate step", [codex_job("in_progress", guard=("completed", "success"),
                                                                  gate=("in_progress", None))]),
                (False, "a codex job completed", [codex_job("completed", conclusion="success")]),
                (False, "a hosted gate in progress (its name alone)", [hosted_gate("in_progress")]),
                (False, "no jobs", [])):
            rc, _ = jq(twin, {"jobs": jobs}, "-e")
            check((rc == 0) == want, f"T1 {what}: {'a twin' if want else 'no twin'} (rc {rc})")

    # H. The handoff's selectors, run by jq.
    hs = step_text(review, HANDOFF_STEP)
    m = re.search(r"gate=\$\(jq -r '(\[\.jobs\[\]\?.*?)' <<<\"\$jobs\"\)", hs, re.S)
    sel = m.group(1) if m else ""
    m = re.search(r"# v5\.13\.0: a codex job before its gate step reads it itself\.\n\s*jq -e '(.*?)' >/dev/null", hs, re.S)
    running = m.group(1) if m else ""
    check(bool(sel) and bool(running), "H0 the handoff's selectors are found")
    if sel:
        for want, what, jobs in (
                ("900", "a codex job whose gate step failed", [codex_job("completed", ("completed", "success"),
                                                                        ("completed", "failure"), "failure")]),
                ("", "a codex job whose review failed (its gate step skipped)",
                 [codex_job("completed", ("completed", "success"), ("completed", "skipped"), "failure")]),
                ("", "a codex job cancelled in its review", [codex_job("completed", ("completed", "success"), None, "cancelled")]),
                ("800", "a hosted gate that failed", [hosted_gate("completed", "failure")]),
                ("800", "a hosted gate cancelled", [hosted_gate("completed", "cancelled")]),
                ("", "a codex job that passed", [codex_job("completed", ("completed", "success"), ("completed", "success"), "success")])):
            rc, out = jq(sel, {"jobs": jobs}, "-r")
            check(rc == 0 and out == want, f"H1 {what}: re-run {want or 'nothing'} (got {out!r})")
    if running:
        for want, what, jobs in (
                (False, "a codex job before its gate step", [codex_job("in_progress", ("completed", "success"), ("pending", None))]),
                (True, "a codex job at its gate step", [codex_job("in_progress", ("completed", "success"), ("in_progress", None))]),
                (True, "a hosted gate running", [hosted_gate("in_progress")])):
            rc, _ = jq(running, {"jobs": jobs}, "-e")
            check((rc == 0) == want, f"H2 {what}: {'polled' if want else 'left to its own gate'} (rc {rc})")

    # N
    old = src.replace("\n      && 'Code Review (codex)' || 'Codex review' }}", "\n      && 'Codex review' || 'Codex review' }}", 1)
    bad, _ = layout_problems(ev, old)
    check(bool(bad), "N1 a codex job that never carries the required name fails L")
    old = src.replace("      && github.event.pull_request.head.repo.full_name == github.repository\n      && 'Code Review (codex)'",
                      "      && 'Code Review (codex)'", 1)
    old = old.replace("      !cancelled()\n      && github.event.pull_request.draft != true\n"
                      "      && github.event.pull_request.head.repo.full_name == github.repository\n",
                      "      !cancelled()\n      && github.event.pull_request.draft != true\n", 1)
    bad, _ = layout_problems(ev, old)
    check(any("fork head ran the codex job" in b for b in bad), "N2 a codex job that admits a fork head fails L")

    print(f"{'ALL PASS' if not FAILS else f'{len(FAILS)} FAILED'} (code-review v5.13.0)")
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
