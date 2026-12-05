"""code-review-v5142-tests.py -- the regression tests for code-review.yml
v5.14.2: every reader of review attempts knows the
folded job, and the merge queue job reads re-reviews and carried approvals as
the gates do.

  V. Version: line 1 is v5.14.2 or later, with its changelog entry.
  E. Evaluator: the v5.12.13 tests' evaluator knows failure() and checks
     that every status function the template uses is one it knows.
  J. The attempt reader (CODEX_ATTEMPT_JQ) on fixtures with the folded job
     `Code Review (codex)`: queued or reviewing is live; a gate step that
     started is done; a skipped guard is no attempt; a review step that
     failed or was cancelled, or a job that ended before its gate step, is
     failed (v5.14.3: a job cancelled before its guard started too); the hosted gate of the same name is no attempt; step times with
     an offset compare by instant.
  A. Placement: the attempt and lineage readers are byte for byte the same in
     the hosted gate, the folded gate step and the queue job; both gates read
     them on an approval; both handoffs read a live review by both job names;
     the guard reads an approval's reuse before it skips or carries.
  Q. The queue job (P1-b): a pending re-review of the head, a re-review that
     failed or was cancelled after the approval, and a carried approval whose
     source is under re-review, failed one, or lost its approval each fail;
     a failed attempt before the approval, another PR's run and the hosted
     gate's job do not.
  G. The hosted gate, run whole: an approval after which a re-review failed
     fails; a clean approval passes.
  R. The guard's reuse check: a failed re-review after the approval, or one of
     a carried approval's source, voids it; one before it does not.

Each P1 case fails on v5.14.1 and passes on v5.14.2:
  python3 -I code-review-v5142-tests.py <(git show main:software/templates/github-actions/code-review.yml)
Nothing reaches the network.

Run: python3 -I code-review-v5142-tests.py [workflow]
"""
import importlib.util
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
WORKFLOW = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else HERE.parent / "code-review.yml"
SRC = WORKFLOW.read_text()
TOKEN = "<fake-token-0123456789>"
REVIEWER = "codex-bot"
FOLDED = "Code Review (codex)"
GUARD = "Check the container, the request, the head and any standing verdict"
GATE = "Require a Codex approval of the head, or a no-review change"
FAILS = 0


def check(ok, what, detail=""):
    global FAILS
    print(f"{'ok  ' if ok else 'FAIL'} {what}")
    if not ok:
        FAILS += 1
        if detail:
            print("    " + str(detail).replace("\n", "\n    ")[-1500:])


def jobs_of(src):
    body = src.split("\njobs:\n", 1)[1]
    parts = re.split(r"\n  ([a-z][a-z-]*):\n", "\n" + body)
    return {parts[i]: parts[i + 1] for i in range(1, len(parts), 2)}


def step_script(job_text, name):
    """The run: body of the step `name` in a job, dedented; None if absent."""
    head = f"      - name: {name}\n"
    if job_text.count(head) != 1:
        return None
    rest = job_text.split(head, 1)[1]
    m = re.search(r"\n        run: \|\n", "\n" + rest)
    if m is None:
        return None
    lines = []
    for line in ("\n" + rest)[m.end():].split("\n"):
        if line.strip() and not line.startswith("          "):
            break
        lines.append(line[10:])
    return "\n".join(lines) + "\n"


m = re.search(r"\n  CODEX_ATTEMPT_JQ: \|\n((?:    [^\n]*\n|\n)+?)(?=  \S|\S)", SRC)
ATTEMPT_JQ = "".join(l[4:] + "\n" for l in m.group(1).split("\n")) if m else ""
JOBS = jobs_of(SRC)
H, S1, S2, QS = "a" * 40, "1" * 40, "2" * 40, "c" * 40


# --- fixtures -------------------------------------------------------------

def step(name, number, status="completed", conclusion="success", at="2026-12-01T02:00:00Z"):
    return {"name": name, "number": number, "status": status, "conclusion": conclusion, "started_at": at}


def folded(stage, at="2026-12-01T02:00:00Z", labels=("self-hosted", "codex")):
    """The folded codex job at a stage of its review."""
    s = {
        "queued": ("queued", None, []),
        "guard": ("in_progress", None, [step("Set up job", 1, at=at), step(GUARD, 2, "in_progress", None, at)]),
        "review": ("in_progress", None, [step("Set up job", 1, at=at), step(GUARD, 2, at=at),
                                         step("Review the head with codex", 3, "in_progress", None, at)]),
        "review-failed-running": ("in_progress", None, [step("Set up job", 1, at=at), step(GUARD, 2, at=at),
                                                        step("Review the head with codex", 3, conclusion="failure", at=at),
                                                        step("Post the job summary", 5, "in_progress", None, at)]),
        "gate": ("in_progress", None, [step(GUARD, 2, at=at), step("Review the head with codex", 3, at=at),
                                       step(GATE, 4, "in_progress", None, at)]),
        "done": ("completed", "success", [step(GUARD, 2, at=at), step("Review the head with codex", 3, at=at),
                                          step(GATE, 4, at=at)]),
        "gate-red": ("completed", "failure", [step(GUARD, 2, at=at), step("Review the head with codex", 3, at=at),
                                              step(GATE, 4, conclusion="failure", at=at)]),
        "skipped": ("completed", "success", [step(GUARD, 2, conclusion="skipped", at=at),
                                             step(GATE, 4, conclusion="skipped", at=at)]),
        "failed": ("completed", "failure", [step(GUARD, 2, at=at),
                                            step("Review the head with codex", 3, conclusion="failure", at=at),
                                            step(GATE, 4, conclusion="skipped", at=at)]),
        "cancelled": ("completed", "cancelled", [step(GUARD, 2, at=at),
                                                 step("Review the head with codex", 3, conclusion="cancelled", at=at),
                                                 step(GATE, 4, conclusion="cancelled", at=at)]),
        "cancelled-queued": ("completed", "cancelled", []),
    }[stage]
    return {"id": 501, "name": FOLDED, "labels": list(labels), "status": s[0], "conclusion": s[1],
            "started_at": at, "steps": s[2]}


def hosted_gate(conclusion="failure", at="2026-12-01T02:00:00Z"):
    return {"id": 502, "name": FOLDED, "labels": ["ubuntu-latest"], "status": "completed",
            "conclusion": conclusion, "started_at": at,
            "steps": [step(GATE, 2, conclusion=conclusion, at=at)]}


def body(*jobs):
    return {"total_count": len(jobs), "jobs": list(jobs)}


def jq_attempts(jobs_body, since=""):
    if not ATTEMPT_JQ:
        return "no CODEX_ATTEMPT_JQ"
    p = subprocess.run(["jq", "-r", "--arg", "since", since,
                        ATTEMPT_JQ + ' cr_attempts(if $since == "" then null else $since end)'],
                       input=json.dumps(jobs_body), capture_output=True, text=True)
    return p.stdout.strip() if p.returncode == 0 else f"error: {p.stderr.strip()}"


# --- J --------------------------------------------------------------------

def section_j():
    check(bool(ATTEMPT_JQ), "J0 the workflow env has CODEX_ATTEMPT_JQ")
    cases = [
        ("J1 the folded job queued is a live review", body(folded("queued")), "", "live"),
        ("J2 its guard running is a live review", body(folded("guard")), "", "live"),
        ("J3 its review step running is a live review", body(folded("review")), "", "live"),
        ("J4 a review step that failed while the job still runs is failed",
         body(folded("review-failed-running")), "", "failed"),
        ("J5 its gate step started: the review is done, no attempt in flight", body(folded("gate")), "", "none"),
        ("J6 a completed job with a green gate step: none", body(folded("done")), "", "none"),
        ("J7 a red gate step (the gate, not the review): none", body(folded("gate-red")), "", "none"),
        ("J8 a skipped guard (no review asked): none", body(folded("skipped")), "", "none"),
        ("J9 a review step that failed: failed", body(folded("failed")), "", "failed"),
        ("J10 a review step that was cancelled: failed", body(folded("cancelled")), "", "failed"),
        # v5.14.3: a requested review cancelled before its guard
        # started is a failed attempt (fail closed), dated by the job.
        ("J11 a job cancelled before it started (no guard): failed", body(folded("cancelled-queued")), "", "failed"),
        ("J11b ... cancelled after an approval posted before it: failed",
         body(folded("cancelled-queued", at="2026-12-01T02:00:00Z")), "2026-12-01T01:00:00Z", "failed"),
        ("J11c ... with an approval posted after it: no longer counts",
         body(folded("cancelled-queued", at="2026-12-01T02:00:00Z")), "2026-12-01T03:00:00Z", "none"),
        ("J12 the hosted gate of the same name, red, no codex label: none", body(hosted_gate()), "", "none"),
        ("J13 the folded job without the codex label is the hosted gate: none",
         body(folded("queued", labels=("ubuntu-latest",))), "", "none"),
        ("J14 a failed review after the approval (offset time) voids it",
         body(folded("failed", at="2026-12-01T03:00:00+01:00")), "2026-12-01T01:00:00Z", "failed"),
        ("J15 a failed review before the approval (offset time) does not",
         body(folded("failed", at="2026-12-01T01:30:00+01:00")), "2026-12-01T01:00:00Z", "none"),
        ("J16 the Gitea job name still reads: Codex review in progress is live",
         body({"name": "Codex review", "status": "in_progress", "started_at": "2026-12-01T02:00:00Z"}), "", "live"),
        ("J17 Codex review failed after the approval: failed",
         body({"name": "Codex review", "status": "completed", "conclusion": "failure",
               "started_at": "2026-12-01T02:00:00Z"}), "2026-12-01T01:00:00Z", "failed"),
    ]
    for label, b, since, want in cases:
        got = jq_attempts(b, since)
        check(got == want, f"{label} (got {got})")
    got = jq_attempts({"message": "x"})
    check(got.startswith("error"), f"J18 a jobs body with no jobs list is an error, never none (got {got})")


# --- A --------------------------------------------------------------------

READERS = re.compile(r"\n( *)# v5\.14\.2 \(P1-a and P1-b\): THE ATTEMPT AND LINEAGE READERS,.*?\n\1lineage\(\) \{.*?\n\1\}\n", re.S)


def readers(text):
    m = READERS.search("\n" + (text or ""))
    return None if m is None else re.sub(r"(?m)^" + m.group(1), "", m.group(0))


def section_a():
    gate = JOBS.get("gate", "")
    codex = JOBS.get("review", "")
    queue = JOBS.get("queue", "")
    hosted = step_script(gate, GATE)
    fold = step_script(codex, GATE)
    q = step_script(queue, "Require an allowlisted approval of the queued PR's head")
    r = [readers(t) for t in (hosted, fold, q)]
    check(all(r) and r[0] == r[1] == r[2],
          "A1 the attempt and lineage readers are the same in the hosted gate, the folded gate step and the queue job",
          [x is not None for x in r])
    arm = 'lineage "$PR_NUM" "$BASE_REF" "$reviews" "$EVENT_SHA" "$latest"'
    for name, t in (("hosted gate", hosted), ("folded gate step", fold)):
        t = t or ""
        a = re.search(r'\n *APPROVED\)\n(.*?)echo "\$(?:REVIEWER|who) approved \$EVENT_SHA\." ;;\n', t, re.S)
        ok = a is not None and 'attempts "$PR_NUM" "$BASE_REF" "$EVENT_SHA"' in a.group(1) and arm in a.group(1)
        check(ok, f"A2 the {name} reads the attempts and the lineage on an approval")
    hand = "Re-run a newer twin's failed gate on this head"
    for name, t in (("hosted", step_script(gate, hand)), ("folded", step_script(codex, hand))):
        t = t or ""
        check("cr_live" in t and '.name == "Codex review" and (.status' not in t,
              f"A3 the {name} handoff reads a live review by both job names (cr_live)")
    check(re.search(r"\n    permissions:\n(?:      [^\n]*\n)*?      actions: read\n", queue) is not None,
          "A4 the queue job may read the runs (actions: read)")
    check(re.search(r"\n    runs-on: ubuntu-latest\n", queue) is not None, "A5 the queue job stays on a hosted runner")
    g = step_script(codex, GUARD) or ""
    check('why=$(reusable "$EVENT_SHA" "$appr")' in g, "A6 the guard reads reuse before skip=reviewed")
    check("why=$(reusable \"$(jq -r '.commit_id' <<<\"$prev\")\" \"$prev\")" in g,
          "A7 the guard reads reuse before it carries an approval")


# --- Q --------------------------------------------------------------------

FAKE_CURL = r'''#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
out = a[a.index("-o") + 1]
url = a[-1]
auth = [a[i + 1] for i, x in enumerate(a) if x == "-H" and a[i + 1].startswith("Authorization:")]
if auth != ["Authorization: token " + os.environ["FAKE_TOKEN"]]:
    sys.exit(22)
path = url.split("/repos/o/r", 1)[1]
with open(os.environ["LOG"], "a") as log:
    log.write(path + "\n")
code, body = json.load(open(os.environ["TABLE"])).get(path, [404, {"message": "no " + path}])
open(out, "w").write(json.dumps(body))
sys.stdout.write(str(code))
'''


def rv(i, state, sha=H, body_="LGTM", at=None, user=REVIEWER):
    return {"id": i, "state": state, "user": {"login": user}, "commit_id": sha, "body": body_,
            "submitted_at": at or f"2026-12-01T01:00:{i:02d}Z"}


def carried_body(src):
    return f"LGTM (carried)\n<!-- codex-review:verdict APPROVED head={H} carried={src} -->"


def title(sha, pr=7, base="main"):
    return f"Code Review: PR #{pr} into {base} at {sha}"


def q_table(reviews, runs=None):
    """runs: {sha: [(run id, title, jobs body)]}."""
    # v5.16.0: the queue job reads the PR's author (approval_of), so the PR names one.
    t = {"/pulls/7": [200, {"state": "open", "draft": False, "base": {"ref": "main"}, "head": {"sha": H},
                            "labels": [{"name": "task:ready"}], "user": {"login": "lane-author"}}],
         "/actions/runs/99": [200, {"workflow_id": 5}]}
    pages = [reviews[i:i + 100] for i in range(0, len(reviews), 100)] + [[]]
    for i, page in enumerate(pages, 1):
        t[f"/pulls/7/reviews?per_page=100&page={i}"] = [200, page]
    runs = runs or {}
    for sha in {H, S1, S2} | set(runs):
        listed = runs.get(sha, [])
        t[f"/actions/workflows/5/runs?head_sha={sha}&per_page=100"] = [200, {
            "total_count": len(listed), "workflow_runs": [{"id": i, "display_title": tt} for i, tt, _ in listed]}]
        for i, _, jb in listed:
            t[f"/actions/runs/{i}/jobs?per_page=100"] = [200, jb]
    return t


def q_run(table):
    queue = JOBS.get("queue", "")
    script = step_script(queue, "Require an allowlisted approval of the queued PR's head")
    if script is None:
        return 99, "no queue step"
    with tempfile.TemporaryDirectory() as d:
        d = pathlib.Path(d)
        (d / "bin").mkdir()
        (d / "table.json").write_text(json.dumps(table))
        curl = d / "bin" / "curl"
        curl.write_text(FAKE_CURL)
        curl.chmod(0o755)
        (d / "step.sh").write_text(script)
        env = {"PATH": f"{d / 'bin'}:{os.environ.get('PATH', '/usr/bin:/bin')}", "TABLE": str(d / "table.json"),
               "LOG": str(d / "log"), "GH_API_TOKEN": TOKEN, "REVIEWER": REVIEWER,
               "REPO_API": "https://api.github.com/repos/o/r",
               "QUEUE_REF": f"refs/heads/gh-readonly-queue/main/pr-7-{QS}", "QUEUE_BASE": "refs/heads/main",
               "QUEUE_SHA": QS, "FAKE_TOKEN": TOKEN, "GITHUB_RUN_ID": "99", "CODEX_ATTEMPT_JQ": ATTEMPT_JQ}
        p = subprocess.run(["bash", "--noprofile", "--norc", "-e", str(d / "step.sh")], cwd=d, env=env,
                           capture_output=True, text=True, timeout=60)
        return p.returncode, p.stdout + p.stderr


def section_q():
    def case(label, table, want_pass, want=()):
        rc, out = q_run(table)
        ok = (rc == 0) == want_pass and all(w in out for w in want) and TOKEN not in out
        check(ok, label, f"rc {rc}\n{out}")

    A = [rv(1, "APPROVED")]
    after, before = "2026-12-01T02:00:00Z", "2026-12-01T00:30:00Z"
    case("Q1 an approved head, no other run: pass", q_table(A), True, [f"{REVIEWER} approved {H}"])
    case("Q2 P1-b a pending re-review of the head (folded job reviewing in another run): fail",
         q_table(A, {H: [(41, title(H), body(folded("review", after)))]}), False, ["run 41"])
    case("Q3 P1-b a queued re-review of the head (folded job queued): fail",
         q_table(A, {H: [(41, title(H), body(folded("queued", after)))]}), False, ["run 41"])
    case("Q4 P1-b a re-review that failed after the approval: fail",
         q_table(A, {H: [(42, title(H), body(folded("failed", after)))]}), False, ["run 42", "failed or was cancelled"])
    case("Q5 P1-b a re-review cancelled after the approval: fail",
         q_table(A, {H: [(43, title(H), body(folded("cancelled", "2026-12-01T03:00:00+01:00")))]}), False, ["run 43"])
    case("Q6 a review that failed before the approval: pass",
         q_table(A, {H: [(44, title(H), body(folded("failed", before)))]}), True)
    case("Q7 a red hosted gate job (no review) after the approval: pass",
         q_table(A, {H: [(45, title(H), body(hosted_gate(at=after)))]}), True)
    case("Q8 another PR's run on the same head: pass",
         q_table(A, {H: [(46, title(H, pr=8), body(folded("failed", after)))]}), True)
    case("Q9 a completed re-review whose gate step ran: pass",
         q_table(A, {H: [(47, title(H), body(folded("done", after)))]}), True)
    carried = [rv(1, "APPROVED", sha=S1), rv(2, "APPROVED", body_=carried_body(S1))]
    case("Q10 a carried approval whose source stands clean: pass", q_table(carried), True)
    case("Q11 P1-b a carried approval whose source had a failed re-review since its approval: fail",
         q_table(carried, {S1: [(48, title(S1), body(folded("failed", after)))]}), False, [S1, "run 48"])
    case("Q12 P1-b a carried approval whose source is under re-review: fail",
         q_table(carried, {S1: [(49, title(S1), body(folded("review", after)))]}), False, [S1, "run 49"])
    case("Q13 P1-b a carried approval whose source now has changes requested: fail",
         q_table(carried + [rv(3, "CHANGES_REQUESTED", sha=S1, at="2026-12-01T01:30:00Z")]), False, [S1])
    chain = [rv(1, "APPROVED", sha=S2), rv(2, "APPROVED", sha=S1, body_=carried_body(S2)),
             rv(3, "APPROVED", body_=carried_body(S1))]
    case("Q14 P1-b a carry of a carry, whose first source had a failed re-review: fail",
         q_table(chain, {S2: [(50, title(S2), body(folded("failed", after)))]}), False, [S2, "run 50"])
    t = q_table(A)
    t[f"/actions/workflows/5/runs?head_sha={H}&per_page=100"] = [200, {"total_count": 150, "workflow_runs": []}]
    case("Q15 more runs on the head than one page: fail closed", t, False)
    t = q_table(A, {H: [(51, title(H), body(folded("failed", after)))]})
    t["/actions/runs/51/jobs?per_page=100"] = [500, {}]
    case("Q16 a run's jobs unread: fail closed", t, False, ["HTTP 500"])
    t = q_table(A)
    del t["/actions/runs/99"]
    case("Q17 this run's workflow unread: fail closed", t, False)


# --- G --------------------------------------------------------------------

def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), HERE / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def section_g():
    v = load("code-review-v5127-tests")
    script = v.run_script(v.step(JOBS.get("gate", ""), v.STEP1))
    after = "2026-12-01T02:00:00Z"

    def runs_route(listed):
        return [f"GET /actions/workflows/5/runs?head_sha={v.HEAD}&per_page=100", 200,
                json.dumps({"total_count": len(listed), "workflow_runs": [{"id": i, "display_title": v.TITLE} for i in listed]})]

    base = v.gate_routes("APPROVED", "77")
    rc, out, _ = v.run(script, [runs_route([])] + base)
    check(rc == 0, f"G1 the hosted gate passes a clean approval (rc {rc})", out)
    jobs = ["GET /actions/runs/61/jobs?*", 200, json.dumps(body(folded("failed", after)))]
    rc, out, _ = v.run(script, [runs_route([61]), jobs] + base)
    check(rc != 0 and "run 61" in out and "not reused" in out,
          f"G2 P1-a the hosted gate fails an approval after which a folded re-review failed (rc {rc})", out)
    jobs = ["GET /actions/runs/62/jobs?*", 200, json.dumps(body(hosted_gate(at=after)))]
    rc, out, _ = v.run(script, [runs_route([62]), jobs] + base)
    check(rc == 0, f"G3 a red hosted gate job in another run is no attempt (rc {rc})", out)


# --- R --------------------------------------------------------------------

def section_r():
    g = step_script(JOBS.get("review", ""), GUARD) or ""
    m = re.search(r"\nreusable\(\) \{.*?\n\}\n", "\n" + g, re.S)
    check(m is not None, "R0 the guard defines reusable()")
    if m is None:
        return
    fn = m.group(0)
    after = "2026-12-01T02:00:00Z"

    def run(reviews, runs, head, approval):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            routes = {}
            for sha, listed in runs.items():
                routes[f"/actions/workflows/5/runs?head_sha={sha}&per_page=100"] = {
                    "total_count": len(listed), "workflow_runs": [{"id": i, "display_title": title(sha)} for i, _ in listed]}
                for i, jb in listed:
                    routes[f"/actions/runs/{i}/jobs?per_page=100"] = jb
            for sha in (H, S1, S2):
                routes.setdefault(f"/actions/workflows/5/runs?head_sha={sha}&per_page=100",
                                  {"total_count": 0, "workflow_runs": []})
            (d / "routes.json").write_text(json.dumps(routes))
            (d / "reviews.json").write_text(json.dumps(reviews))
            pre = ('set -euo pipefail\n'
                   'die() { echo "DIE $*" >&2; exit 7; }\n'
                   'api_all() { cat "$WORK/reviews.json"; }\n'
                   'gha() { jq -ce --arg p "$1" \'.[$p] // error("no route " + $p)\' "$WORK/routes.json"; }\n'
                   'wf=5\n')
            env = dict(os.environ, WORK=str(d), FORGE="github", PR_NUM="7", BASE_REF="main", REVIEWER=REVIEWER,
                       GITHUB_RUN_ID="99", ACTIONS_TOKEN="x", CODEX_ATTEMPT_JQ=ATTEMPT_JQ, HEAD=head, APPR=json.dumps(approval))
            p = subprocess.run(["bash", "-c", pre + fn + 'reusable "$HEAD" "$APPR"'], env=env,
                               capture_output=True, text=True, timeout=60)
            return p.returncode, p.stdout.strip(), p.stderr

    A = rv(1, "APPROVED")
    rc, out, err = run([A], {}, H, A)
    check(rc == 0 and out == "ok", f"R1 a clean approval is reusable ({rc}, {out!r})", err)
    rc, out, err = run([A], {H: [(71, body(folded("failed", after)))]}, H, A)
    check(rc == 0 and "run 71" in out and out != "ok", f"R2 P1-a a folded re-review failed after it: not reusable ({out!r})", err)
    rc, out, err = run([A], {H: [(72, body(folded("failed", "2026-12-01T00:30:00Z")))]}, H, A)
    check(rc == 0 and out == "ok", f"R3 a review failed before it: reusable ({out!r})", err)
    carried = [rv(1, "APPROVED", sha=S1), rv(2, "APPROVED", body_=carried_body(S1))]
    rc, out, err = run(carried, {S1: [(73, body(folded("cancelled", after)))]}, H, carried[1])
    check(rc == 0 and S1 in out and out != "ok", f"R4 P1-b a carried approval whose source's re-review was cancelled: not reusable ({out!r})", err)
    rc, out, err = run(carried, {}, H, carried[1])
    check(rc == 0 and out == "ok", f"R5 a carried approval whose source stands: reusable ({out!r})", err)


# --- V and E --------------------------------------------------------------

def section_v():
    m = re.match(r"# code-review-template: v5\.(14\.(\d+)|(1[5-9]|[2-9]\d)\.\d+) ", SRC)
    check(m is not None and (m.group(2) is None or int(m.group(2)) >= 2), "V1 line 1 is v5.14.2 or later")
    head = SRC.split("\njobs:\n", 1)[0]
    check("\n# v5.14.2 (" in head, "V2 the header has the v5.14.2 changelog entry")
    ev = (HERE / "code-review-v51213-tests.py").read_text()
    check('if n == "failure":' in ev, "E1 the evaluator knows failure()")
    check("S1 the evaluator knows every status function the template uses" in ev,
          "E2 the evaluator's tests fail on a status function it lacks")


def main():
    for tool in ("jq", "bash"):
        if subprocess.run(["sh", "-c", f"command -v {tool}"], capture_output=True).returncode:
            print(f"FATAL: {tool} is not on PATH")
            sys.exit(9)
    section_v()
    section_j()
    section_a()
    section_q()
    section_g()
    section_r()
    print(f"{'ALL PASS' if not FAILS else f'{FAILS} FAILED'} (code-review v5.14.2)")
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
