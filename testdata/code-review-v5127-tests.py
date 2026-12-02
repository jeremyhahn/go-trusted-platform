"""code-review-v5127-tests.py -- the regression tests for code-review.yml
v5.12.7 (Codex's P1 on go-xkms #2327: v5.12.6's twin handoff left the head
red when the run that failed at once was the newer check suite).

Both gate steps are read out of the workflow file, not copied, and run under
bash and jq against a fake forge (a `curl` on PATH that answers from canned
bodies and logs every request with its method). Nothing reaches the network.

  S. THE GATE JOB: `actions: write`; the handoff step is the second step,
     runs only after a pass and only on GitHub, and its only write is
     POST /actions/jobs/<the gate's job id>/rerun.
  H. THE HANDOFF STEP: a newer run of the PR on the head (higher
     check_suite_id) whose gate ended failure or cancelled has that gate
     re-run; an older run, a green gate, another PR's run and a gate still
     running are left alone; a red gate in a run still in progress, and
     every API error, is a warning with exit 0 and no re-run.
  W. TWO SAME-HEAD RUNS, END TO END: the newer run X (its review skipped)
     fails at once on the older run Y's review in flight; Y's review
     approves; Y's gate passes and re-runs X's gate; X's re-run passes, so
     the newest suite's `Code Review (codex)` is green with no hand rerun.
     With REQUEST_CHANGES instead, Y fails and nothing is re-run.

Run: python3 -I software/templates/github-actions/testdata/code-review-v5127-tests.py [workflow]
"""
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
WORKFLOW = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else HERE.parent / "code-review.yml"
_ENV = WORKFLOW.read_text()
NON_CODE = re.search(r"\n  NON_CODE_PATHS: '([^']*)'\n", _ENV).group(1)
# v5.14.7: the paths never read as no-code, which the code step and the gates read with NON_CODE_PATHS.
REVIEWED_ENV = {k: re.search(r"\n  " + k + r": '([^']*)'\n", _ENV).group(1) for k in ("REVIEWED_PATHS", "CONFIG_ONLY_EXCLUDE")}
ROW_BRANCH = re.search(r"\n  ROW_BRANCH: '([^']*)'\n", _ENV).group(1)
TRUSTED_AUTHORS = re.search(r"\n  TRUSTED_AUTHORS: '([^']*)'\n", _ENV).group(1)
TRUSTED_PR = re.search(r"\n  TRUSTED_PR: '([^']*)'\n", _ENV).group(1)
# v5.14.2: the review attempt reader (CODEX_ATTEMPT_JQ) that the handoff, the
# gates and the queue job run; "" in a workflow before v5.14.2.
_AJ = re.search(r"\n  CODEX_ATTEMPT_JQ: \|\n((?:    [^\n]*\n|\n)+?)(?=  \S|\S)", _ENV)
ATTEMPT_JQ = "".join(l[4:] + "\n" for l in _AJ.group(1).split("\n")) if _AJ else ""
FAILS = []
HEAD = "a" * 40
BASE = "b" * 40
REVIEWER = "codex-reviewer[bot]"
API = "https://api.github.test/repos/o/r"
TITLE = f"Code Review: PR #7 into main at {HEAD}"
GATE = "Code Review (codex)"
STEP1 = "Require a Codex approval of the head, or a no-review change"
STEP2 = "Re-run a newer twin's failed gate on this head"


def fatal(msg):
    print(f"FATAL: {msg}")
    sys.exit(9)


def once(pattern, text, what):
    found = re.findall(pattern, text, re.S)
    if len(found) != 1:
        fatal(f"{what}: found {len(found)} times in {WORKFLOW.name}, want 1")
    return found[0]


def check(ok, what):
    print(("ok   " if ok else "FAIL ") + what)
    if not ok:
        FAILS.append(what)


def job(src, name):
    return once(r"\n  " + re.escape(name) + r":\n(.*?)(?=\n  [a-z][a-z0-9-]*:\n|\Z)", src, f"the job '{name}'")


def step(text, name):
    return once(r"\n      - name: " + re.escape(name) + r"\n(.*?)(?=\n      - (?:name|uses): |\Z)",
                text, f"the step '{name}'")


def run_script(text):
    body = once(r"\n        run: \|\n(.*)", "\n" + text, "a run block")
    lines = []
    for line in body.split("\n"):
        if line.strip() and not line.startswith("          "):
            break
        lines.append(line[10:])
    return "\n".join(lines) + "\n"


FAKE_CURL = r'''#!/usr/bin/env python3
import fnmatch, json, os, sys
args = sys.argv[1:]
out = fmt = None
url = None
method = "GET"
i = 0
while i < len(args):
    a = args[i]
    if a in ("-o", "-w", "-X", "-H", "--proto", "--max-time", "--retry", "--data-binary"):
        if a == "-o": out = args[i + 1]
        elif a == "-w": fmt = args[i + 1]
        elif a == "-X": method = args[i + 1]
        i += 2
        continue
    if not a.startswith("-"):
        url = a
    i += 1
base = os.environ["FAKE_BASE"]
path = url[len(base):] if url.startswith(base) else url
req = method + " " + path
with open(os.environ["FAKE_LOG"], "a") as log:
    log.write(req + "\n")
code, body = 404, '{"message":"no route"}'
for glob, c, b in json.loads(os.environ["FAKE_ROUTES"]):
    if fnmatch.fnmatchcase(req, glob):
        code, body = c, b
        break
if out:
    open(out, "w").write(body)
else:
    sys.stdout.write(body)
if fmt:
    sys.stdout.write(str(code))
'''


def gate_jobs(conclusion, status="completed", review="completed"):
    return json.dumps({"jobs": [
        {"id": 1, "name": "scope", "status": "completed", "conclusion": "success"},
        {"id": 2, "name": "Codex review", "status": review, "conclusion": None},
        {"id": 9000, "name": GATE, "status": status, "conclusion": conclusion}]})


def run(script, routes, run_id="77", review_result="skipped"):
    """Returns (exit code, output, requests)."""
    with tempfile.TemporaryDirectory() as d:
        tmp = pathlib.Path(d)
        bin_dir = tmp / "bin"
        bin_dir.mkdir()
        (bin_dir / "curl").write_text(FAKE_CURL)
        (bin_dir / "curl").chmod(0o755)
        log = tmp / "requests.log"
        log.write_text("")
        env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": str(tmp), "FAKE_LOG": str(log), "CODEX_ATTEMPT_JQ": ATTEMPT_JQ,
               "FAKE_ROUTES": json.dumps(routes), "FAKE_BASE": API,
               "FORGE": "github", "REVIEWER": REVIEWER, "REPO_API": API, "PR_NUM": "7",
               "EVENT_SHA": HEAD, "BASE_SHA": BASE, "BASE_REF": "main", "GITHUB_RUN_ID": run_id,
               "GH_API_TOKEN": "<REDACTED>",
               "NON_CODE_PATHS": NON_CODE, **REVIEWED_ENV, "ROW_BRANCH": ROW_BRANCH, "HEAD_REF": "row/1-x", "TRUSTED_AUTHORS": TRUSTED_AUTHORS, "TRUSTED_PR": TRUSTED_PR,
               "SCOPE_SKIP": "false", "SCOPE_RESULT": "success", "REVIEW_RESULT": review_result}
        out = subprocess.run(["bash", "-c", script], cwd=tmp, env=env,
                             capture_output=True, text=True, check=False, timeout=60)
        return out.returncode, out.stdout + out.stderr, log.read_text().splitlines()


def handoff_routes(runs, jobs, me_code=200, runs_code=200, jobs_code=200, rerun_code=201):
    """runs: [(id, check_suite_id, status, title)]; jobs: {id: body}. This run is 77, suite 500."""
    body = json.dumps({"workflow_runs": [
        {"id": i, "check_suite_id": s, "status": st, "display_title": t} for i, s, st, t in runs]})
    routes = [["GET /actions/runs/77", me_code, json.dumps({"workflow_id": 5, "check_suite_id": 500})]]
    routes += [[f"GET /actions/runs/{i}/jobs?*", jobs_code, b] for i, b in jobs.items()]
    routes += [["GET /actions/workflows/5/runs?*", runs_code, body],
               ["POST /actions/jobs/*/rerun", rerun_code, ""]]
    return routes


def posts(reqs):
    return [r for r in reqs if r.startswith("POST ")]


def gate_routes(verdict, run_id, twins_in_progress=(), twin_review="in_progress"):
    """Routes for the gate's first step (the v5.12.6 harness, method-aware)."""
    reviews = [] if verdict is None else [
        {"id": 1, "state": verdict, "commit_id": HEAD, "user": {"login": REVIEWER},
         "submitted_at": "2026-11-21T00:00:00Z"}]
    runs = json.dumps({"workflow_runs": [{"id": i, "display_title": TITLE} for i in twins_in_progress]})
    jobs = json.dumps({"jobs": [{"name": "Codex review", "status": twin_review}]})
    return [
        [f"GET /compare/{BASE}...{HEAD}", 200, json.dumps({"files": [{"filename": "pkg/x.go"}]})],
        [f"GET /actions/runs/{run_id}", 200, json.dumps({"workflow_id": 5})],
        ["GET /actions/workflows/5/runs?*status=queued*", 200, json.dumps({"workflow_runs": []})],
        ["GET /actions/workflows/5/runs?*status=in_progress*", 200, runs],
        # v5.14.2: the approved gate's attempt read (every status) finds no other run;
        # code-review-v5142-tests.py runs that reader.
        [f"GET /actions/workflows/5/runs?head_sha={HEAD}&per_page=100", 200, json.dumps({"total_count": 0, "workflow_runs": []})],
        ["GET /actions/runs/*/jobs?*", 200, jobs],
        ["GET /pulls/7", 200, json.dumps({"user": {"login": "o-agent[bot]"}, "head": {"sha": HEAD, "repo": {"full_name": "o/r"}}, "base": {"repo": {"full_name": "o/r"}, "ref": "main"}, "labels": [{"name": "code-review"}]})],
        ["GET /pulls/7/reviews?*page=1", 200, json.dumps(reviews)],
        ["GET /pulls/7/reviews?*", 200, "[]"],
    ]


def main():
    global NO_REVIEW, DOCS
    for tool in ("jq", "bash", "grep"):
        if shutil.which(tool) is None:
            fatal(f"{tool} is not on PATH")
    src = WORKFLOW.read_text()
    gate = job(src, "gate")
    s1 = run_script(step(gate, STEP1))
    s2_text = step(gate, STEP2)
    s2 = run_script(s2_text)
    NO_REVIEW = NON_CODE
    DOCS = NON_CODE

    # S
    check("\n# v5.12.7 (" in src, "S1 the header keeps the v5.12.7 entry")
    check(re.search(r"\n    permissions:\n(?:      [^\n]*\n)*?      actions: write\n", gate) is not None,
          "S2 the gate's permissions give actions: write")
    names = re.findall(r"\n      - name: ([^\n]*)", gate)
    check(names == [STEP1, STEP2], f"S3 the handoff is the gate's second and last step ({names})")
    check(re.search(r"(?:^|\n)        if: success\(\) && env\.FORGE == 'github'\n", s2_text) is not None,
          "S4 the handoff runs only after a pass, only on GitHub")
    writes = re.findall(r"api (POST|PUT|PATCH|DELETE) \"([^\"]*)\"", s2)
    check(writes == [("POST", "/actions/jobs/$gate/rerun")], f"S5 the handoff's only write is the gate job re-run ({writes})")
    check(f'select(.name == "{GATE}"' in s2, "S6 the job re-run is picked by the gate's name")

    newer_red = [(92, 502, "completed", TITLE)]
    # H
    for concl in ("failure", "cancelled"):
        rc, out, reqs = run(s2, handoff_routes(newer_red, {92: gate_jobs(concl)}))
        check(rc == 0 and posts(reqs) == ["POST /actions/jobs/9000/rerun"],
              f"H1 newer run, gate {concl}: its gate is re-run (rc {rc}, {posts(reqs)})")
    rc, out, reqs = run(s2, handoff_routes([(60, 400, "completed", TITLE)], {60: gate_jobs("failure")}))
    check(rc == 0 and not posts(reqs) and "no newer run" in out.lower(),
          f"H2 an older run's red gate is left alone (rc {rc}, {posts(reqs)})")
    rc, out, reqs = run(s2, handoff_routes(newer_red, {92: gate_jobs("success")}))
    check(rc == 0 and not posts(reqs), f"H3 a newer green gate is left alone (rc {rc})")
    rc, out, reqs = run(s2, handoff_routes(newer_red, {92: gate_jobs(None, status="in_progress")}))
    check(rc == 0 and not posts(reqs), f"H4 a newer gate still running is left alone (rc {rc})")
    other = [(93, 503, "completed", f"Code Review: PR #8 into main at {HEAD}")]
    rc, out, reqs = run(s2, handoff_routes(other, {93: gate_jobs("failure")}))
    check(rc == 0 and not posts(reqs), f"H5 another PR's run on the same sha is left alone (rc {rc})")
    # v5.12.11 (ruling 1079): a newer run still in progress is polled until
    # it ends, never only warned about; H6 is superseded by
    # code-review-v51211-tests.py and applies only below it.
    v51211 = re.search(r"^# code-review-template: v5\.(?:12\.(?:1[1-9]|[2-9]\d)|1[3-9]\.|[6-9]\.)", src, re.M) is not None
    if v51211:
        print("skip H6 a red gate in a run still in progress (v5.12.11: code-review-v51211-tests.py)")
    else:
        rc, out, reqs = run(s2, handoff_routes([(92, 502, "in_progress", TITLE)], {92: gate_jobs("failure")}))
        check(rc == 0 and not posts(reqs) and "::warning::" in out and "cannot be re-run yet" in out,
              f"H6 a red gate in a run still in progress: a warning, no re-run (rc {rc})")
        busy = [(92, 502, "in_progress", TITLE), (94, 504, "completed", TITLE)]
        rc, out, reqs = run(s2, handoff_routes(busy, {92: gate_jobs("failure"), 94: gate_jobs("failure")}))
        check(rc == 0 and posts(reqs) == ["POST /actions/jobs/9000/rerun"] and "run 92" in out,
              f"H6 the warning does not stop the next newer run's re-run ({posts(reqs)})")
    two = [(92, 502, "completed", TITLE), (94, 504, "completed", TITLE)]
    rc, out, reqs = run(s2, handoff_routes(two, {92: gate_jobs("failure"), 94: gate_jobs("success")}))
    check(rc == 0 and posts(reqs) == ["POST /actions/jobs/9000/rerun"],
          f"H7 two newer runs, one red: only the red gate is re-run ({posts(reqs)})")
    for label, kw in (("this run", {"me_code": 500}), ("the runs list", {"runs_code": 502}),
                      ("a run's jobs", {"jobs_code": 500}), ("the re-run", {"rerun_code": 403})):
        rc, out, reqs = run(s2, handoff_routes(newer_red, {92: gate_jobs("failure")}, **kw))
        check(rc == 0 and "::warning::" in out and "HTTP" in out,
              f"H8 HTTP error on {label}: a warning and exit 0 (rc {rc})")

    # W: X = run 92 (newer suite 502, review skipped), Y = run 77 (suite 500, reviews).
    rc, out, _ = run(s1, gate_routes(None, "92", twins_in_progress=[77]), run_id="92")
    check(rc == 3 and "runs in run 77" in out, f"W1 X's gate fails at once on Y's review in flight (rc {rc})")
    rc, out, _ = run(s1, gate_routes("APPROVED", "77"), run_id="77", review_result="success")
    check(rc == 0, f"W2 Y's gate passes on Y's approval (rc {rc})")
    rc, out, reqs = run(s2, handoff_routes(newer_red, {92: gate_jobs("failure")}))
    check(rc == 0 and posts(reqs) == ["POST /actions/jobs/9000/rerun"],
          f"W3 Y's handoff re-runs X's gate ({posts(reqs)})")
    rc, out, _ = run(s1, gate_routes("APPROVED", "92", twins_in_progress=[77], twin_review="completed"),
                     run_id="92")
    check(rc == 0, f"W4 X's re-run, in the newest suite, passes (rc {rc})")
    rc, out, _ = run(s1, gate_routes("REQUEST_CHANGES", "77"), run_id="77", review_result="success")
    check(rc == 3, f"W5 with REQUEST_CHANGES Y's gate fails, so its handoff never runs (rc {rc})")

    print(f"\n{'FAILED' if FAILS else 'PASSED'}: {len(FAILS)} failure(s)")
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
