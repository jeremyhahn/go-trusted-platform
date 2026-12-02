"""Behavioural tests of ci-template v1.67's held pull request runs, as
narrowed by v1.69 (HOLD_LABELS is needs-owner only) and v1.70 (a held gate
passes only under the merge queue), and of automerge v13.7's restart.

merge-queue-tests.py M18 to M20 read the template's text. These run the
steps themselves under bash:

  H1-H11  preflight's `Hold a pull request run` step, with a fake curl on
          PATH that answers the PR read from a canned reply: the payload
          path off github.com, the live read on github.com, a failed read,
          `unknown` read three times, exact label matching, and the
          abolished labels do-not-finish and needs-coordinator.
  V1-V6   the `Is a main push run of this workflow in flight?` guard: a
          hold reason gives `held` on pull_request only, and a lane-ckpt
          branch is refused before it.
  E1-E3   the two steps chained, hold output into the guard, on the
          labels a PR carries.
  C1-C9   CI Gate (v1.70): `Report a held run (v1.70)` passes a held run
          only under CI_MERGE_QUEUE `true` and fails it otherwise, naming
          the hold; it runs only on a pull_request whose preflight
          succeeded with verdict held; `Fail closed on any non-success`
          runs only when it skipped and has no held branch.
  R0-R21  automerge v13.7's `Restart a held CI run` step, with a fake gh on
          PATH: the completion path (workflow_run) re-runs a held run whose
          PR no longer holds it, a hold removed while the run was in flight
          included; the unlabeled path leaves a run in flight to it; runs
          that were not held, a refused run, a PR still held, a moved head,
          the attempt limit and a re-run race; v13.7: a newer CI run on the
          head stops either path, and a run that names no PR takes the one
          open PR at its branch and commit (none or several: no re-run).
"""
import json
import os
import re
import stat
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
# CARRIER (go-trusted-platform, not in the template): the workflow paths from
# argv[1] (ci.yml) and argv[2] (automerge.yml); else the template's.
CI = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(HERE), "ci.yml")
AUTOMERGE = sys.argv[2] if len(sys.argv) > 2 else os.path.join(os.path.dirname(HERE), "automerge.yml")
# CARRIER (go-trusted-platform): CI Gate's fail-closed step is named
# `Verify every job succeeded` here (the template: `Fail closed on any
# non-success`).
GATE_STEP = "Verify every job succeeded"
GATE_RE = re.escape(GATE_STEP)
failures = []


def check(cond, msg):
    if not cond:
        failures.append(msg)
        print(f"FAIL: {msg}")
    else:
        print(f"PASS: {msg}")


def step_script(text, name):
    """The run: block of the step called name, de-indented."""
    m = re.search(r"\n      - name: " + re.escape(name) + r"\n(?:        [^\n]*\n)*?        run: \|\n((?:          [^\n]*\n|\n)*)", text)
    if not m:
        return None
    return "\n".join(line[10:] for line in m.group(1).splitlines())


def step_env(text, name, key):
    m = re.search(r"\n      - name: " + re.escape(name) + r"\n((?:        [^\n]*\n)*?)        run: \|", text)
    if not m:
        return None
    e = re.search(r"\n          " + key + r": '([^']*)'", "\n" + m.group(1))
    return e.group(1) if e else None


FAKE_CURL = r"""#!/bin/bash
# Answers the PR read: writes the next canned reply to -o and prints its code.
out=
while [ $# -gt 0 ]; do
  case "$1" in -o) out=$2; shift 2;; *) shift;; esac
done
n=$(cat "$FAKE_DIR/calls" 2>/dev/null || echo 0); n=$((n + 1)); echo $n > "$FAKE_DIR/calls"
f="$FAKE_DIR/reply.$n"; [ -f "$f" ] || f="$FAKE_DIR/reply"
code=$(head -1 "$f"); tail -n +2 "$f" > "${out:-/dev/null}"
printf '%s' "$code"
"""


def run_hold(script, hold_labels, server="https://github.com", ev_draft="false",
             ev_labels=(), replies=None):
    """Runs the hold step. replies: list of (code, body dict); the last one
    repeats. Returns (reason, output, curl calls)."""
    with tempfile.TemporaryDirectory() as d:
        bindir = os.path.join(d, "bin")
        os.mkdir(bindir)
        for name, body in (("curl", FAKE_CURL), ("sleep", "#!/bin/sh\nexit 0\n")):
            p = os.path.join(bindir, name)
            with open(p, "w") as f:
                f.write(body)
            os.chmod(p, stat.S_IRWXU)
        for i, (code, body) in enumerate(replies or [(200, {})], 1):
            with open(os.path.join(d, f"reply.{i}"), "w") as f:
                f.write(f"{code}\n{json.dumps(body)}\n")
        last = (replies or [(200, {})])[-1]
        with open(os.path.join(d, "reply"), "w") as f:
            f.write(f"{last[0]}\n{json.dumps(last[1])}\n")
        out = os.path.join(d, "output")
        open(out, "w").close()
        env = {"PATH": bindir + ":" + os.environ.get("PATH", "/usr/bin:/bin"),
               "FAKE_DIR": d, "RUNNER_TEMP": d, "GITHUB_OUTPUT": out,
               "SERVER": server, "PR_API": "https://api.github.com/repos/o/r/pulls/1",
               "JOB_TOKEN": "placeholder",
               "EV_DRAFT": ev_draft, "EV_LABELS": json.dumps(list(ev_labels)),
               "HOLD_LABELS": hold_labels}
        r = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True)
        o = open(out).read()
        calls = int(open(os.path.join(d, "calls")).read()) if os.path.exists(os.path.join(d, "calls")) else 0
    m = re.search(r"^reason=(.*)$", o, re.M)
    return (m.group(1) if m else None), r.stdout + r.stderr, calls


def run_guard(script, event, hold, server="https://github.com", head_ref="feature",
              ref="refs/pull/1/merge"):
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "output")
        open(out, "w").close()
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "RUNNER_TEMP": d,
               "GITHUB_OUTPUT": out, "HOLD": hold, "EVENT": event, "SERVER": server,
               "REF": ref, "HEAD_REF": head_ref, "SHA": "0" * 40, "RUNS_API": "", "REPO_API": "",
               "JOB_TOKEN": "", "BOT": ""}
        r = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True)
        o = open(out).read()
    m = re.search(r"^verdict=(.*)$", o, re.M)
    return (m.group(1) if m else None), r.stdout + r.stderr


def pr(labels=(), draft=False, state="clean"):
    return {"draft": draft, "labels": [{"name": n} for n in labels], "mergeable_state": state}


def main():
    text = open(CI).read()
    hold = step_script(text, "Hold a pull request run (v1.67)")
    guard = step_script(text, "Is a main push run of this workflow in flight?")
    check(hold is not None and "${{" not in hold, "the hold step's script is found and reads only env")
    check(guard is not None and "${{" not in guard, "the guard step's script is found and reads only env")
    if hold is None or guard is None:
        return
    hl = step_env(text, "Hold a pull request run (v1.67)", "HOLD_LABELS")
    check(hl == "needs-owner", f"H0 HOLD_LABELS is needs-owner only (v1.69): {hl!r}")

    # Off github.com: the event payload decides; no PR read.
    reason, out, calls = run_hold(hold, hl, server="https://gitea.example", ev_labels=["needs-owner"])
    check(reason == "label needs-owner" and calls == 0, f"H1 off github.com a needs-owner label in the payload holds, with no PR read: {reason!r} calls={calls}")
    reason, out, calls = run_hold(hold, hl, server="https://gitea.example", ev_labels=["do-not-finish", "needs-coordinator"])
    check(reason == "", f"H2 the abolished labels do-not-finish and needs-coordinator hold nothing: {reason!r}")
    reason, out, calls = run_hold(hold, hl, server="https://gitea.example", ev_draft="true")
    check(reason == "draft", f"H3 a draft is held: {reason!r}")

    # On github.com: the live PR decides.
    reason, out, calls = run_hold(hold, hl, replies=[(200, pr(["needs-owner"]))])
    check(reason == "label needs-owner" and calls == 1, f"H4 a needs-owner label on the live PR holds (payload had none): {reason!r} calls={calls}")
    reason, out, calls = run_hold(hold, hl, ev_labels=["needs-owner"], replies=[(200, pr([]))])
    check(reason == "", f"H5 a needs-owner label removed since the event holds nothing on the re-run (live PR wins): {reason!r}")
    reason, out, calls = run_hold(hold, hl, replies=[(200, pr(state="dirty"))])
    check(reason == "conflicts with the base (mergeable_state dirty)", f"H6 a conflicting PR is held: {reason!r}")
    reason, out, calls = run_hold(hold, hl, replies=[(200, pr(["needs-owner"], draft=True, state="dirty"))])
    check(reason == "draft, conflicts with the base (mergeable_state dirty), label needs-owner", f"H7 every reason is named: {reason!r}")
    reason, out, calls = run_hold(hold, hl, ev_labels=["needs-owner"], replies=[(500, {})])
    check(reason == "label needs-owner" and "HTTP 500" in out and calls == 1,
          f"H8 a failed PR read falls back to the payload's labels and warns: {reason!r} calls={calls}")
    reason, out, calls = run_hold(hold, hl, replies=[(200, pr(state="unknown"))])
    check(reason == "" and calls == 3, f"H9 `unknown` is read three times, then holds nothing: {reason!r} calls={calls}")
    reason, out, calls = run_hold(hold, hl, replies=[(200, pr(state="unknown")), (200, pr(state="dirty"))])
    check(reason.startswith("conflicts") and calls == 2, f"H10 a second read that settles to dirty holds: {reason!r} calls={calls}")
    reason, out, calls = run_hold(hold, hl, replies=[(200, pr(["needs-owner-later", "x-needs-owner", "do-not-finish", "needs-coordinator"]))])
    check(reason == "", f"H11 only the exact label needs-owner holds: {reason!r}")

    # The guard.
    v, out = run_guard(guard, "pull_request", "label needs-owner")
    check(v == "held", f"V1 a pull_request with a hold reason is held: {v!r} {out[-200:]}")
    v, out = run_guard(guard, "pull_request", "")
    check(v == "run", f"V2 a pull_request with no hold reason runs: {v!r} {out[-200:]}")
    v, out = run_guard(guard, "merge_group", "label needs-owner", ref="refs/heads/gh-readonly-queue/main/pr-1-x")
    check(v == "run", f"V3 a merge_group run is never held: {v!r} {out[-200:]}")
    v, out = run_guard(guard, "push", "label needs-owner", ref="refs/heads/main", head_ref="")
    check(v == "run", f"V4 a push to main on github.com is never held: {v!r} {out[-200:]}")
    v, out = run_guard(guard, "pull_request", "label needs-owner", head_ref="lane-ckpt/x")
    check(v == "refused", f"V5 a lane-ckpt branch is refused before the hold: {v!r}")
    v, out = run_guard(guard, "pull_request", "draft")
    check(v == "held", f"V6 a draft's reason holds as well: {v!r}")

    # Chained: the labels a PR carries, through both steps.
    for n, labels, want in (("E1", ["needs-owner"], "held"), ("E2", ["do-not-finish"], "run"),
                            ("E3", ["needs-coordinator", "ci:full"], "run")):
        reason, _, _ = run_hold(hold, hl, replies=[(200, pr(labels))])
        v, out = run_guard(guard, "pull_request", reason or "")
        check(v == want, f"{n} a PR labelled {labels} gives verdict {want}: {v!r}")

    # CI Gate (v1.70): the held step, then `Fail closed on any non-success`.
    held_if = re.search(r"\n      - name: Report a held run \(v1\.70\)\n(?:        [^\n]*\n)*?        if: \$\{\{ (.*) \}\}\n", text)
    held_step = step_script(text, "Report a held run (v1.70)")
    gate = step_script(text, GATE_STEP)
    gate_if = re.search(r"\n      - name: " + GATE_RE + r"\n        if: \$\{\{ (.*) \}\}", text)
    check(held_if is not None and held_step is not None and "${{" not in held_step, "C0 CI Gate's held step is found and its script reads only env")
    check(gate is not None, "C0a CI Gate's fail-closed step is found")
    if held_if is None or held_step is None or gate is None:
        return

    def held_runs(event, preflight, verdict):
        py = held_if.group(1)
        py = re.sub(r"github\.event_name == '([a-z_]+)'", lambda m: repr(event == m.group(1)), py)
        py = re.sub(r"needs\.preflight\.result == '([a-z]+)'", lambda m: repr(preflight == m.group(1)), py)
        py = re.sub(r"needs\.preflight\.outputs\.verdict == '([a-z]+)'", lambda m: repr(verdict == m.group(1)), py)
        py = py.replace("&&", " and ").replace("||", " or ")
        if re.fullmatch(r"[\sTrueFalsandor()]*", py) is None:
            return None
        return eval(py, {"__builtins__": {}})

    def run_held(queue):
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOLD_REASON": "label needs-owner", "MERGE_QUEUE": queue}
        r = subprocess.run(["bash", "-e", "-c", held_step], env=env, capture_output=True, text=True)
        return r.returncode, r.stdout + r.stderr

    def run_gate(results, guard_v, pull):
        body = re.sub(r"\$\{\{ needs\.([a-z-]+)\.result \}\}", lambda m: results.get(m.group(1), "skipped"), gate)
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "DRAFT": "false", "FULL_TIER": "false",
               "NIGHTLY": "false", "SCHEDULE": "false", "SCHEDULE_GUARD": guard_v, "PROOF": "",
               "DOCS_ONLY": "false", "LINT_GATES_SEL": "true", "PULL": pull,
               "HOLD_REASON": "label needs-owner"}
        r = subprocess.run(["bash", "-e", "-c", body], env=env, capture_output=True, text=True)
        return r.returncode, r.stdout + r.stderr

    rc, out = run_held("true")
    check(rc == 0 and "HELD label needs-owner" in out, f"C1 under the merge queue (CI_MERGE_QUEUE true) a held run passes as HELD and names its reason: {out[-200:]}")
    rc, out = run_held("")
    check(rc != 0 and "HELD label needs-owner" in out and "not success" in out,
          f"C2 with no merge queue (CI_MERGE_QUEUE unset) a held run fails CI Gate and names the hold: rc={rc} {out[-200:]}")
    rc, out = run_held("false")
    check(rc != 0, f"C3 CI_MERGE_QUEUE other than true fails a held run: rc={rc}")
    cases = [("pull_request", "success", "held", True), ("pull_request", "failure", "held", False),
             ("merge_group", "success", "held", False), ("push", "success", "held", False),
             ("pull_request", "success", "run", False), ("pull_request", "success", "refused", False)]
    got = [(e, p, v, held_runs(e, p, v)) for e, p, v, _ in cases]
    check(all(g[3] == c[3] for g, c in zip(got, cases)),
          f"C4 the held step runs only on a pull_request whose preflight succeeded with verdict held: {got}")
    check(gate_if is not None and gate_if.group(1) == "steps.held.outcome == 'skipped'",
          "C5 `Fail closed on any non-success` runs only when the held step skipped")
    rc, out = run_gate({"preflight": "failure"}, "held", "true")
    check(rc != 0, "C6 a held verdict with preflight failed does not pass the fail-closed step")
    rc, out = run_gate({"preflight": "success"}, "held", "false")
    check(rc != 0, "C7 a held verdict off pull_request does not pass the fail-closed step")
    rc, out = run_gate({"preflight": "success"}, "held", "true")
    check(rc != 0 and "HELD" not in out, f"C8 the fail-closed step has no held branch: every job skipped fails it: rc={rc}")
    rc, out = run_gate({"preflight": "success"}, "run", "true")
    check(rc != 0 and "HELD" not in out, f"C9 a run verdict with every job skipped does not pass as HELD: rc={rc}")

    restart_cases(open(AUTOMERGE).read())


FAKE_GH = r"""#!/bin/bash
# gh api [-X METHOD] PATH [--jq EXPR]: answers from $FAKE_DIR/<METHOD>_<path
# without query>[.<n>], the nth call to that route, else the unnumbered file.
# Line 1 is the HTTP code; any code but 200 exits 1.
method=GET path= jqx=
shift
while [ $# -gt 0 ]; do
  case "$1" in -X) method=$2; shift 2;; --jq) jqx=$2; shift 2;; --paginate) shift;; *) path=$1; shift;; esac
done
echo "$method $path" >> "$FAKE_DIR/calls"
key="${method}_$(printf '%s' "${path%%\?*}" | tr '/' '_')"
n=$(cat "$FAKE_DIR/n.$key" 2>/dev/null || echo 0); n=$((n + 1)); echo $n > "$FAKE_DIR/n.$key"
f="$FAKE_DIR/r.$key.$n"; [ -f "$f" ] || f="$FAKE_DIR/r.$key"
[ -f "$f" ] || exit 1
code=$(head -1 "$f")
[ "$code" = 200 ] || { echo "HTTP $code" >&2; exit 1; }
if [ -n "$jqx" ]; then tail -n +2 "$f" | jq -r "$jqx"; else tail -n +2 "$f"; fi
"""

REPO = "o/r"
HEAD = "a" * 40


def run_restart(script, event, replies, pr="7", head=HEAD, run_id="100", branch="feature"):
    """Runs automerge's restart step. replies: {(method, path): [(code, body), ...]};
    the last reply repeats. Returns (output, calls)."""
    with tempfile.TemporaryDirectory() as d:
        bindir = os.path.join(d, "bin")
        os.mkdir(bindir)
        p = os.path.join(bindir, "gh")
        with open(p, "w") as f:
            f.write(FAKE_GH)
        os.chmod(p, stat.S_IRWXU)
        for (method, path), seq in replies.items():
            key = method + "_" + path.replace("/", "_")
            for i, (code, body) in enumerate(seq, 1):
                with open(os.path.join(d, f"r.{key}.{i}"), "w") as f:
                    f.write(f"{code}\n{json.dumps(body)}\n")
            with open(os.path.join(d, f"r.{key}"), "w") as f:
                f.write(f"{seq[-1][0]}\n{json.dumps(seq[-1][1])}\n")
        env = {"PATH": bindir + ":" + os.environ.get("PATH", "/usr/bin:/bin"), "FAKE_DIR": d,
               "REPOSITORY": REPO, "EVENT": event, "PR": pr,
               "GH_TOKEN": "<REDACTED>",
               "HEAD_SHA": head, "RUN_ID": run_id if event == "workflow_run" else "",
               "HEAD_BRANCH": branch if event == "workflow_run" else "",
               "HOLD_LABELS": "needs-owner", "MAX_ATTEMPT": "3"}
        r = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True)
        calls = open(os.path.join(d, "calls")).read().splitlines() if os.path.exists(os.path.join(d, "calls")) else []
    return r.stdout + r.stderr, calls


def jobs(gate_step="success", others="skipped", preflight="success", fail_closed="skipped"):
    gate = {"name": "CI Gate", "conclusion": "success" if gate_step == "success" else "failure",
            "steps": [{"name": "Set up job", "conclusion": "success"},
                      {"name": "Report a held run (v1.70)", "conclusion": gate_step},
                      {"name": "Fail closed on any non-success", "conclusion": fail_closed}]}
    if gate_step == "skipped":
        gate["conclusion"] = "success" if fail_closed == "success" else "failure"
    return {"jobs": [{"name": "Preflight", "conclusion": preflight, "steps": []},
                     {"name": "Lint", "conclusion": others, "steps": []},
                     {"name": "Integration", "conclusion": others, "steps": []}, gate]}


def live_pr(labels=(), draft=False, state="clean", pr_state="open", head=HEAD):
    return {"state": pr_state, "draft": draft, "mergeable_state": state,
            "head": {"sha": head}, "labels": [{"name": n} for n in labels]}


def restart_cases(am):
    """R1-R21: automerge v13.7's `Restart a held CI run` step against a fake gh."""
    script = step_script(am, "Re-run the head's held CI run")
    check(script is not None and "${{" not in script, "R0 the restart step's script is found and reads only env")
    if script is None:
        return
    run_api = f"repos/{REPO}/actions/runs/100"
    jobs_api = run_api + "/jobs"
    pr_api = f"repos/{REPO}/pulls/7"
    rerun = ("POST", run_api + "/rerun")
    list_api = f"repos/{REPO}/actions/workflows/ci.yml/runs"

    def base(gate_step="success", attempt=1, status="completed", pr=None, runs=(100,), **kw):
        return {("GET", list_api): [(200, {"workflow_runs": [{"id": i} for i in runs]})],
                ("GET", run_api): [(200, {"status": status, "run_attempt": attempt})],
                ("GET", jobs_api): [(200, jobs(gate_step, **kw))],
                ("GET", pr_api): [(200, pr if pr is not None else live_pr())],
                rerun: [(200, {})]}

    def reran(calls):
        return f"POST {run_api}/rerun" in calls

    out, calls = run_restart(script, "workflow_run", base("success"))
    check(reran(calls) and "re-running held CI run 100" in out, f"R1 a held run (merge queue) whose PR no longer holds it is re-run on completion: {out[-300:]}")
    out, calls = run_restart(script, "workflow_run", base("failure"))
    check(reran(calls), f"R2 needs-owner removed while the held run was in flight: its completion (a failed held gate, no merge queue) re-runs it: {out[-300:]}")
    out, calls = run_restart(script, "workflow_run", base("failure", pr=live_pr(["needs-owner"])))
    check(not reran(calls) and "label needs-owner" in out, f"R3 a PR still labelled needs-owner is not re-run: {out[-300:]}")
    out, calls = run_restart(script, "workflow_run", base("success", pr=live_pr(draft=True)))
    check(not reran(calls) and "draft" in out, f"R4 a draft is not re-run (ready_for_review starts its run): {out[-300:]}")
    out, calls = run_restart(script, "workflow_run", base("success", pr=live_pr(state="dirty")))
    check(not reran(calls) and "conflicts" in out, f"R5 a conflicting PR is not re-run (a push starts its run): {out[-300:]}")
    out, calls = run_restart(script, "workflow_run", base("success", pr=live_pr(head="b" * 40)))
    check(not reran(calls) and "head moved" in out, f"R6 a run whose PR head moved is not re-run: {out[-300:]}")
    out, calls = run_restart(script, "workflow_run", base("success", pr=live_pr(pr_state="closed")))
    check(not reran(calls) and "closed" in out, f"R7 a closed PR's run is not re-run: {out[-300:]}")
    out, calls = run_restart(script, "workflow_run", base("skipped", others="success", fail_closed="success"))
    check(not reran(calls) and "not held" in out, f"R8 a run that ran its jobs is not re-run: {out[-300:]}")
    out, calls = run_restart(script, "workflow_run", base("skipped", fail_closed="failure"))
    check(not reran(calls) and "not held" in out, f"R9 a refused run (held step skipped, every job skipped, gate failed) is not re-run: {out[-300:]}")
    out, calls = run_restart(script, "workflow_run", base("failure", attempt=3))
    check(not reran(calls) and "attempt 3" in out, f"R10 the completion path stops at the third attempt: {out[-300:]}")
    pulls_api = ("GET", f"repos/{REPO}/pulls")

    def open_pr(n, sha=HEAD, ref="feature"):
        return {"number": n, "head": {"sha": sha, "ref": ref}}

    out, calls = run_restart(script, "workflow_run", {**base("success"), pulls_api: [(200, [open_pr(8, sha="b" * 40)])]}, pr="")
    check(not reran(calls) and "0 open pull requests" in out and "::notice::" in out,
          f"R11 a run that names no PR and matches no open PR is not re-run (notice): {out[-300:]}")
    lst = {("GET", list_api): [(200, {"workflow_runs": [{"id": 100}]})]}
    out, calls = run_restart(script, "pull_request_target", {**base("success", status="in_progress"), **lst})
    check(not reran(calls) and "its completion restarts it" in out, f"R12 needs-owner removed while the run is in progress leaves it to its completion: {out[-300:]}")
    out, calls = run_restart(script, "pull_request_target", {**base("failure"), **lst})
    check(reran(calls), f"R13 needs-owner removed after the held run completed re-runs it at once: {out[-300:]}")
    b = base("success")
    b[("GET", run_api)] = [(200, {"status": "completed", "run_attempt": 1}), (200, {"status": "queued", "run_attempt": 2})]
    b[rerun] = [(403, {})]
    out, calls = run_restart(script, "workflow_run", b)
    check(reran(calls) and "already re-run" in out and "::warning::" not in out,
          f"R14 both paths racing: a refused re-run of a run already re-running is no warning: {out[-300:]}")
    out, calls = run_restart(script, "pull_request_target", {("GET", list_api): [(200, {"workflow_runs": []})]})
    check(not reran(calls) and "no CI run" in out, f"R15 needs-owner removed with no CI run on the head restarts nothing: {out[-300:]}")

    # v13.7: only the newest CI run on the head is re-run.
    out, calls = run_restart(script, "workflow_run", base("failure", runs=(100, 101)))
    check(not reran(calls) and "CI run 101 is newer than held CI run 100" in out,
          f"R16 a newer CI run on the head (draft marked ready) stops the completion path: {out[-300:]}")
    out, calls = run_restart(script, "workflow_run", base("failure", runs=(99, 100)))
    lst_get = f"GET {list_api}?event=pull_request&head_sha={HEAD}&per_page=100"
    check(reran(calls) and lst_get in calls and calls.index(lst_get) < calls.index(f"POST {run_api}/rerun"),
          f"R17 a held run that is the newest on its head, its hold clear, is re-run after the runs are listed: {calls}")
    b = base("failure")
    b[("GET", list_api)] = [(200, {"workflow_runs": [{"id": 100}]}), (200, {"workflow_runs": [{"id": 100}, {"id": 102}]})]
    out, calls = run_restart(script, "pull_request_target", b)
    check(not reran(calls) and "CI run 102 is newer" in out,
          f"R18 the unlabeled path checks again before the re-run: a run started since is left alone: {out[-300:]}")
    out, calls = run_restart(script, "workflow_run",
                             {**base("failure"), pulls_api: [(200, [open_pr(7), open_pr(8, ref="other"), open_pr(9, sha="b" * 40)])]}, pr="")
    check(reran(calls) and f"GET repos/{REPO}/pulls/7" in calls and "#7, resolved by its head" in out,
          f"R19 a run with empty pull_requests is matched to the one open PR at its branch and commit, then re-run: {out[-300:]}")
    out, calls = run_restart(script, "workflow_run",
                             {**base("failure"), pulls_api: [(200, [open_pr(7), open_pr(8)])]}, pr="")
    check(not reran(calls) and "2 open pull requests" in out and "::notice::" in out,
          f"R20 two open PRs at the run's branch and commit: no re-run (notice): {out[-300:]}")
    out, calls = run_restart(script, "workflow_run", {**base("failure"), pulls_api: [(500, {})]}, pr="")
    check(not reran(calls) and "::warning::" in out and "could not be read" in out,
          f"R21 the open PRs cannot be read: no re-run (warning): {out[-300:]}")
    out, calls = run_restart(script, "workflow_run", {**base("failure"), ("GET", list_api): [(500, {})]})
    check(not reran(calls) and "::warning::" in out,
          f"R21a the head's CI runs cannot be read before the re-run: no re-run (warning): {out[-300:]}")

if __name__ == "__main__":
    main()
    print(f"{'ALL PASS' if not failures else f'{len(failures)} FAILED'}")
    sys.exit(1 if failures else 0)
