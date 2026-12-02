"""code-review-v5143-tests.py -- the regression tests for code-review.yml
v5.14.3 (handbook issue 172, Codex round 2 on go-trusted-platform 2585,
Tenant Agent order 13:43Z): a requested review whose folded job was
cancelled before its guard started is a failed attempt, not nothing.

  V. Version: line 1 is v5.14.3 or later, with its changelog entry.
  J. The attempt reader (CODEX_ATTEMPT_JQ) on the folded job
     `Code Review (codex)` with no guard step that ran: ended cancelled,
     failure or timed_out is failed, dated by the job's started_at, else its
     created_at, else always after; ended skipped or neutral is none; a
     skipped guard is still none; a job queued or running is still live.
  Q. The queue job, end to end: an approval followed by a re-review
     cancelled while queued fails; an approval posted after it passes.

Each J1-J6, J16, J17 and Q1 case fails on v5.14.2 and passes on v5.14.3:
  python3 -I code-review-v5143-tests.py <(git show main:software/templates/github-actions/code-review.yml)
Nothing reaches the network.

Run: python3 -I code-review-v5143-tests.py [workflow]
"""
import importlib.util
import json
import pathlib
import re
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
WORKFLOW = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else HERE.parent / "code-review.yml"
SRC = WORKFLOW.read_text()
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


m = re.search(r"\n  CODEX_ATTEMPT_JQ: \|\n((?:    [^\n]*\n|\n)+?)(?=  \S|\S)", SRC)
ATTEMPT_JQ = "".join(l[4:] + "\n" for l in m.group(1).split("\n")) if m else ""


# --- fixtures -------------------------------------------------------------

def step(name, number, status="completed", conclusion="success", at="2026-12-01T02:00:00Z"):
    return {"name": name, "number": number, "status": status, "conclusion": conclusion, "started_at": at}


def job(status, conclusion, steps=(), started="2026-12-01T02:00:00Z", created="2026-12-01T02:00:00Z"):
    """The folded codex job on the codex runner."""
    j = {"id": 601, "name": FOLDED, "labels": ["self-hosted", "codex"], "status": status,
         "conclusion": conclusion, "steps": list(steps)}
    if started is not None:
        j["started_at"] = started
    if created is not None:
        j["created_at"] = created
    return j


def body(*jobs):
    return {"total_count": len(jobs), "jobs": list(jobs)}


def jq(expr, jobs_body, since=""):
    if not ATTEMPT_JQ:
        return "no CODEX_ATTEMPT_JQ"
    p = subprocess.run(["jq", "-c", "--arg", "since", since, ATTEMPT_JQ + expr],
                       input=json.dumps(jobs_body), capture_output=True, text=True)
    return p.stdout.strip() if p.returncode == 0 else f"error: {p.stderr.strip()}"


def attempts(jobs_body, since=""):
    return jq('cr_attempts(if $since == "" then null else $since end)', jobs_body, since).strip('"')


def attempt(j):
    """The cr_attempt objects of one job, as a JSON list."""
    return jq("[.jobs[] | cr_attempt]", body(j))


# --- V --------------------------------------------------------------------

def section_v():
    m = re.match(r"# code-review-template: v5\.(14\.(\d+)|(1[5-9]|[2-9]\d)\.\d+) ", SRC)
    check(m is not None and (m.group(2) is None or int(m.group(2)) >= 3), "V1 line 1 is v5.14.3 or later")
    head = SRC.split("\njobs:\n", 1)[0]
    check("\n# v5.14.3 (" in head and "issue 172" in head, "V2 the header has the v5.14.3 changelog entry")


# --- J --------------------------------------------------------------------

def section_j():
    check(bool(ATTEMPT_JQ), "J0 the workflow env has CODEX_ATTEMPT_JQ")
    approved_before, approved_after = "2026-12-01T01:00:00Z", "2026-12-01T03:00:00Z"
    cases = [
        ("J1 a requested review cancelled before its guard started (no steps): failed",
         body(job("completed", "cancelled")), "", "failed"),
        ("J2 ... with an approval posted before it: failed (the approval is void)",
         body(job("completed", "cancelled")), approved_before, "failed"),
        ("J3 timed_out with no steps: failed", body(job("completed", "timed_out")), "", "failed"),
        ("J4 failure before the guard (only `Set up job` ran, and failed): failed",
         body(job("completed", "failure", [step("Set up job", 1, conclusion="failure")])), "", "failed"),
        ("J5 cancelled with no started_at: dated by created_at, after the approval: failed",
         body(job("completed", "cancelled", started=None, created="2026-12-01T02:00:00Z")), approved_before, "failed"),
        ("J6 cancelled with neither time: always after, fail closed: failed",
         body(job("completed", "cancelled", started=None, created=None)), approved_after, "failed"),
        ("J7 cancelled with no steps, an approval posted after it: none",
         body(job("completed", "cancelled")), approved_after, "none"),
        ("J8 dated by created_at, an approval posted after it: none",
         body(job("completed", "cancelled", started=None, created="2026-12-01T02:00:00Z")), approved_after, "none"),
        ("J9 a job that ended skipped with no steps: none", body(job("completed", "skipped")), "", "none"),
        ("J10 a job that ended neutral with no steps: none", body(job("completed", "neutral")), "", "none"),
        ("J11 a skipped guard (no review asked), job cancelled after it: none",
         body(job("completed", "cancelled", [step(GUARD, 2, conclusion="skipped"),
                                             step(GATE, 4, conclusion="cancelled")])), "", "none"),
        ("J12 a skipped guard, job green: none",
         body(job("completed", "success", [step(GUARD, 2, conclusion="skipped"),
                                           step(GATE, 4, conclusion="skipped")])), "", "none"),
        ("J13 a job still queued: live", body(job("queued", None)), "", "live"),
        ("J14 a job in progress before any step: live", body(job("in_progress", None)), "", "live"),
        ("J15 a gate step that ran (red) is still no review attempt: none",
         body(job("completed", "failure", [step(GUARD, 2), step(GATE, 4, conclusion="failure")])), "", "none"),
    ]
    for label, b, since, want in cases:
        got = attempts(b, since)
        check(got == want, f"{label} (got {got})")
    got = attempt(job("completed", "cancelled", started="2026-12-01T02:00:00Z", created="2026-12-01T01:59:00Z"))
    check(got == '[{"state":"failed","at":1796090400}]',
          f"J16 the attempt is dated by the job's started_at, before its created_at (got {got})")
    got = attempt(job("completed", "cancelled", started=None, created="2026-12-01T01:59:00Z"))
    check(got == '[{"state":"failed","at":1796090340}]', f"J17 else by its created_at (got {got})")


# --- Q --------------------------------------------------------------------

def section_q():
    # The v5.14.2 tests' queue harness, on this workflow (read once: it may be
    # a pipe), so the queue step runs this template's attempt reader.
    with tempfile.TemporaryDirectory() as d:
        wf = pathlib.Path(d) / "code-review.yml"
        wf.write_text(SRC)
        argv, sys.argv = sys.argv, [sys.argv[0], str(wf)]
        try:
            spec = importlib.util.spec_from_file_location("v5142", HERE / "code-review-v5142-tests.py")
            v = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(v)
        finally:
            sys.argv = argv
    cancelled = body(job("completed", "cancelled"))
    rc, out = v.q_run(v.q_table([v.rv(1, "APPROVED")], {v.H: [(81, v.title(v.H), cancelled)]}))
    check(rc != 0 and "run 81" in out and v.TOKEN not in out,
          f"Q1 the queue fails an approval after which a requested re-review was cancelled while queued (rc {rc})", out)
    late = [v.rv(1, "APPROVED", at="2026-12-01T03:00:00Z")]
    rc, out = v.q_run(v.q_table(late, {v.H: [(82, v.title(v.H), cancelled)]}))
    check(rc == 0, f"Q2 an approval posted after that cancelled attempt passes (rc {rc})", out)


def main():
    for tool in ("jq", "bash"):
        if subprocess.run(["sh", "-c", f"command -v {tool}"], capture_output=True).returncode:
            print(f"FATAL: {tool} is not on PATH")
            sys.exit(9)
    section_v()
    section_j()
    section_q()
    print(f"{'ALL PASS' if not FAILS else f'{FAILS} FAILED'} (code-review v5.14.3)")
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
