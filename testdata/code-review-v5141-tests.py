"""code-review-v5141-tests.py -- the regression tests for code-review.yml
v5.14.1 (owner order 2026-11-30: "Require merge queue" on every main
ruleset): the step `Re-arm auto-merge on the approved head` works with and
without a merge queue on the base branch.

The step's run block is read out of the workflow and run under bash and jq
with lib.sh's load_token and curl stubbed; nothing reaches the network.

  V. THE VERSION: line 1 and the v5.14.1 changelog entry.
  S. THE STEP: still GitHub-only after the confirm step, continue-on-error,
     and the only step that adds a PR to a merge queue.
  A. AUTO-MERGE FIRST: an arm GitHub takes ends the step, queue or none, with
     no queue read, no enqueue and no merge.
  Q. CLEAN STATUS UNDER A QUEUE: the base branch's queue is read for the PR's
     base repository and branch; a non-null mergeQueue adds the PR to it
     pinned to the approved head, and never merges directly.
  N. CLEAN STATUS, NO QUEUE: a null mergeQueue squash-merges pinned to the
     approved head, as v5.12.0 did, and never enqueues.
  F. FAIL CLOSED: an unreadable base, a failed or errored queue read, an
     answer with no repository or an unreadable one end the step green with a
     ::warning:: and neither enqueue nor merge; a refused or failed enqueue
     ends it the same way with no merge after it; nothing is ever read as
     "no queue".
  H. A hold label (v5.12.16) is still never armed, enqueued or merged.

Run: python3 -I code-review-v5141-tests.py [workflow]
"""
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
WORKFLOW = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else HERE.parent / "code-review.yml"
FAILS = []
SHA = "a" * 40
CLEAN = (200, {"errors": [{"message": "Pull request is in clean status"}]})
ARMED = (200, {"data": {"enablePullRequestAutoMerge": {"pullRequest": {"number": 7}}}})
QUEUE = (200, {"data": {"repository": {"mergeQueue": {"id": "MQ_1"}}}})
NO_QUEUE = (200, {"data": {"repository": {"mergeQueue": None}}})
ENQUEUED = (200, {"data": {"enqueuePullRequest": {"mergeQueueEntry": {"position": 2}}}})
MERGED = (200, {"sha": "m" * 40, "merged": True})

# Routes a request by its method and its GraphQL operation; every request is
# logged as {"method", "url", "body"}. A string body is sent as is.
FAKE_CURL = r'''#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
out = a[a.index("-o") + 1]
method = a[a.index("-X") + 1]
url = a[-1]
data = open(a[a.index("--data-binary") + 1][1:]).read() if "--data-binary" in a else ""
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write(json.dumps({"method": method, "url": url, "body": data}) + "\n")
r = json.load(open(os.environ["FAKE_RESP"]))
if method == "GET":
    key = "pr"
elif url.endswith("/graphql"):
    key = next((k for k, op in (("arm", "enablePullRequestAutoMerge"), ("queue", "mergeQueue(branch:"),
                                ("enqueue", "enqueuePullRequest")) if op in data), "unknown")
else:
    key = "merge"
code, body = r.get(key, [404, {"message": "no route"}])
open(out, "w").write(body if isinstance(body, str) else json.dumps(body))
sys.stdout.write(str(code))
'''


def fatal(msg):
    print(f"FATAL: {msg}")
    sys.exit(9)


def check(ok, what):
    print(("ok   " if ok else "FAIL ") + what)
    if not ok:
        FAILS.append(what)


SRC = WORKFLOW.read_text()
STEPS = re.findall(r"\n      - name: Re-arm auto-merge on the approved head\n(.*?)(?=\n      - (?:name|uses): |\n      # |\Z)", SRC, re.S)
if len(STEPS) != 1:
    fatal(f"the re-arm step: found {len(STEPS)} times, want 1")
STEP = STEPS[0]
_parts = STEP.split("        run: |\n", 1)
if len(_parts) != 2:
    fatal("the re-arm step has no run block")
BLOCK = "\n".join(l[10:] for l in _parts[1].split("\n")) + "\n"


def run(arm=CLEAN, queue=NO_QUEUE, enqueue=ENQUEUED, merge=MERGED, labels=("code-review", "task:ready"),
        base=None):
    pr = {"state": "open", "draft": False, "auto_merge": None, "node_id": "PR_7",
          "head": {"sha": SHA}, "labels": [{"name": n} for n in labels],
          "base": {"ref": "main", "repo": {"full_name": "own/repo"}} if base is None else base}
    resp = {"pr": [200, pr], "arm": list(arm), "queue": list(queue), "enqueue": list(enqueue), "merge": list(merge)}
    with tempfile.TemporaryDirectory() as d:
        d = pathlib.Path(d)
        (d / "bin").mkdir()
        (d / "bin" / "curl").write_text(FAKE_CURL)
        (d / "bin" / "curl").chmod(0o755)
        (d / "lib.sh").write_text("load_token() { :; }\n")
        (d / "hdr").write_text("Authorization: Bearer x\n")
        (d / "resp.json").write_text(json.dumps(resp))
        (d / "log").write_text("")
        (d / "step.sh").write_text(BLOCK)
        env = dict(os.environ, PATH=f"{d / 'bin'}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                   WORK=str(d), HDR=str(d / "hdr"), PR_NUM="7", EVENT_SHA=SHA,
                   REPO_API="https://api.github.com/repos/own/repo", FORGE_API="https://api.github.com",
                   FAKE_LOG=str(d / "log"), FAKE_RESP=str(d / "resp.json"))
        p = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", str(d / "step.sh")],
                           env=env, capture_output=True, text=True, timeout=60)
        log = [json.loads(l) for l in (d / "log").read_text().splitlines() if l.strip()]
        return p.returncode, p.stdout + p.stderr, log


def ops(log):
    """The calls made, by name, in order."""
    names = []
    for r in log:
        if r["method"] == "GET":
            names.append("get")
        elif r["url"].endswith("/graphql"):
            q = json.loads(r["body"])["query"]
            names.append("arm" if "enablePullRequestAutoMerge" in q else "queue" if "mergeQueue(branch:" in q
                         else "enqueue" if "enqueuePullRequest" in q else "graphql?")
        elif r["method"] == "PUT" and r["url"].endswith("/pulls/7/merge"):
            names.append("merge")
        else:
            names.append(r["method"] + " " + r["url"])
    return names


def body(log, name):
    for r, n in zip(log, ops(log)):
        if n == name:
            return json.loads(r["body"])
    return {}


# V
# v5.14.2: line 1 moves on; V1 accepts v5.14.1 or a later version.
check(re.match(r"# code-review-template: v5\.(14\.([1-9]|\d\d+)|(1[5-9]|[2-9]\d)\.\d+) ", SRC) is not None,
      "V1 line 1 is v5.14.1 or later")
head = SRC.split("\njobs:\n", 1)[0]
check('\n# v5.14.1 (2026-12-01, owner order: "Require merge queue" on every main' in head,
      "V2 the header has the v5.14.1 entry")

# S
check("        if: env.FORGE == 'github' && steps.confirm.outcome == 'success'\n        continue-on-error: true\n" in STEP,
      "S1 the step is GitHub-only, after the confirm step, continue-on-error, as before")
check(SRC.split("\njobs:\n", 1)[1].count("enqueuePullRequest(") == 1 and "enqueuePullRequest(" in STEP,
      "S2 the re-arm step is the only place that enqueues")
ON = SRC.split("\njobs:\n", 1)[0].split("\non:\n", 1)[1].split("\n\n", 1)[0]
check(ON.count("merge_group") == 1 and "\n  merge_group:\n    types: [checks_requested]" in ON,
      "S3 the triggers are v5.14.0's: merge_group (checks_requested) once, no new trigger")

# A
for label, q in (("no queue", NO_QUEUE), ("a queue", QUEUE)):
    rc, out, log = run(arm=ARMED, queue=q)
    check(rc == 0 and ops(log) == ["get", "arm"] and "armed to auto-merge" in out,
          f"A1 {label}: an arm GitHub takes ends the step, no queue read, no enqueue, no merge")
rc, out, log = run(arm=ARMED)
v = body(log, "arm").get("variables", {})
check(v == {"id": "PR_7", "h": SHA}, "A2 the arm is pinned to the approved head")

# Q
rc, out, log = run(queue=QUEUE)
check(rc == 0 and ops(log) == ["get", "arm", "queue", "enqueue"] and "added to the main merge queue" in out
      and "position 2" in out and "::warning::" not in out,
      "Q1 clean under a queue: enqueued, never merged directly")
check(body(log, "queue").get("variables") == {"o": "own", "n": "repo", "b": "main"},
      "Q2 the queue is read for the PR's base repository and branch")
eq = body(log, "enqueue")
check(eq.get("variables") == {"id": "PR_7", "h": SHA} and "expectedHeadOid:$h" in eq.get("query", ""),
      "Q3 the enqueue is pinned to the approved head")
rc, out, log = run(queue=QUEUE, base={"ref": "release/1", "repo": {"full_name": "own/repo"}})
check(rc == 0 and body(log, "queue").get("variables", {}).get("b") == "release/1" and "release/1 merge queue" in out,
      "Q4 the base branch is the PR's, not a fixed main")

# N
rc, out, log = run(queue=NO_QUEUE)
check(rc == 0 and ops(log) == ["get", "arm", "queue", "merge"] and "squash-merged" in out
      and body(log, "merge") == {"merge_method": "squash", "sha": SHA},
      "N1 clean with no queue: squash-merged, pinned to the approved head, never enqueued")


# F
def closed(name, tried_enqueue=False, **kw):
    rc, out, log = run(**kw)
    names = ops(log)
    check(rc == 0 and "::warning::" in out and "merge" not in names
          and names.count("enqueue") == (1 if tried_enqueue else 0) and "added to the" not in out,
          f"{name}: a warning, no merge, {'one failed enqueue' if tried_enqueue else 'no enqueue'}, exit 0")
    return out, names


closed("F1 no base branch", base={})
out, names = closed("F2 no base repository", base={"ref": "main"})
check("queue" not in names, "F2b no base repository: the queue is not read")
closed("F3 the queue read fails (HTTP 502)", queue=(502, {"message": "bad gateway"}))
closed("F4 the queue read has errors", queue=(200, {"errors": [{"message": "Resource not accessible by integration"}]}))
closed("F5 the queue read has errors next to a null queue",
       queue=(200, {"data": {"repository": {"mergeQueue": None}}, "errors": [{"message": "partial"}]}))
closed("F6 the queue read has no repository", queue=(200, {"data": {"repository": None}}))
closed("F7 the queue read has no data", queue=(200, {}))
closed("F8 the queue read is not JSON", queue=(200, "<html>"))
closed("F9 a queue with no id", queue=(200, {"data": {"repository": {"mergeQueue": {}}}}))
out, names = closed("F10 the enqueue is refused", tried_enqueue=True, queue=QUEUE,
                    enqueue=(200, {"errors": [{"message": "Pull request is not mergeable"}]}))
check("Pull request is not mergeable" in out and names == ["get", "arm", "queue", "enqueue"],
      "F10b the refusal is named, no merge after it")
closed("F11 the enqueue fails (HTTP 502)", tried_enqueue=True, queue=QUEUE, enqueue=(502, {"message": "bad gateway"}))
closed("F12 the enqueue answer is not JSON", tried_enqueue=True, queue=QUEUE, enqueue=(200, "<html>"))
rc, out, log = run(arm=(200, {"errors": [{"message": "Auto-merge is not allowed for this repository"}]}), queue=QUEUE)
check(rc == 0 and ops(log) == ["get", "arm"] and "::warning::" in out,
      "F13 any refusal but clean status: no queue read, no enqueue, no merge (as before)")

# H
for hold in ("do-not-finish", "needs-owner", "needs-coordinator"):
    rc, out, log = run(queue=QUEUE, labels=("code-review", hold))
    check(rc == 0 and ops(log) == ["get"] and f"carries {hold}" in out,
          f"H1 {hold} under a queue: no arm, no queue read, no enqueue, no merge")

print(f"{'ALL PASS' if not FAILS else f'{len(FAILS)} FAILED'} (code-review v5.14.1)")
sys.exit(1 if FAILS else 0)
