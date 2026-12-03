"""code-review-v51216-tests.py -- the regression tests for code-review.yml
v5.12.16 (Tenant Agent order 14:05Z 11-27, trusted-firmware #1113): the
step `Re-arm auto-merge on the approved head` never arms, and never
squash-merges on a clean status, a PR carrying a hold label. v5.14.4
(owner decision 12-01): `needs-owner` is the only one; `do-not-finish` and
`needs-coordinator` are armed like any other label.

The step's run block is read out of the workflow and run under bash and jq
with lib.sh's load_token and curl stubbed; nothing reaches the network.

  H. A hold label: no arm call, no merge call, the labels named, exit 0.
  N. No hold label (other labels, a name that only starts like a hold): the
     arm call is made; a clean-status refusal still squash-merges.

Run: python3 -I code-review-v51216-tests.py [workflow]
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

FAKE_CURL = r'''#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
out = a[a.index("-o") + 1]
method = a[a.index("-X") + 1]
url = a[-1]
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write(method + " " + url + "\n")
r = json.load(open(os.environ["FAKE_RESP"]))
data = open(a[a.index("--data-binary") + 1][1:]).read() if "--data-binary" in a else ""
if method == "GET":
    body, code = r["pr"], 200
elif url.endswith("/graphql") and "mergeQueue(branch:" in data:
    # v5.14.1: the base branch's merge-queue read; none here.
    body, code = {"data": {"repository": {"mergeQueue": None}}}, 200
elif url.endswith("/graphql"):
    body, code = r["arm"], 200
else:
    body, code = {"sha": "m" * 40, "merged": True}, 200
open(out, "w").write(json.dumps(body))
sys.stdout.write(str(code))
'''


def fatal(msg):
    print(f"FATAL: {msg}")
    sys.exit(9)


def check(ok, what):
    print(("ok   " if ok else "FAIL ") + what)
    if not ok:
        FAILS.append(what)


def run_block():
    src = WORKFLOW.read_text()
    found = re.findall(r"\n      - name: Re-arm auto-merge on the approved head\n(.*?)(?=\n      - (?:name|uses): |\n      # |\Z)", src, re.S)
    if len(found) != 1:
        fatal(f"the re-arm step: found {len(found)} times, want 1")
    body = found[0].split("        run: |\n", 1)
    if len(body) != 2:
        fatal("the re-arm step has no run block")
    return "\n".join(l[10:] for l in body[1].split("\n")) + "\n"


BLOCK = run_block()


def run(labels, arm=None):
    pr = {"state": "open", "draft": False, "auto_merge": None, "node_id": "PR_1",
          "head": {"sha": SHA}, "base": {"ref": "main", "repo": {"full_name": "o/r"}}, "labels": [{"name": n} for n in labels]}
    with tempfile.TemporaryDirectory() as d:
        d = pathlib.Path(d)
        (d / "bin").mkdir()
        (d / "bin" / "curl").write_text(FAKE_CURL)
        (d / "bin" / "curl").chmod(0o755)
        (d / "lib.sh").write_text("load_token() { :; }\n")
        (d / "hdr").write_text("Authorization: Bearer x\n")
        (d / "resp.json").write_text(json.dumps({"pr": pr, "arm": arm or {"data": {"enablePullRequestAutoMerge": {"pullRequest": {"number": 7}}}}}))
        (d / "log").write_text("")
        (d / "step.sh").write_text(BLOCK)
        env = dict(os.environ, PATH=f"{d / 'bin'}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                   WORK=str(d), HDR=str(d / "hdr"), PR_NUM="7", EVENT_SHA=SHA,
                   REPO_API="https://api.github.com/repos/o/r", FORGE_API="https://api.github.com",
                   FAKE_LOG=str(d / "log"), FAKE_RESP=str(d / "resp.json"))
        p = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", str(d / "step.sh")],
                           env=env, capture_output=True, text=True, timeout=60)
        return p.returncode, p.stdout + p.stderr, (d / "log").read_text().splitlines()


# v5.14.4 (owner decision 12-01): needs-owner is the only hold.
for hold in ("needs-owner",):
    rc, out, log = run(["code-review", "task:ready", hold])
    check(rc == 0 and log == ["GET https://api.github.com/repos/o/r/pulls/7"] and f"carries {hold}" in out
          and "not armed" in out, f"H1 {hold}: no arm and no merge call, the label named, exit 0")
for lab in ("do-not-finish", "needs-coordinator"):
    rc, out, log = run(["code-review", "task:ready", lab])
    check(rc == 0 and any(l.endswith("/graphql") for l in log) and "armed to auto-merge" in out,
          f"H1 {lab}: no hold since v5.14.4, armed")
rc, out, log = run(["needs-owner", "needs-coordinator"])
check(rc == 0 and len(log) == 1 and "carries needs-owner;" in out, "H2 needs-owner beside needs-coordinator: only needs-owner named, one call")
rc, out, log = run(["needs-owner"], arm={"errors": [{"message": "Pull request is in clean status"}]})
check(rc == 0 and not any(l.startswith("PUT") for l in log), "H3 a hold on a PR GitHub reads clean: no squash merge")

rc, out, log = run(["code-review", "task:ready"])
check(rc == 0 and any(l.endswith("/graphql") for l in log) and "armed to auto-merge" in out, "N1 no hold label: armed")
rc, out, log = run(["needs-owner-review", "do-not-finish-later"])
check(rc == 0 and any(l.endswith("/graphql") for l in log), "N2 names that only start like a hold: armed")
rc, out, log = run([], arm={"errors": [{"message": "Pull request is in clean status"}]})
check(rc == 0 and any(l.startswith("PUT") and l.endswith("/pulls/7/merge") for l in log) and "squash-merged" in out,
      "N3 no hold, clean status: squash-merged as before")

print(f"{'ALL PASS' if not FAILS else f'{len(FAILS)} FAILED'}")
sys.exit(1 if FAILS else 0)
