"""code-review-v5145-tests.py -- the regression tests for code-review.yml
v5.14.5 (owner decisions of 2026-12-01 and 12-02): five review rounds, no
`needs-coordinator`, and a gate that names the true cause of no approval.

  V. Version: line 1 is v5.14.5 or later, with its changelog entry.
  R. The round limit is 5: with one to four rounds done, an unchanged head
     is reviewed as the next round, "of 5"; with five done and no standing
     approval, an unchanged head ends skip=round-limit, red, its verdict
     standing; a moved head is round 6; a leftover `needs-coordinator`
     changes none of it; COORDINATOR_TURNS is gone.
  N. No line of code (outside comments) names `needs-coordinator`; a
     person's removal of `needs-owner` resumes the count at the limit with
     a leftover `needs-coordinator` on; the posting step takes only
     `owner-resume` off.
  G. Both gates, end to end against a fake forge, with no verdict on the
     head: `task:in-progress` names the claim and how to clear it (take it
     off, then re-apply task:ready), never "label the PR code-review and
     task:ready"; a missing request label is named; a standing rejection on
     another head with this head's review key (patch-id and hunk lines of
     the compare diff) names skip=same-patch; a rejection of another patch,
     an approval of the same patch or an unreadable diff does not; this
     run's guard skip= reason (GUARD_SKIP) is named; a failed review job
     names its guard's skip= reason; a code change off a row, fix or revert
     branch names that; an approved head under `task:in-progress` still
     passes. The two gate copies are equal, and GUARD_SKIP is wired from
     the guard (folded) and the review job's `skip` output (hosted).

The steps are read out of the workflow and run under bash, jq and git
against a fake forge (a `curl` on PATH that answers from canned bodies,
by path and by Accept header). Nothing reaches the network.

Run: python3 -I code-review-v5145-tests.py [workflow]
"""
import json
import os
import pathlib
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
WORKFLOW = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else HERE.parent / "code-review.yml"
FAILS = []
HEAD = "a" * 40
BASE = "b" * 40
OLD = "c" * 40
REVIEWER = "codex-reviewer[bot]"
API = "https://api.github.test/repos/o/r"
REPO = "o/r"
GATE = "Require a Codex approval of the head, or a no-review change"
GUARD = "Check the container, the request, the head and any standing verdict"
OLD_MSG = "label the PR code-review and task:ready (ruling 589)\" ;;"


def fatal(msg):
    print(f"FATAL: {msg}")
    sys.exit(9)


def check(ok, what):
    print(("ok   " if ok else "FAIL ") + what)
    if not ok:
        FAILS.append(what)


def once(pattern, text, what):
    found = re.findall(pattern, text, re.S)
    if len(found) != 1:
        fatal(f"{what}: found {len(found)} times, want 1")
    return found[0]


def job(src, name):
    return once(r"\n  " + re.escape(name) + r":\n(.*?)(?=\n  [a-z][a-z0-9-]*:\n|\Z)", src, f"the job '{name}'")


def step(text, name):
    return once(r"\n      - name: " + re.escape(name) + r"\n(.*?)(?=\n      - (?:name|uses): |\n      # |\Z)",
                text, f"the step '{name}'")


def run_script(text):
    body = once(r"\n        run: \|\n(.*)", "\n" + text, "a run block")
    lines = []
    for line in body.split("\n"):
        if line.strip() and not line.startswith("          "):
            break
        lines.append(line[10:])
    return "\n".join(lines) + "\n"


def env_value(src, name):
    return once(r"\n  " + name + r": '([^']*)'\n", src, f"the workflow env {name}")


def dedent10(text):
    return "\n".join(l[10:] if l.startswith("          ") else l for l in text.split("\n"))


# The fake forge: routes by path; a request with `Accept: application/vnd.github.diff`
# is looked up as "DIFF <path>".
FAKE_CURL = r'''import fnmatch, json, os, sys
args = sys.argv[1:]
out = fmt = url = None
diff = False
i = 0
while i < len(args):
    a = args[i]
    if a in ("-o", "-w", "-X", "-H", "--proto", "--max-time", "--retry", "--data-binary"):
        if a == "-o": out = args[i + 1]
        elif a == "-w": fmt = args[i + 1]
        elif a == "-H" and args[i + 1].lower() == "accept: application/vnd.github.diff": diff = True
        i += 2
        continue
    if not a.startswith("-"):
        url = a
    i += 1
base = os.environ["FAKE_BASE"]
path = url[len(base):] if url.startswith(base) else url
key = ("DIFF " if diff else "") + path
with open(os.environ["FAKE_LOG"], "a") as log:
    log.write(key + "\n")
code, body = 404, '{"message":"no route"}'
for glob, c, b in json.loads(os.environ["FAKE_ROUTES"]):
    if fnmatch.fnmatchcase(key, glob):
        code, body = c, b
        break
if out:
    open(out, "w").write(body)
else:
    sys.stdout.write(body)
if fmt:
    sys.stdout.write(str(code))
'''


def run_fake(script, routes, env_extra):
    with tempfile.TemporaryDirectory() as d:
        tmp = pathlib.Path(d)
        bin_dir = tmp / "bin"
        bin_dir.mkdir()
        (tmp / "fake_curl.py").write_text(FAKE_CURL)
        (bin_dir / "curl").write_text(f'exec python3 -I {shlex.quote(str(tmp / "fake_curl.py"))} "$@"\n')
        (bin_dir / "curl").chmod(0o755)
        log = tmp / "requests.log"
        log.write_text("")
        outf = tmp / "out"
        outf.write_text("")
        env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": str(tmp), "FAKE_LOG": str(log),
               "FAKE_ROUTES": json.dumps(routes), "FAKE_BASE": API, "FORGE": "github",
               "REPO_API": API, "PR_NUM": "7", "GITHUB_OUTPUT": str(outf), "GH_API_TOKEN": "fake"}
        env.update(env_extra)
        r = subprocess.run(["bash", "-c", script], cwd=tmp, env=env, capture_output=True, text=True, timeout=120)
        return r.returncode, r.stdout + r.stderr, log.read_text().splitlines()


# --- the review key, as the guard computes it -----------------------------------

DIFF = ("diff --git a/pkg/x.go b/pkg/x.go\nindex 1111111..2222222 100644\n--- a/pkg/x.go\n+++ b/pkg/x.go\n"
        "@@ -10,3 +10,3 @@ func X() int {\n \ta := 1\n-\tb := 2\n+\tb := 3\n \treturn a + b\n")
DIFF_OTHER = DIFF.replace("b := 3", "b := 4")


def review_key(diff):
    with tempfile.TemporaryDirectory() as d:
        f = os.path.join(d, "d")
        open(f, "w").write(diff)
        p = subprocess.run(["bash", "-c", "git patch-id --verbatim < \"$1\" | awk 'NR == 1 {print $1}'", "_", f],
                           capture_output=True, text=True, cwd=d).stdout.strip()
        x = subprocess.run(["bash", "-c", "awk '/^diff --git / { f = $NF; next }\n/^@@ / { print f \"\\t\" $0 }' \"$1\""
                            " | sha1sum | awk '{print $1}'", "_", f], capture_output=True, text=True, cwd=d).stdout.strip()
    if not re.fullmatch(r"[0-9a-f]{40}", p or "") or not re.fullmatch(r"[0-9a-f]{40}", x or ""):
        fatal(f"cannot compute the review key of the fixture ({p!r}, {x!r})")
    return p, x


def marker(head, p, x, rnd):
    return f"<!-- codex-review:verdict head={head} patch={p} ctx={x} round={rnd} -->\n## Codex review: x\n"


# --- the sections ------------------------------------------------------------

def section_v(src):
    m = re.match(r"# code-review-template: v5\.(14\.(\d+)|(1[5-9]|[2-9]\d)\.\d+) ", src)
    check(m is not None and (m.group(2) is None or int(m.group(2)) >= 5), "V1 line 1 is v5.14.5 or later")
    head = src.split("\njobs:\n", 1)[0]
    check("\n# v5.14.5 (" in head and "code-review-v5145-tests.py" in head, "V2 the header has the v5.14.5 changelog entry")


def round_block(src):
    a = src.index("          # THE ROUND LIMIT (v5.9.8")
    b = src.index('echo "Codex round $round of $limit on PR $PR_NUM."', a)
    b = src.index("\n", b)
    return dedent10(src[a:b])


def run_rounds(block, hist, labels, sha, timeline=()):
    with tempfile.TemporaryDirectory() as tmp:
        out_file = os.path.join(tmp, "out")
        open(out_file, "w").close()
        script = ("set -euo pipefail\n"
                  "die() { echo \"die: $*\"; exit 9; }\n"
                  "relabel() { echo \"relabel $*\" >> \"$WORK/relabels\"; }\n"
                  "api_all() { printf '%s' \"$TL\"; }\n"
                  "api() { echo \"api called\"; exit 8; }\n" + block + "\n")
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GITHUB_OUTPUT": out_file, "WORK": tmp,
               "labels": json.dumps(labels), "hist": json.dumps(hist), "TL": json.dumps(list(timeline)),
               "EVENT_ACTION": "synchronize", "EVENT_LABEL": "", "REVIEWER": "codex", "PR_NUM": "5",
               "EVENT_SHA": sha, "FORGE": "github"}
        r = subprocess.run(["bash", "-c", script], cwd=tmp, env=env, capture_output=True, text=True, timeout=60)
        rl = os.path.join(tmp, "relabels")
        relabels = open(rl).read() if os.path.exists(rl) else ""
        outs = dict(l.split("=", 1) for l in open(out_file).read().splitlines() if "=" in l)
        return r.returncode, r.stdout + r.stderr, outs, relabels


def verdict(rid, head, rnd, state="REQUEST_CHANGES", stands=True):
    return {"id": rid, "commit_id": head, "body": "", "head": head, "at": f"2026-12-01T16:0{rid % 10}:00Z",
            "stands": stands, "state": state, "patch": "", "ctx": "", "round": rnd, "resume": ""}


def rounds(n, last):
    """n rejected rounds, each on its own head, the latest on `last`."""
    return [verdict(i, "%040x" % i, i) for i in range(1, n)] + [verdict(n, last, n)]


def section_r(src):
    block = round_block(src)
    A, B = "a" * 40, "e" * 40
    for n in range(1, 5):
        rc, out, o, rl = run_rounds(block, rounds(n, A), ["code-review", "task:ready"], A)
        check(rc == 0 and o.get("round") == str(n + 1) and o.get("limit") == "5" and "skip" not in o
              and f"Codex round {n + 1} of 5" in out,
              f"R1 {n} round(s) rejected, the same head: round {n + 1} of 5 runs ({rc}, {o})")
    rc, out, o, rl = run_rounds(block, rounds(5, A), ["code-review", "task:ready"], A)
    check(rc == 1 and o.get("skip") == "round-limit" and "round" not in o and not rl
          and "round limit of 5 rounds" in out and "verdict stands" in out,
          f"R2 five rounds rejected, the same head: skip=round-limit, red, the verdict stands, no label ({rc}, {o})")
    rc, out, o, rl = run_rounds(block, rounds(5, A), ["code-review", "task:ready"], B)
    check(rc == 0 and o.get("round") == "6" and "new round by right" in out,
          f"R3 five rounds rejected, the head moved: round 6 by right ({rc}, {o})")
    nc = ["code-review", "task:ready", "needs-coordinator"]
    rc, out, o, rl = run_rounds(block, rounds(4, A), nc, A)
    check(rc == 0 and o.get("round") == "5" and o.get("limit") == "5",
          f"R4 a leftover needs-coordinator, four rounds: round 5 of 5, the limit unchanged ({rc}, {o})")
    rc, out, o, rl = run_rounds(block, rounds(5, A), nc, A)
    check(rc == 1 and o.get("skip") == "round-limit" and not rl,
          f"R5 a leftover needs-coordinator, five rounds: skip=round-limit, nothing raised ({rc}, {o})")
    rc, out, o, rl = run_rounds(block, rounds(4, A)[:3] + [verdict(4, A, 4, "APPROVED")], ["code-review"], A)
    check(rc == 0 and o.get("round") == "5", f"R6 a standing approval at round 4: the next round runs ({rc}, {o})")
    at5 = rounds(4, A) + [verdict(5, A, 5, "APPROVED", stands=False)]
    rc, out, o, rl = run_rounds(block, at5, ["code-review"], A)
    check(rc == 1 and o.get("skip") == "round-limit", f"R7 round 5 dismissed, the same head: skip=round-limit ({rc}, {o})")
    guard = run_script(step(job(src, "review"), GUARD))
    check(guard.count("\nlimit=5\n") == 1 and "limit=2" not in guard and "last_round" not in guard,
          "R8 the guard sets limit=5 once; no limit=2, no last_round")
    customize = once(r"\n# CUSTOMIZE, per repo[^\n]*\n(.*?)\n#\n", src, "the CUSTOMIZE block")
    check("COORDINATOR_TURNS" not in src.split("\njobs:\n", 1)[0].split("\nenv:\n", 1)[1]
          and "COORDINATOR_TURNS" not in src.split("\njobs:\n", 1)[1] and "COORDINATOR_TURNS" not in customize,
          "R9 COORDINATOR_TURNS is gone from the env, the jobs and CUSTOMIZE")


def section_n(src):
    code = [l for l in src.split("\n") if not l.lstrip().startswith("#")]
    hits = [l.strip() for l in code if "needs-coordinator" in l]
    check(not hits, f"N1 no line of code names needs-coordinator ({hits[:3]})")
    block = round_block(src)
    A = "a" * 40
    unl = {"event": "unlabeled", "label": {"name": "needs-owner"}, "created_at": "2026-12-01T17:00:00Z",
           "actor": {"login": "a-person", "type": "User"}}
    for labels in (["code-review"], ["code-review", "needs-coordinator"]):
        rc, out, o, rl = run_rounds(block, rounds(5, A), labels, A, timeline=[unl])
        check(rc == 0 and o.get("round") == "1" and "owner resumed" in out,
              f"N2 five rounds, a person took needs-owner off after the latest verdict, labels {labels}: round 1 ({rc}, {o})")
    rc, out, o, rl = run_rounds(block, rounds(5, A), ["code-review", "needs-coordinator"], A)
    check(rc == 1 and o.get("skip") == "round-limit" and "needs-coordinator" not in out
          and "nothing records the owner resuming it" in out,
          f"N3 five rounds, no evidence: the count stands, the message names no needs-coordinator ({rc})")
    post = step(job(src, "review"), "Post the verdict")
    tail = once(r"\n(          if \[ \"\$OWNER_RESUME\" = label \]; then\n            relabel \"\" owner-resume\n.*?\n          fi\n)",
                post, "the posting step's owner-resume block")
    for resume, event, want in (("label", "APPROVED", ["owner-resume"]), ("", "APPROVED", []), ("", "REQUEST_CHANGES", [])):
        r = subprocess.run(["bash", "-c", "set -euo pipefail\nrelabel() { echo \"drop=[$2]\"; }\n" + dedent10(tail)],
                           env={"PATH": "/usr/bin:/bin", "OWNER_RESUME": resume, "PR_NUM": "7", "ROUND": "1",
                                "event": event}, capture_output=True, text=True)
        got = re.findall(r"drop=\[([^\]]*)\]", r.stdout)
        check(r.returncode == 0 and got == want, f"N4 posting, OWNER_RESUME={resume!r}, {event}: takes off {want} ({got})")
    check(not re.search(r'relabel "[^"]*" needs-coordinator', src), "N5 no relabel call names needs-coordinator")


def section_g(src):
    for tool in ("jq", "bash", "grep", "git", "sha1sum", "python3"):
        if shutil.which(tool) is None:
            fatal(f"{tool} is not on PATH")
    review, gate_job = job(src, "review"), job(src, "gate")
    folded_step, hosted_step = step(review, GATE), step(gate_job, GATE)
    hosted, folded = run_script(hosted_step), run_script(folded_step)
    check(hosted.rstrip() == folded.rstrip(), "G0 the hosted and the folded gate steps are equal")
    check(OLD_MSG not in hosted, "G0 no gate ends every unapproved head with the old label message")
    check("          GUARD_SKIP: ${{ steps.guard.outputs.skip }}\n" in folded_step,
          "G0 the folded gate reads GUARD_SKIP from its job's guard")
    check("      GUARD_SKIP: ${{ needs.review.outputs.skip }}\n" in gate_job,
          "G0 the hosted gate reads GUARD_SKIP from the review job")
    check("      skip: ${{ steps.guard.outputs.skip }}\n" in review.split("\n    steps:\n", 1)[0],
          "G0 the review job outputs the guard's skip")

    env = {k: env_value(src, k) for k in ("NON_CODE_PATHS", "REVIEWED_PATHS", "CONFIG_ONLY_EXCLUDE", "ROW_BRANCH", "FIX_BRANCH", "TRUSTED_AUTHORS", "TRUSTED_PR",
                                          "DEPENDENCY_BOT", "DEPENDENCY_PATHS", "DEPENDENCY_UPDATE",
                                          "DEPENDENCY_BOT_ID", "DEPENDENCY_COMMITTER", "DEPENDENCY_COMMITTER_ID")}
    genv = dict(env, REVIEWER=REVIEWER, EVENT_SHA=HEAD, BASE_SHA=BASE, BASE_REF="main", GITHUB_RUN_ID="77",
                SCOPE_RESULT="success", REVIEW_RESULT="skipped", HEAD_REF="row/12-thing", GUARD_SKIP="")
    P, X = review_key(DIFF)
    Po, Xo = review_key(DIFF_OTHER)

    def live_pr(labels):
        return {"state": "open", "draft": False, "head": {"sha": HEAD, "repo": {"full_name": REPO}},
                "base": {"ref": "main", "repo": {"full_name": REPO}}, "user": {"login": "o-agent[bot]", "id": 4242},
                "labels": [{"name": l} for l in labels], "commits": 1}

    def rv(rid, head, state, body="ok", dismissed=False):
        r = {"id": rid, "state": state, "commit_id": head, "user": {"login": REVIEWER},
             "submitted_at": f"2026-12-01T0{rid % 10}:00:00Z", "body": body}
        if dismissed:
            r["dismissed"] = True
        return r

    def gate(script, labels, reviews=(), diff=(200, DIFF), **over):
        files = [{"filename": "pkg/x.go", "status": "modified"}]
        routes = [["DIFF /compare/*", diff[0], diff[1]], ["/pulls/7/files?*page=1*", 200, json.dumps(files)],
                  ["/pulls/7/files?*", 200, "[]"],
                  [f"/compare/{BASE}...{HEAD}", 200, json.dumps({"files": [{"filename": "pkg/x.go", "status": "modified"}]})],
                  ["/actions/runs/77", 200, json.dumps({"workflow_id": 5})],
                  ["/actions/workflows/5/runs?*", 200, json.dumps({"workflow_runs": [], "total_count": 0})],
                  ["/pulls/7/reviews?*page=1", 200, json.dumps(list(reviews))], ["/pulls/7/reviews?*", 200, "[]"],
                  ["/pulls/7", 200, json.dumps(live_pr(labels))]]
        rc, out, reqs = run_fake(script, routes, dict(genv, **over))
        return rc, out, reqs

    ready = ("code-review", "task:ready")
    claimed = ready + ("task:in-progress",)
    for name, script in (("hosted", hosted), ("folded", folded)):
        rc, out, _ = gate(script, claimed)
        check(rc == 3 and "task:in-progress" in out and "skip=claimed" in out and "take task:in-progress off" in out
              and "re-apply task:ready" in out and "label the PR" not in out,
              f"G1 {name}: code-review, task:ready and task:in-progress, no approval: names the claim and how to clear it (rc={rc}, {out[-400:]})")
        rc, out, _ = gate(script, ("code-review",))
        check(rc == 3 and "label the PR task:ready (ruling 589)" in out,
              f"G2 {name}: task:ready missing: names it (rc={rc})")
        rc, out, _ = gate(script, ())
        check(rc == 3 and "label the PR code-review and task:ready (ruling 589)" in out,
              f"G3 {name}: both request labels missing: names both (rc={rc})")
        same = [rv(1, OLD, "CHANGES_REQUESTED", marker(OLD, P, X, 1))]
        # v5.16.0 (ruling 590): a change request stands across heads, so a
        # standing rejection on an older head fails the gate before the
        # same-patch reason is read (G4, G5, G8, G9). The same-patch reason
        # is reached only when the same login's later verdict on another
        # patch released it and the head is back on the rejected patch (G4b).
        STANDS = f"requested changes on {OLD}, standing on {HEAD}: no approval releases it (ruling 590)"
        rc, out, reqs = gate(script, ready, same)
        check(rc == 3 and STANDS in out and "skip=same-patch" not in out and "label the PR" not in out
              and not any(r.startswith("DIFF ") for r in reqs),
              f"G4 {name}: a standing rejection of the same patch on an older head: the change request stands, no diff read (rc={rc}, {out[-400:]})")
        OTHER = "d" * 40
        rc, out, reqs = gate(script, ready, same + [rv(2, OTHER, "APPROVED", marker(OTHER, Po, Xo, 2))])
        check(rc == 3 and "no approval releases it" not in out and f"requested changes on {OLD}" in out
              and "skip=same-patch" in out and "push a change that addresses those findings" in out
              and f"DIFF /compare/{BASE}...{HEAD}" in reqs,
              f"G4b {name}: released by a later approval of another patch, the head back on the rejected patch: names skip=same-patch (rc={rc}, {out[-400:]})")
        rc, out, _ = gate(script, ready, [rv(1, OLD, "CHANGES_REQUESTED", marker(OLD, Po, Xo, 1))])
        check(rc == 3 and "skip=same-patch" not in out and STANDS in out,
              f"G5 {name}: a rejection of another patch: not same-patch, the change request stands (rc={rc})")
        rc, out, _ = gate(script, ready, same + [rv(2, OLD, "APPROVED", marker(OLD, P, X, 2))])
        check(rc == 3 and "skip=same-patch" not in out,
              f"G6 {name}: the latest verdict of the same patch is an approval (carried, not refused): not same-patch (rc={rc})")
        rc, out, _ = gate(script, ready, [rv(1, OLD, "CHANGES_REQUESTED", marker(OLD, P, X, 1), dismissed=True)])
        check(rc == 3 and "skip=same-patch" not in out, f"G7 {name}: a dismissed rejection of the same patch: not same-patch (rc={rc})")
        rc, out, _ = gate(script, ready, same, diff=(422, '{"message":"too large"}'))
        check(rc == 3 and "skip=same-patch" not in out and STANDS in out,
              f"G8 {name}: no diff from the forge: no same-patch claim, the change request stands (rc={rc})")
        rc, out, reqs = gate(script, ready, same, FORGE="gitea")
        check(rc == 3 and "skip=same-patch" not in out and STANDS in out
              and not any(r.startswith("DIFF ") for r in reqs),
              f"G9 {name}: Gitea computes no review key: no diff read, no same-patch claim, the change request stands (rc={rc}, {out[-300:]})")
        rc, out, _ = gate(script, ready, GUARD_SKIP="claimed")
        check(rc == 3 and "skip=claimed" in out and "re-apply task:ready" in out,
              f"G10 {name}: this run's guard ended skip=claimed (the label gone since): names the claim (rc={rc})")
        rc, out, _ = gate(script, ready, GUARD_SKIP="stale")
        check(rc == 3 and "skip=stale" in out and "the run for the new head reviews it" in out,
              f"G11 {name}: this run's guard ended skip=stale: names it (rc={rc})")
        rc, out, _ = gate(script, ready, REVIEW_RESULT="failure", GUARD_SKIP="same-patch")
        check(rc == 3 and "review job failed" in out and "skip=same-patch" in out,
              f"G12 {name}: the review job failed at the guard, skip=same-patch: names it (rc={rc})")
        rc, out, _ = gate(script, ready, REVIEW_RESULT="failure", GUARD_SKIP="round-limit")
        check(rc == 3 and "review job failed" in out and "skip=round-limit" in out and "push a new head" in out,
              f"G13 {name}: the review job failed at the guard, skip=round-limit: names it (rc={rc})")
        rc, out, _ = gate(script, ready, REVIEW_RESULT="failure")
        check(rc == 3 and "review job failed" in out and "skip=" not in out,
              f"G14 {name}: the review job failed past the guard: the failure alone (rc={rc})")
        rc, out, _ = gate(script, claimed, HEAD_REF="feature/thing")
        check(rc == 3 and "not a SPEC row PR" in out and "fix/<slug> or revert/<sha12>" in out,
              f"G15 {name}: a code change on a branch that is not a row, fix or revert branch: names it (rc={rc})")
        rc, out, _ = gate(script, claimed, [rv(1, HEAD, "APPROVED")])
        check(rc == 0 and "approved" in out, f"G16 {name}: an approved head under task:in-progress still passes (rc={rc}, {out[-300:]})")
        rc, out, _ = gate(script, ready, [rv(1, HEAD, "CHANGES_REQUESTED")])
        check(rc == 3 and f"requested changes on {HEAD}" in out, f"G17 {name}: a rejection of the head is named as before (rc={rc})")
        rc, out, _ = gate(script, ready)
        check(rc == 3 and "no Codex review of this head has reported" in out and "label the PR" not in out,
              f"G18 {name}: both request labels on, nothing else: no review reported, never a label it carries (rc={rc})")


def main():
    if not WORKFLOW.is_file():
        fatal(f"no workflow at {WORKFLOW}")
    src = WORKFLOW.read_text()
    section_v(src)
    section_r(src)
    section_n(src)
    section_g(src)
    print(f"{'ALL PASS' if not FAILS else f'{len(FAILS)} FAILED'} (code-review v5.14.5)")
    sys.exit(1 if FAILS else 0)


main()
