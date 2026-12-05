"""Tests for code-review-template v5.12.18 (the Tenant Agent's 16:21Z order
(4), 11-29): the workflow concurrency group. On GitHub a `synchronize`,
`opened`, `reopened` or `ready_for_review` run is in one group per PR,
`code-review-pr-<n>`, with cancel-in-progress, so a newer head cancels the
PR's older run. A `labeled` run and every Gitea run are alone in a group
named by the run id (v5.9.4: no label may replace or cancel a pending
review). The group expression is read from code-review.yml and evaluated
here for each event:

  python3 -I software/templates/github-actions/testdata/code-review-v51218-tests.py
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CR = os.path.join(os.path.dirname(HERE), "code-review.yml")
failures = []

GITHUB = "https://github.com"
GITEA = "https://gitea.example"
HEAD_EVENTS = ("synchronize", "opened", "reopened", "ready_for_review")


def check(cond, msg):
    if not cond:
        failures.append(msg)


def workflow_group(text):
    m = re.search(r"\nconcurrency:\n  group: \$\{\{ (.*) \}\}\n  cancel-in-progress: (.*)\n", text)
    return (m.group(1), m.group(2)) if m else (None, None)


def evaluate(expr, ctx):
    """GitHub's && / || select a value as Python's and / or do; the
    expression uses only ==, !=, format() and github.* paths."""
    def path(name):
        return ctx[name]
    py = re.sub(r"format\('([^']*)', (github\.[a-z_.]+)\)",
                lambda m: repr(m.group(1).replace("{0}", str(path(m.group(2))))), expr)
    py = re.sub(r"(github\.[a-z_.]+) (==|!=) '([^']*)'",
                lambda m: repr((path(m.group(1)) == m.group(3)) == (m.group(2) == "==")), py)
    py = re.sub(r"github\.[a-z_.]+", lambda m: repr(path(m.group(0))), py)
    py = py.replace("&&", " and ").replace("||", " or ")
    return eval(py, {"__builtins__": {}})


def ctx(server, action, pr=7, run_id=1001, event="pull_request_target"):
    # v5.14.0: the group reads github.event_name (merge_group is alone).
    return {"github.server_url": server, "github.event.action": action, "github.event_name": event,
            "github.event.pull_request.number": pr, "github.run_id": run_id}


def job(text, name):
    m = re.search(rf"\n  {name}:\n(.*?)(?=\n  [a-z][a-z-]*:\n|\Z)", text, re.S)
    return m.group(1) if m else ""


def main():
    text = open(CR).read()
    # v5.13.0: line 1 moves on; V1 accepts v5.12.18 or a later version (V2 still
    # requires the v5.12.18 entry).
    check(re.match(r"# code-review-template: (v5\.12\.(1[89]|[2-9]\d)|v5\.(1[3-9]|[2-9]\d)\.\d+) --", text) is not None,
          "V1 the header names v5.12.18 or later")
    check("# v5.12.18 (2026-11-29, Tenant Agent order 16:21Z (4)" in text, "V2 the header has the v5.12.18 entry")

    expr, cancel = workflow_group(text)
    check(expr is not None, "G0 the workflow-level concurrency group is not found")
    if expr is None:
        return
    # v5.14.9 (ci-template v1.81): false on merge_group, true on synchronize
    # only (ci-v181-tests.py part K).
    check(cancel == "${{ github.event_name != 'merge_group' && github.event.action == 'synchronize' }}",
          f"G0 cancel-in-progress is v5.14.9's expression, got {cancel!r}")

    # G1: every head-changing event on GitHub is in the PR's group.
    for a in HEAD_EVENTS:
        g = evaluate(expr, ctx(GITHUB, a))
        check(g == "code-review-pr-7", f"G1 {a} on GitHub: group {g!r}, want code-review-pr-7")
    # G2: two runs of one PR, another run id, share it (the newer cancels).
    check(evaluate(expr, ctx(GITHUB, "synchronize", run_id=1)) ==
          evaluate(expr, ctx(GITHUB, "synchronize", run_id=2)),
          "G2 two synchronize runs of one PR share the group")
    # G3: another PR is another group.
    check(evaluate(expr, ctx(GITHUB, "synchronize", pr=7)) !=
          evaluate(expr, ctx(GITHUB, "synchronize", pr=8)),
          "G3 two PRs never share a group")
    # G4: a labeled run is alone (v5.9.4): never the PR's group, never another run's.
    lab = evaluate(expr, ctx(GITHUB, "labeled", run_id=1002))
    check(lab == "code-review-run-1002", f"G4 labeled on GitHub: group {lab!r}, want code-review-run-1002")
    for a in HEAD_EVENTS + ("labeled",):
        other = evaluate(expr, ctx(GITHUB, a, run_id=1003))
        check(lab != other, f"G4 a labeled run shares a group with a {a} run ({lab!r})")
    # G5: Gitea, every event, is alone.
    for a in HEAD_EVENTS + ("labeled",):
        g = evaluate(expr, ctx(GITEA, a, run_id=55))
        check(g == "code-review-run-55", f"G5 {a} on Gitea: group {g!r}, want code-review-run-55")

    # T: the triggers. No push (no main run is ever in the group); labeled
    # is still a trigger, so G4 guards a live case.
    on = re.search(r"\non:\n(.*?)\n\n", text, re.S)
    on = on.group(1) if on else ""
    check("push:" not in on, "T1 code-review.yml has no push trigger")
    # v5.14.7: `unlabeled` too (an unlabeled run is alone: code-review-v5147-tests.py).
    check(re.search(r"types: \[opened, reopened, synchronize, labeled, (unlabeled, )?ready_for_review\]", on) is not None,
          "T2 the pull_request_target types are unchanged (v5.14.7: unlabeled added)")

    # J: the job-level groups and the supersede job are unchanged.
    check("\n  supersede:\n" in text, "J1 the supersede job (v5.12.8) stays")
    rv = job(text, "review")
    # v5.13.0: the review group gains a GitHub-only `gate-codex-` infix for a
    # labeled event that requests no review (code-review-v5130-tests.py);
    # every other event's group is v5.12.2's, still not cancelling.
    # v5.15.2 (go-xkms PR #2518): a removal other than needs-owner takes the
    # infix too (code-review-v5130-tests.py G1, code-review-v5152-tests.py).
    check("${{ format('code-review-{0}{1}-{2}',\n" in rv
          and ("&& !startsWith(github.event.label.name, 'effort:') && 'gate-codex-' || '',\n        github.event.pull_request.number, github.event.pull_request.head.sha) }}\n      cancel-in-progress: false" in rv
               or "|| (github.event.action == 'unlabeled' && github.event.label.name != 'needs-owner'))\n        && 'gate-codex-' || '',\n        github.event.pull_request.number, github.event.pull_request.head.sha) }}\n      cancel-in-progress: false" in rv),
          "J2 the review job's per-PR-and-head group, not cancelling, is unchanged")
    gt = job(text, "gate")
    check("format('code-review-gate-{0}-{1}', github.event.pull_request.number, github.event.pull_request.head.sha) }}\n      cancel-in-progress: true" in gt,
          "J3 the gate's per-PR-and-head cancelling group is unchanged")
    check("\n    concurrency:" not in job(text, "scope"), "J4 the scope job has no group (v5.12.3)")


main()
if failures:
    for f in failures:
        print("FAIL:", f)
    sys.exit(1)
print("ALL PASS (code-review v5.12.18)")
