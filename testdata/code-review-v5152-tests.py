"""code-review.yml v5.15.2: every label removal keeps the required check.

Run: python3 -I code-review-v5152-tests.py [path/to/code-review.yml]

v5.14.7 took `unlabeled` but skipped every job on a removal other than
`needs-owner`, so the newest check suite on the head had no
`Code Review (codex)`, a required check (go-xkms PR #2518, Codex round 4 P1;
review round 2 found the template missing the fix on go-luks2 #548).

J  The codex job's `if:` on GitHub, for a head in this repository, holds
   for every non-draft removal, and its name is the required one; on Gitea
   only the removal of `needs-owner` passes it.
G  Its concurrency group: a removal other than `needs-owner` is in the
   `code-review-gate-codex-<pr>-<sha>` group; the `needs-owner` removal,
   and every Gitea removal, in the review's group.
S  The guard step's `if:` (review or gate steps only): false for a removal
   other than `needs-owner`, true for the `needs-owner` removal of a ready
   PR; the gate step runs either way.
R  End to end on the job graph: a removal other than `needs-owner` runs the
   codex job as the gate alone (no review, no review-opencode), a
   `needs-owner` removal starts a review round; a fork head on GitHub runs
   the scope job and the hosted gate under the required name; on Gitea the
   scope job and the gate run, the review does not.
N  Every non-draft event of a head in this repository on GitHub, each
   removal included, carries exactly one job named `Code Review (codex)`.
V  The version line, the changelog entry and no IP address.

Expressions are evaluated by the v5.12.10 tests' evaluator (loaded through
code-review-v5130-tests.py). Nothing runs a shell or reaches the network.
"""
import copy
import importlib.util
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
WORKFLOW = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else HERE.parent / "code-review.yml"
REQUIRED = "Code Review (codex)"
SHA = "a" * 40
READY = ("code-review", "task:ready")
# Removals other than needs-owner: unrelated, routing and request labels.
OTHER = ("dept:software", "owner-resume", "code-review", "task:ready", "ci", "ci:full",
         "task:in-progress", "agent:opencode", "model:x", "effort:high", "needs-coordinator")
FAILS = []


def fatal(msg):
    print(f"FATAL: {msg}")
    sys.exit(9)


def check(ok, what):
    print(("ok   " if ok else "FAIL ") + what)
    if not ok:
        FAILS.append(what)


def load_v5130():
    spec = importlib.util.spec_from_file_location("code_review_v5130", HERE / "code-review-v5130-tests.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def unlabeled(v, label, labels=READY, fork=False, server=None):
    ctx = v.context("unlabeled", False, labels, label=label, fork=fork, server=server or v.GH)
    ctx["github"]["event_name"] = "pull_request_target"
    ctx["needs"]["scope"]["outputs"]["config"] = "false"
    ctx["needs"]["scope"]["outputs"]["deps"] = "false"
    # The codex job's route is its guard's output: a removal sets no route
    # (v5.12.10's helper reads agent:opencode as routed for a `labeled` event).
    ctx["needs"]["review"]["outputs"]["agent"] = ""
    return ctx


def review_group(v, ev, src):
    review = v.job_text(src, "review")
    m = re.search(r"\n    concurrency:\n      group: >-\n((?:        [^\n]*\n)+)", review)
    if not m:
        fatal("the codex job's concurrency group")
    return " ".join(l.strip() for l in m.group(1).splitlines())


def section_v(src):
    check(re.match(r"# code-review-template: v5\.(15\.([2-9]|\d\d+)|(1[6-9]|[2-9]\d)\.\d+) ", src) is not None,
          "V1 line 1 is v5.15.2 or later")
    head = src.split("\njobs:\n")[0]
    a, b = head.find("\n# v5.15.2 ("), head.find("\n# v5.15.1 (")
    check(0 <= a < b, "V2 the v5.15.2 changelog entry comes before v5.15.1's")
    entry = head[a:b]
    check("#2518" in entry and "go-luks2 #548" in entry and "code-review-v5152-tests.py" in entry,
          "V3 the entry names go-xkms #2518, go-luks2 #548 and this test file")
    check(re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", src) is None, "V4 the workflow holds no IP address")
    check(re.search(r"\bCA\b", entry) is None, "V5 the entry says Tenant Agent, never the abbreviation")


def section_j(src, v, ev):
    review = v.job_text(src, "review")
    cond = v.job_key(review, "if")
    for label in OTHER + ("needs-owner",):
        ctx = unlabeled(v, label)
        ctx["needs"]["scope"]["result"] = "skipped"  # a same-repository head skips the hosted scope job on GitHub
        runs = ev["truthy"](ev["evaluate"](cond, ctx, status=True)[0])
        name = v.folded_name(src, ctx, ev["evaluate"])
        check(runs and name == REQUIRED, f"J1 GitHub, {label} removed: the codex job's if holds, named {REQUIRED} ({runs}, {name!r})")
    for label, want in [(l, False) for l in OTHER] + [("needs-owner", True)]:
        ctx = unlabeled(v, label, server=v.GITEA)
        ctx["needs"]["scope"]["result"] = "success"
        runs = ev["truthy"](ev["evaluate"](cond, ctx, status=True)[0])
        check(runs == want, f"J2 Gitea, {label} removed: the codex job's if is {want} (got {runs})")
    ctx = unlabeled(v, "dept:software")
    ctx["github"]["event"]["pull_request"]["draft"] = True
    check(not ev["truthy"](ev["evaluate"](cond, ctx, status=True)[0]), "J3 a removal on a draft still runs no codex job")


def section_g(src, v, ev):
    gexpr = review_group(v, ev, src)
    for label in OTHER:
        g = ev["evaluate"](gexpr, unlabeled(v, label))[0]
        check(g == f"code-review-gate-codex-7-{SHA}", f"G1 GitHub, {label} removed: the gate-codex group (got {g!r})")
    g = ev["evaluate"](gexpr, unlabeled(v, "needs-owner"))[0]
    check(g == f"code-review-7-{SHA}", f"G2 GitHub, needs-owner removed: the review's group (got {g!r})")
    for label in ("dept:software", "needs-owner"):
        g = ev["evaluate"](gexpr, unlabeled(v, label, server=v.GITEA))[0]
        check(g == f"code-review-7-{SHA}", f"G3 Gitea, {label} removed: the review's group, as before (got {g!r})")
    for action, label, want in (("labeled", "dept:software", "gate-codex-"), ("labeled", "code-review", ""),
                                ("synchronize", None, "")):
        ctx = v.context(action, False, READY, label=label)
        g = ev["evaluate"](gexpr, ctx)[0]
        check(g == f"code-review-{want}7-{SHA}", f"G4 GitHub {action} {label or ''}: group unchanged (got {g!r})")


def section_s(src, v, ev):
    review = v.job_text(src, "review")
    guard_if = v.step_if(v.step_text(review, v.GUARD_STEP))
    gate_if = v.step_if(v.step_text(review, v.GATE_STEP))

    def holds(cond, ctx):
        if cond is None:
            return True
        sctx = copy.deepcopy(ctx)
        sctx["env"] = {"FORGE": "github"}
        outs = dict(sctx["needs"]["scope"]["outputs"])
        sctx["steps"] = {"code": {"outputs": outs}, "scope": {"outputs": outs}}
        return ev["truthy"](ev["evaluate"](cond, sctx, True)[0])
    check(guard_if is not None and "(github.event.action != 'unlabeled' || github.event.label.name == 'needs-owner')" in guard_if,
          "S1 the guard step's if holds the removal clause")
    for label in OTHER:
        ctx = unlabeled(v, label, labels=READY)
        check(not holds(guard_if, ctx) and holds(gate_if, ctx),
              f"S2 {label} removed from a ready PR: no guard (no review), the gate step runs")
    ctx = unlabeled(v, "needs-owner", labels=READY)
    check(holds(guard_if, ctx) and holds(gate_if, ctx), "S3 needs-owner removed from a ready PR: the guard runs (a review round)")
    ctx = unlabeled(v, "needs-owner", labels=("code-review",))
    check(not holds(guard_if, ctx) and holds(gate_if, ctx), "S4 needs-owner removed, task:ready off: the gate steps only")


def section_r(src, v, ev):
    jobs = v.jobs_of(src)

    def outcome(label, labels=READY, fork=False, server=None):
        ctx = unlabeled(v, label, labels=labels, fork=fork, server=server)
        ran = v.simulate(ev, jobs, copy.deepcopy(ctx))
        folded, did = v.fold_ran(src, copy.deepcopy(ctx), ran, ev["evaluate"], ev["truthy"])
        return ran, folded, did, v.names(ev, src, ctx)
    for label in OTHER:
        ran, folded, did, names = outcome(label)
        check(ran["review"] and did and names["review"] == REQUIRED and folded["gate"] and not folded["review"]
              and not ran["review-opencode"] and not ran["scope"] and not ran["gate"],
              f"R1 GitHub, {label} removed: the codex job is the gate alone, no review, no review-opencode ({ran}, {folded})")
        ran, folded, did, names = outcome(label, fork=True)
        check(ran["scope"] and ran["gate"] and not ran["review"] and names["gate"] == REQUIRED,
              f"R2 GitHub fork head, {label} removed: scope and the hosted gate run as {REQUIRED} ({ran})")
        ran, folded, did, names = outcome(label, server=v.GITEA)
        check(ran["scope"] and ran["gate"] and not ran["review"] and names["gate"] == REQUIRED,
              f"R3 Gitea, {label} removed: scope and the gate run as {REQUIRED}, no review ({ran})")
    ran, folded, did, names = outcome("needs-owner")
    check(ran["review"] and did and folded["review"] and folded["gate"] and names["review"] == REQUIRED,
          f"R4 GitHub, needs-owner removed: the codex job runs as {REQUIRED} and starts a review ({ran}, {folded})")
    ran, folded, did, names = outcome("needs-owner", server=v.GITEA)
    check(ran["scope"] and ran["review"] and ran["gate"], f"R5 Gitea, needs-owner removed: scope, review and gate run ({ran})")


def section_n(src, v, ev):
    jobs = v.jobs_of(src)
    cases = [(a, None) for a in ("opened", "reopened", "synchronize", "ready_for_review")]
    cases += [("labeled", l) for l in OTHER + ("needs-owner",)]
    cases += [("unlabeled", l) for l in OTHER + ("needs-owner",)]
    for action, label in cases:
        for labels in (READY, (), ("code-review",)):
            ctx = v.context(action, False, labels, label=label)
            ctx["github"]["event_name"] = "pull_request_target"
            ran = v.simulate(ev, jobs, copy.deepcopy(ctx))
            names = v.names(ev, src, ctx)
            req = [j for j in ran if ran[j] and names.get(j) == REQUIRED]
            check(len(req) == 1, f"N1 GitHub {action} {label or ''} labels={list(labels)}: one running job is {REQUIRED} ({req})")


def main():
    if not WORKFLOW.is_file():
        fatal(f"no workflow at {WORKFLOW}")
    src = WORKFLOW.read_text()
    v = load_v5130()
    ev = v.load_ev(WORKFLOW)
    section_v(src)
    section_j(src, v, ev)
    section_g(src, v, ev)
    section_s(src, v, ev)
    section_r(src, v, ev)
    section_n(src, v, ev)
    print(f"{'ALL PASS (code-review v5.15.2)' if not FAILS else f'{len(FAILS)} FAILED'}")
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
