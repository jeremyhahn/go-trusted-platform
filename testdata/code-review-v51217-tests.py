"""code-review-v51217-tests.py -- the regression tests for code-review.yml
v5.12.17 (owner ruling via the Tenant Agent 14:38Z 11-29, "we should allow
code reviews for fix branches"): a head in this repository on `fix/<slug>`
or a main-fix branch (`revert/<sha12>`) is in review scope like a row
branch; a fork head is not; nothing else in the scope changes.

The v5.12.14 suite's fake forge, step reader and expression evaluator are
loaded from code-review-v51214-tests.py (its main() is not run). The scope
step, the review job's `if:` and the gate step are read out of the workflow
and run under bash and jq; nothing reaches the network.

  S. The scope step's `row` output: row branch, fix branch, main-fix branch,
     fork head on a fix branch, look-alike branches, docs-only.
  J. The review job's condition: a labelled code PR on a fix branch runs
     the review; a fork head never does.
  G. The gate: code on a fix branch goes past the row check to the Codex
     verdict; a fork head on a fix branch is refused as before; a docs-only
     fix branch passes with no review; a row branch is unchanged.

Run: python3 -I code-review-v51217-tests.py [workflow]
"""
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
BASE_SUITE = HERE / "code-review-v51214-tests.py"
src_text = BASE_SUITE.read_text()
if not src_text.rstrip().endswith("\nmain()"):
    print("FATAL: code-review-v51214-tests.py does not end in main()")
    sys.exit(9)
h = {"__file__": str(BASE_SUITE), "__name__": "v51214"}
exec(compile(src_text.rstrip()[: -len("main()")], str(BASE_SUITE), "exec"), h)

WORKFLOW = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else HERE.parent / "code-review.yml"
FAILS = h["FAILS"]
check, job, step, run_script, env_value = h["check"], h["job"], h["step"], h["run_script"], h["env_value"]
run_fake, scope_routes, gate_routes, context = h["run_fake"], h["scope_routes"], h["gate_routes"], h["context"]
evaluate, truthy, key = h["evaluate"], h["truthy"], h["key"]
HEAD, BASE, REVIEWER = h["HEAD"], h["BASE"], h["REVIEWER"]
SHA12 = "0123456789ab"


def main():
    src = WORKFLOW.read_text()
    # v5.13.0: v5.13 and later count too.
    check(re.match(r"# code-review-template: (v5\.12\.(1[7-9]|[2-9][0-9])|v5\.(1[3-9]|[2-9]\d)\.\d+) ", src) is not None,
          "V the template is v5.12.17 or later")
    fix_branch = env_value(src, "FIX_BRANCH")
    base_env = {"NON_CODE_PATHS": env_value(src, "NON_CODE_PATHS"), "REVIEWED_PATHS": env_value(src, "REVIEWED_PATHS"),
                "CONFIG_ONLY_EXCLUDE": env_value(src, "CONFIG_ONLY_EXCLUDE"), "ROW_BRANCH": env_value(src, "ROW_BRANCH"),
                "FIX_BRANCH": fix_branch, "TRUSTED_AUTHORS": env_value(src, "TRUSTED_AUTHORS"),
                "TRUSTED_PR": env_value(src, "TRUSTED_PR")}

    # S: the scope step's row output.
    scope = run_script(step(job(src, "scope"), "Does the change touch code, and is it a SPEC row PR?"))
    cases = (
        ("row/12-thing", False, "true", "a row branch"),
        ("row/12-thing", True, "true", "a row branch from a fork (unchanged: the review job's if: excludes it)"),
        ("fix/xkey-sec", False, "true", "a fix branch in this repository"),
        ("fix/a.b_c-1", False, "true", "a fix branch with dots, underscores and digits"),
        (f"revert/{SHA12}", False, "true", "a main-fix revert branch in this repository"),
        ("fix/xkey-sec", True, "false", "a fork head on a fix branch"),
        (f"revert/{SHA12}", True, "false", "a fork head on a revert branch"),
        ("fix/", False, "false", "fix/ with no slug"),
        ("fix/a/b", False, "false", "a nested fix branch"),
        ("fix/-x", False, "false", "a slug that starts with a hyphen"),
        ("hotfix/x", False, "false", "hotfix/"),
        ("ci/fix/x", False, "false", "fix/ not at the start"),
        ("fixes/x", False, "false", "fixes/"),
        ("revert/0123", False, "false", "a short revert sha"),
        (f"revert/{SHA12}x", False, "false", "a revert branch with a suffix"),
        ("feature/x", False, "false", "any other branch"),
    )
    for ref, fork, want, what in cases:
        rc, out, _, o = run_fake(scope, scope_routes([["main.go"]], fork=fork), dict(base_env, HEAD_REF=ref))
        check(rc == 0 and o.get("row") == want and o.get("code") == "true",
              f"S1 {what} ({ref}, fork={fork}): row={want} (got rc={rc} {o})")
    rc, out, _, o = run_fake(scope, scope_routes([["docs/a.md", "README.md"]]), dict(base_env, HEAD_REF="fix/docs"))
    check(rc == 0 and o.get("code") == "false" and o.get("trusted") == "true",
          f"S2 docs-only on a fix branch: code=false, trusted (got rc={rc} {o})")
    rc, out, _, o = run_fake(scope, scope_routes([["docs/a.md"]]), dict(base_env, HEAD_REF="feature/x"))
    check(rc == 0 and o.get("code") == "false" and o.get("row") == "false",
          f"S3 docs-only off any row or fix branch: code=false row=false, as before (got {o})")
    rc, out, _, o = run_fake(scope, scope_routes([["main.go"]]), dict(base_env, HEAD_REF="fix/x", FIX_BRANCH=""))
    check(rc == 0 and o.get("row") == "false", f"S4 an empty FIX_BRANCH adds nothing (got {o})")
    rc, out, _, o = run_fake(scope, scope_routes([["main.go"]], pr_code=502), dict(base_env, HEAD_REF="fix/x"))
    check(rc != 0 and "row" not in o, f"S5 the PR read answers 502: the step fails (rc={rc})")

    # J: the review job's condition, fed the scope outputs.
    ready = ("code-review", "task:ready")
    # v5.13.0: the job's `if:` and, on a folded file, the guard step's
    # (code-review-v51214-tests.py review_runs).
    runs = lambda ctx: h["review_runs"](src, ctx)
    check(runs(context("synchronize", ready, "true", "true")), "J1 a labelled code PR on a fix branch (row=true) runs the review")
    check(not runs(context("synchronize", (), "true", "true")), "J2 without code-review and task:ready it does not")
    fork_ctx = context("synchronize", ready, "true", "true")
    fork_ctx["github"]["event"]["pull_request"]["head"]["repo"]["full_name"] = "x/r"
    check(not runs(fork_ctx), "J3 a fork head never runs the review, whatever the scope says")
    check(not runs(context("synchronize", ready, "true", "false")), "J4 a code PR off a row or fix branch still does not")

    # G: the gate.
    gate = run_script(step(job(src, "gate"), "Require a Codex approval of the head, or a no-review change"))
    genv = dict(base_env, REVIEWER=REVIEWER, EVENT_SHA=HEAD, BASE_SHA=BASE, BASE_REF="main", GITHUB_RUN_ID="77",
                SCOPE_RESULT="success", REVIEW_RESULT="success")
    past = lambda out: "at least one is code" in out and "not a SPEC row PR" not in out
    rc, out, _, _ = run_fake(gate, gate_routes(["main.go"], ready, "APPROVED"), dict(genv, HEAD_REF="fix/xkey-sec"))
    check(past(out), f"G1 code on a fix branch: past the row check to the verdict (rc={rc})")
    rc, out, _, _ = run_fake(gate, gate_routes(["main.go"], ready, None), dict(genv, HEAD_REF="fix/xkey-sec"))
    check(rc == 3 and past(out), f"G2 code on a fix branch, no approval: fails at the verdict (rc={rc})")
    rc, out, _, _ = run_fake(gate, gate_routes(["main.go"], ready, "APPROVED"), dict(genv, HEAD_REF=f"revert/{SHA12}"))
    check(past(out), f"G3 code on a main-fix revert branch: past the row check (rc={rc})")
    rc, out, _, _ = run_fake(gate, gate_routes(["main.go"], ready, "APPROVED", fork=True), dict(genv, HEAD_REF="fix/xkey-sec"))
    check(rc == 3 and "not a SPEC row PR" in out, f"G4 a fork head on a fix branch: refused at the row check (rc={rc})")
    rc, out, _, _ = run_fake(gate, gate_routes(["docs/a.md"], (), None), dict(genv, HEAD_REF="fix/docs"))
    check(rc == 0 and "no code changed" in out, f"G5 docs-only on a fix branch: passes with no review, as before (rc={rc})")
    rc, out, _, _ = run_fake(gate, gate_routes(["main.go"], ready, "APPROVED"), dict(genv, HEAD_REF="row/12-x"))
    check(past(out), f"G6 code on a row branch: unchanged (rc={rc})")
    rc, out, _, _ = run_fake(gate, gate_routes(["main.go"], ready, "APPROVED"), dict(genv, HEAD_REF="feature/x"))
    check(rc == 3 and "not a SPEC row PR" in out, f"G7 code on any other branch: refused as before (rc={rc})")
    rc, out, _, _ = run_fake(gate, gate_routes(["main.go"], ready, "APPROVED"), dict(genv, HEAD_REF="fix/x", FIX_BRANCH=""))
    check(rc == 3 and "not a SPEC row PR" in out, f"G8 an empty FIX_BRANCH adds nothing (rc={rc})")

    print(f"{'ALL PASS' if not FAILS else f'{len(FAILS)} FAILED'}")
    sys.exit(1 if FAILS else 0)


main()
