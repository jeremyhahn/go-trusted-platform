"""code-review-v5147-tests.py -- the regression tests for code-review.yml
v5.14.7 (ruling 443, owner-approved): a config-only change needs no Codex
round, and removing `needs-owner` restarts the review.

  V. Version: line 1 is v5.14.7 or later, with its changelog entry; the
     file names no private address and no internal tracker.
  E. The defaults: CONFIG_LABEL is `ci`; CONFIG_APPROVERS is the owner, the
     Tenant Agent's App and the Software department's App, exactly;
     CONFIG_ONLY_PATHS covers `.github/` and changelog entries;
     CONFIG_ONLY_EXCLUDE keeps release, publish, deploy, signing and
     nightly workflows, composite actions, workflow scripts, the signer
     registry and CODEOWNERS on the Codex path.
  P. CONFIG_ONLY_PR: (a) every old and new path covered and none excluded,
     (b) `ci` on the PR and its latest addition made by an allow-listed
     login, (d) head in this repository, GitHub, open. Each condition has
     refusal cases; anything unread is no config-only PR.
  A. CONFIG_ONLY_APPROVER: (c) an allow-listed, non-author APPROVED review
     whose commit is the head; a rejection by an allow-listed approver or
     by $REVIEWER on the head, a dismissed review, an older head, the
     author, $REVIEWER itself or a look-alike login gives none.
  C. The code step (both copies, equal): config=true for a config-only PR,
     false otherwise and when anything is unread, the step still passing;
     the scope job outputs it; the guard does not run on config=true.
  R. The config-only reader is verbatim in both gates and the queue job.
  G. Both gates end to end: a config-only PR approved on its head passes,
     saying "config-only change, approved by <login>", with no Codex
     verdict; every refusal falls to the normal path and fails there;
     `needs-owner` holds it.
  Q. The merge queue job: the same, on the queued PR's live head.
  U. `unlabeled`: the trigger takes it; its run is alone in its run-id
     group; the removal of `needs-owner` runs the codex job under the
     required name and its guard as a fresh request (a review starts), a
     fork head's scope and gate run; any other removal (v5.15.2, go-xkms
     #2518) runs the required check as a gate alone, no review round; on
     a head Codex already
     approved, the guard ends skip=reviewed (no new round) and the gate
     passes.

The steps are read out of the workflow and run under bash and jq against a
fake forge (a `curl` on PATH that answers from canned bodies); job and step
conditions are evaluated by the v5.12.10 tests' expression evaluator (loaded
through code-review-v5130-tests.py). Nothing reaches the network.

Run: python3 -I code-review-v5147-tests.py [workflow]
"""
import copy
import importlib.util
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
OLD = "c" * 40
BASE = "b" * 40
QS = "d" * 40
REVIEWER = "codex-reviewer[bot]"
TENANT = "automatethethings-agent[bot]"
SOFTWARE = "dept-software-agent[bot]"
OWNER = "jeremyhahn"
APP = "o-agent[bot]"  # the project's lane App, the usual PR author
API = "https://api.github.test/repos/o/r"
REPO = "o/r"
GATE = "Require a Codex approval of the head, or a no-review change"
GUARD = "Check the container, the request, the head and any standing verdict"
CODE_STEP = "Does the change touch code, and is it a SPEC row PR?"
QUEUE_STEP = "Require an allowlisted approval of the queued PR's head"
REQUIRED = "Code Review (codex)"
UNL = "(github.event.action != 'unlabeled' || github.event.label.name == 'needs-owner')"
READER = re.compile(r"\n( *)# v5\.14\.7 \(ruling 443\): THE CONFIG-ONLY READER,.*?\n\1# End of the config-only reader\.\n", re.S)


def fatal(msg):
    print(f"FATAL: {msg}")
    sys.exit(9)


def tail(out, n):
    """The end of a step's output, on one line."""
    return out[n:].replace("\n", " | ")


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


FAKE_CURL = r'''import fnmatch, json, os, sys
args = sys.argv[1:]
out = fmt = url = None
i = 0
while i < len(args):
    a = args[i]
    if a in ("-o", "-w", "-X", "-H", "--proto", "--max-time", "--retry", "--data-binary"):
        if a == "-o": out = args[i + 1]
        elif a == "-w": fmt = args[i + 1]
        i += 2
        continue
    if not a.startswith("-"):
        url = a
    i += 1
base = os.environ["FAKE_BASE"]
path = url[len(base):] if url.startswith(base) else url
with open(os.environ["FAKE_LOG"], "a") as log:
    log.write(path + "\n")
code, body = 404, '{"message":"no route"}'
for k, (glob, c, b) in enumerate(json.loads(os.environ["FAKE_ROUTES"])):
    if fnmatch.fnmatchcase(path, glob):
        code, body = c, b
        if c == "seq":
            # Answers in order, the last one repeated.
            cnt = os.environ["FAKE_LOG"] + ".%d" % k
            seen = int(open(cnt).read()) if os.path.exists(cnt) else 0
            open(cnt, "w").write(str(seen + 1))
            code, body = b[min(seen, len(b) - 1)]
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
        outputs = dict(l.split("=", 1) for l in outf.read_text().splitlines() if "=" in l)
        return r.returncode, r.stdout + r.stderr, log.read_text().splitlines(), outputs


# --- fixtures -------------------------------------------------------------

def live_pr(author=APP, fork=False, labels=("ci", "code-review", "task:ready"), head=HEAD, state="open"):
    return {"number": 7, "state": state, "draft": False,
            "head": {"sha": head, "ref": "ci/template-v5147", "repo": {"full_name": "x/r" if fork else REPO}},
            "base": {"ref": "main", "sha": BASE, "repo": {"full_name": REPO}},
            "user": {"login": author, "id": 4242}, "labels": [{"name": l} for l in labels], "commits": 1}


def f(name, status="modified", prev=None, patch=None):
    d = {"filename": name, "status": status}
    if prev is not None:
        d["previous_filename"] = prev
    if patch is not None:
        d["patch"] = patch
    return d


def hunk(*added):
    """A workflow patch that changes one timeout line and adds the given lines."""
    return "@@ -10,3 +10,4 @@ jobs:\n-    timeout-minutes: 10\n+    timeout-minutes: 15\n" + "".join("+" + a + "\n" for a in added)


SAFE = hunk("      # secrets and permissions are unchanged", "      - run: make lint-gates")


def labeled(actor, label="ci", event="labeled"):
    return {"event": event, "actor": {"login": actor}, "label": {"name": label}, "created_at": "2026-12-02T01:00:00Z"}


def review(login, state="APPROVED", commit=HEAD, rid=1, at="2026-12-02T02:00:00Z"):
    return {"id": rid, "user": {"login": login}, "state": state, "commit_id": commit, "submitted_at": at, "body": "read"}


ROLLOUT = [f(".github/workflows/ci.yml", patch=SAFE), f(".github/workflows/code-review.yml"), f(".github/workflows/automerge.yml", "added"),
           f(".github/workflows/testdata/code-review-v5147-tests.py", "added"),
           f(".github/workflows/testdata/hold-tests.py"), f(".changelog/unreleased/changed-ci-template.md", "added")]
BY_TENANT = [labeled(APP, "code-review"), labeled(APP, "ci"), labeled(TENANT, "ci")]
OK_REVIEWS = [review(TENANT)]


# --- the sections ------------------------------------------------------------

def section_v(src):
    m = re.match(r"# code-review-template: v5\.(14\.(\d+)|(1[5-9]|[2-9]\d)\.\d+) ", src)
    check(m is not None and (m.group(2) is None or int(m.group(2)) >= 7), "V1 line 1 is v5.14.7 or later")
    head = src.split("\njobs:\n", 1)[0]
    check("\n# v5.14.7 (" in head and "code-review-v5147-tests.py" in head, "V2 the header has the v5.14.7 changelog entry")
    check(len(re.findall(r"\n  # code-review\.yml and automerge\.yml leave the class \(empty this value\) when the template rollout is complete\.\n  CONFIG_ONLY_KEEP: ", src)) == 1,
          "V5 one comment line says code-review.yml and automerge.yml leave the class when the rollout is complete")
    check(re.search(r"\b(10|192\.168|172\.(1[6-9]|2\d|3[01]))\.\d+\.\d+", src) is None and ".internal" not in src,
          "V3 the template names no private address and no internal domain")
    check(re.search(r"dept-(software|infra|infosec|legal|marketing|accounting)\s*#?\s*\d|\bDS-\d|handbook (issue|PR|#)\s*\d", src) is None,
          "V4 the template names no internal tracker item")
    for p in sorted(HERE.glob("code-review-*-tests.py")):
        t = p.read_text()
        check(re.search(r"dept-(software|infra|infosec)\s*#?\s*\d|\bDS-\d|handbook (issue|PR|#)\s*\d", t.replace("dept-software-agent", "")) is None,
              f"V4 {p.name} names no internal tracker item")


def env_of(src):
    names = ("NON_CODE_PATHS", "CONFIG_LABEL", "CONFIG_APPROVERS", "CONFIG_ONLY_PATHS", "CONFIG_ONLY_EXCLUDE",
             "CONFIG_ONLY_PR", "CONFIG_ONLY_APPROVER", "ROW_BRANCH", "FIX_BRANCH", "TRUSTED_AUTHORS", "TRUSTED_PR",
             "DEPENDENCY_BOT", "DEPENDENCY_PATHS", "DEPENDENCY_UPDATE", "DEPENDENCY_BOT_ID", "DEPENDENCY_COMMITTER",
             "DEPENDENCY_COMMITTER_ID", "CONFIG_ONLY_KEEP", "CONFIG_ONLY_DENY", "REVIEWED_PATHS")
    return {k: env_value(src, k) for k in names}


def section_e(env):
    check(env["CONFIG_LABEL"] == "ci", "E1 CONFIG_LABEL is ci")
    ap = re.compile(env["CONFIG_APPROVERS"])
    check(all(ap.search(x) for x in (OWNER, TENANT, SOFTWARE)), "E2 the owner, the Tenant Agent's App and Software's App are approvers")
    check(not any(ap.search(x) for x in (APP, REVIEWER, "jeremyhahn2", "xjeremyhahn", "automatethethings-agent", TENANT + "x",
                                        "automatethethings-codex-review[bot]", "dependabot[bot]", "")),
          "E2 a lane App, the Codex reviewer, Dependabot and look-alikes are not")
    inc, exc = re.compile(env["CONFIG_ONLY_PATHS"]), re.compile(env["CONFIG_ONLY_EXCLUDE"], re.I)
    keep = re.compile(env["CONFIG_ONLY_KEEP"]) if env["CONFIG_ONLY_KEEP"] else None

    def covered(p):
        return inc.search(p) is not None and ((keep is not None and keep.search(p) is not None) or exc.search(p) is None)
    for p in (".github/workflows/ci.yml", ".github/workflows/code-review.yml", ".github/workflows/automerge.yml",
              ".github/workflows/testdata/hold-tests.py", ".github/actionlint.yaml", ".changelog/unreleased/x.md",
              "sdk/changelog.d/1.md"):
        check(covered(p), f"E3 {p} is config-only by default")
    check(keep is not None and keep.pattern == r"^\.github/workflows/(code-review|automerge)\.yml$",
          "E3 CONFIG_ONLY_KEEP keeps code-review.yml and automerge.yml alone, for the rollout")
    for p in (".github/workflows/release.yml", ".github/workflows/release-binaries.yaml", ".github/workflows/publish.yml",
              ".github/workflows/deploy-docs.yml", ".github/workflows/signatures.yml", ".github/workflows/nightly.yml",
              ".github/workflows/qwen-review.yml", ".github/workflows/code-review.yaml", ".github/workflows/automerge-x.yml",
              ".github/workflows/Release.yml", ".github/workflows/RELEASE.YAML", ".github/workflows/cd.yml",
              ".github/workflows/cd-prod.yaml", ".github/workflows/opencode-review.yml",
              ".github/actions/setup/action.yml", ".github/scripts/build.sh", ".github/allowed_signers",
              ".github/CODEOWNERS", ".goreleaser.yaml", ".github/release-please-config.json"):
        check(not covered(p), f"E4 {p} stays on the Codex path by default")
    for p in ("main.go", "pkg/x/x.go", "internal/buildgates/code_review_test.go", "scripts/ci-mask-lan.sh", "Makefile",
              "docs/x.md", "test/ci/workflows/testdata/x.py", ".githubx/workflows/ci.yml", "x/.github/workflows/ci.yml",
              "sdk/changelog.d/x.go", "changelog.d/sub/x.md", ".changelog/unreleased/x.py"):
        check(inc.search(p) is None, f"E5 {p} is not covered by the default CONFIG_ONLY_PATHS")
    rev = re.compile(env["REVIEWED_PATHS"], re.I)
    for p in (".github/workflows/ci.yml", ".github/workflows/release.yml", ".gitea/workflows/docs-ci.yml",
              ".github/actions/x/action.yml", ".github/scripts/x.sh", ".github/allowed_signers", ".github/CODEOWNERS",
              ".goreleaser.yaml", "deploy/.goreleaser.yml", "release-please-config.json", "release.toml"):
        check(rev.search(p) is not None, f"E6 {p} is never no-code (REVIEWED_PATHS)")
    for p in ("docs/x.md", "README.md", ".github/ISSUE_TEMPLATE/bug.md", ".changelog/unreleased/x.md", "config/app.yml"):
        check(rev.search(p) is None and exc.search(p) is None, f"E6 {p} can still be no-code")


def jq_eval(program, doc, env, extra=None):
    e = dict(os.environ, FORGE="github", REVIEWER=REVIEWER, **env)
    e.update(extra or {})
    return subprocess.run(["jq", "-r", program], input=json.dumps(doc), env=e, capture_output=True, text=True)


def section_p(env):
    def pr_ok(files=ROLLOUT, events=BY_TENANT, **kw):
        extra = kw.pop("extra", None)
        doc = {"pr": live_pr(**kw), "files": files, "events": events}
        p = jq_eval("(" + env["CONFIG_ONLY_PR"] + ") == true", doc, env, extra)
        return p.returncode == 0 and p.stdout.strip() == "true"
    kept_perm = [f(".github/workflows/code-review.yml", patch=hunk("    permissions:", "      pull-requests: write"))]
    luks = {"CONFIG_ONLY_PATHS": r"^(\.github/.+|\.changelog/.+|(.+/)?changelog\.d/.+|test/ci/workflows/.+)$"}
    cases = [
        ("a template rollout (workflows, workflow testdata, a changelog entry), ci added last by the Tenant", {}, True),
        ("ci added last by the owner", {"events": [labeled(APP, "ci"), labeled(OWNER, "ci")]}, True),
        ("ci added last by the Software department's App", {"events": [labeled(SOFTWARE, "ci")]}, True),
        ("a per-repo pin directory (CUSTOMIZE), go-luks2 layout",
         {"files": [f(".github/workflows/ci.yml", patch=SAFE), f("test/ci/workflows/codereview_test.go"),
                    f("test/ci/workflows/testdata/code-review-v5147-tests.py", "added")], "extra": luks}, True),
        ("a benign change to another workflow", {"files": [f(".github/workflows/lint.yml", patch=hunk("      - run: make vet"))]}, True),
        ("a comment line naming secrets and pull_request_target", {"files": [f(".github/workflows/ci.yml",
         patch=hunk("  # no pull_request_target, no secrets here"))]}, True),
        ("a workflow testdata file that mentions permissions (no content rule on testdata)",
         {"files": [f(".github/workflows/testdata/x-tests.py", "added", patch="+permissions = 1\n")]}, True),
        ("code-review.yml adding permissions (CONFIG_ONLY_KEEP, for the rollout)", {"files": kept_perm}, True),
        # the content rules (InfoSec Y-4, Y-5, Y-6)
        ("Y-5 ci.yml adds a pull_request_target trigger", {"files": [f(".github/workflows/ci.yml", patch=hunk("  pull_request_target:"))]}, False),
        ("Y-5 ci.yml adds a push trigger", {"files": [f(".github/workflows/ci.yml", patch=hunk("  push:"))]}, False),
        ("Y-5 ci.yml changes an on: filter", {"files": [f(".github/workflows/ci.yml", patch=hunk("    branches: [main, dev]"))]}, False),
        ("Y-5 ci.yml adds workflow_run", {"files": [f(".github/workflows/ci.yml", patch=hunk("  workflow_run:"))]}, False),
        ("Y-5 ci.yml adds a YAML alias", {"files": [f(".github/workflows/ci.yml", patch=hunk("    env: *shared"))]}, False),
        ("Y-6 ci.yml reads a secret", {"files": [f(".github/workflows/ci.yml", patch=hunk("        TOKEN: ${{ secrets.CI_IMAGE_REGISTRY }}"))]}, False),
        ("Y-6 ci.yml adds permissions", {"files": [f(".github/workflows/ci.yml", patch=hunk("    permissions:"))]}, False),
        ("Y-6 ci.yml adds a write scope", {"files": [f(".github/workflows/ci.yml", patch=hunk("      packages: write"))]}, False),
        ("Y-6 ci.yml adds id-token", {"files": [f(".github/workflows/ci.yml", patch=hunk("      id-token: write"))]}, False),
        ("Y-6 ci.yml adds an environment", {"files": [f(".github/workflows/ci.yml", patch=hunk("    environment: release"))]}, False),
        ("Y-6 in capitals", {"files": [f(".github/workflows/ci.yml", patch=hunk("        X: ${{ SECRETS.TOKEN }}"))]}, False),
        ("Y-5 a workflow with no patch (too large)", {"files": [f(".github/workflows/ci.yml")]}, False),
        ("Y-4 a workflow added", {"files": [f(".github/workflows/new.yml", "added", patch=hunk("      - run: true"))]}, False),
        ("Y-4 a workflow removed", {"files": [f(".github/workflows/old.yml", "removed", patch="-x\n")]}, False),
        ("Y-4 a workflow renamed", {"files": [f(".github/workflows/b.yml", "renamed", ".github/workflows/a.yml", patch=hunk("      - run: true"))]}, False),
        ("a kept file renamed from another workflow", {"files": [f(".github/workflows/code-review.yml", "renamed",
         ".github/workflows/lint.yml", patch=hunk("    permissions:"))]}, False),
        ("code-review.yml with CONFIG_ONLY_KEEP emptied", {"files": kept_perm, "extra": {"CONFIG_ONLY_KEEP": ""}}, False),
        ("an empty CONFIG_ONLY_DENY", {"extra": {"CONFIG_ONLY_DENY": ""}}, False),
        ("removed lines: a permissions block deleted", {"files": [f(".github/workflows/ci.yml", patch='@@ -5,6 +5,3 @@ jobs:\n   build:\n-    permissions:\n-      contents: read\n-      packages: write\n     runs-on: ubuntu-latest\n')]}, False),
        ("removed lines: an on: branches filter deleted", {"files": [f(".github/workflows/ci.yml", patch='@@ -1,6 +1,4 @@\n on:\n   pull_request:\n-    branches:\n-      - main\n   workflow_dispatch:\n')]}, False),
        ("removed lines: an on: paths filter deleted", {"files": [f(".github/workflows/ci.yml", patch="@@ -1,6 +1,4 @@\n on:\n   push:\n-    paths:\n-      - 'src/**'\n jobs:\n")]}, False),
        ("removed lines: an on: types filter deleted", {"files": [f(".github/workflows/ci.yml", patch='@@ -1,5 +1,4 @@\n on:\n   pull_request:\n-    types: [opened, synchronize]\n jobs:\n')]}, False),
        ("removed lines: a secrets line deleted", {"files": [f(".github/workflows/ci.yml", patch='@@ -9,4 +9,3 @@\n       env:\n-        TOKEN: ${{ secrets.X }}\n         A: b\n')]}, False),
        ("edited value: an inline branches filter widened", {"files": [f(".github/workflows/ci.yml", patch='@@ -2,3 +2,3 @@\n   pull_request:\n-    branches: [main]\n+    branches: [main, dev]\n jobs:\n')]}, False),
        ("edited value: a block types list item changed under its key", {"files": [f(".github/workflows/ci.yml", patch='@@ -2,4 +2,4 @@\n   pull_request:\n     types:\n-      - opened\n+      - labeled\n jobs:\n')]}, False),
        ("edited value: a paths item added, its key above the hunk lines", {"files": [f(".github/workflows/ci.yml", patch='@@ -3,4 +3,5 @@\n     paths:\n       - \'docs/**\'\n+      - "src/**"\n       - \'a/**\'\n')]}, False),
        ("edited value: a list item with no key line in its hunk", {"files": [f(".github/workflows/ci.yml", patch='@@ -30,3 +30,3 @@\n       - a\n-      - b\n+      - c\n')]}, False),
        ("edited value: a schedule cron changed", {"files": [f(".github/workflows/ci.yml", patch="@@ -3,3 +3,3 @@\n   schedule:\n-    - cron: '0 * * * *'\n+    - cron: '0 0 * * *'\n")]}, False),
        ("edited value: a list item in a later hunk does not inherit the last hunk's key", {"files": [f(".github/workflows/ci.yml", patch='@@ -12,3 +12,3 @@\n   test:\n     needs:\n       - lint\n@@ -40,3 +40,3 @@\n       - a\n-      - b\n+      - c\n')]}, False),
        ("an edited needs: list item (not a filter)", {"files": [f(".github/workflows/ci.yml", patch='@@ -12,4 +12,4 @@\n   test:\n     needs:\n-      - lint\n+      - build\n')]}, True),
        ("a removed comment line naming permissions", {"files": [f(".github/workflows/ci.yml", patch='@@ -12,3 +12,2 @@\n   test:\n-    # permissions are inherited\n     runs-on: x\n')]}, True),
        ("a removed step", {"files": [f(".github/workflows/ci.yml", patch='@@ -12,5 +12,3 @@\n     steps:\n       - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567\n-      - name: Vet\n-        run: go vet ./...\n')]}, True),
        ("an empty CONFIG_ONLY_EXCLUDE", {"extra": {"CONFIG_ONLY_EXCLUDE": ""}}, False),
        # (a) the paths
        ("(a) qwen-review.yml", {"files": [f(".github/workflows/qwen-review.yml", patch=SAFE)]}, False),
        ("(a) Release.yml (letter case)", {"files": [f(".github/workflows/Release.yml", patch=SAFE)]}, False),
        ("(a) cd.yml", {"files": [f(".github/workflows/cd.yml", patch=SAFE)]}, False),
        ("(a) Go code under a changelog.d directory", {"files": ROLLOUT + [f("tools/changelog.d/gen.go")]}, False),
        ("(a) a product Go file", {"files": ROLLOUT + [f("pkg/xkms/tenant_binding.go")]}, False),
        ("(a) a product test beside the pins", {"files": ROLLOUT + [f("xkey/cmd/xkey/cmd/cert_xkmsd_test.go")]}, False),
        ("(a) a pin test outside CONFIG_ONLY_PATHS (default)", {"files": ROLLOUT + [f("internal/buildgates/code_review_test.go")]}, False),
        ("(a) the pin directory under the default paths", {"files": [f("test/ci/workflows/codereview_test.go")]}, False),
        ("(a) a release workflow", {"files": ROLLOUT + [f(".github/workflows/release.yml")]}, False),
        ("(a) a publish workflow", {"files": [f(".github/workflows/publish-images.yaml")]}, False),
        ("(a) the signatures workflow", {"files": [f(".github/workflows/signatures.yml")]}, False),
        ("(a) a script a workflow runs", {"files": ROLLOUT + [f(".github/scripts/apt-deps.sh")]}, False),
        ("(a) a composite action", {"files": [f(".github/actions/x/action.yml")]}, False),
        ("(a) the signer registry", {"files": [f(".github/allowed_signers")]}, False),
        ("(a) a product file renamed into .github/", {"files": [f(".github/workflows/x.yml", "renamed", "cmd/x/main.go")]}, False),
        ("(a) a release workflow renamed to ci.yml", {"files": [f(".github/workflows/ci2.yml", "renamed", ".github/workflows/release.yml")]}, False),
        ("(a) a README at the root (not CI config)", {"files": ROLLOUT + [f("README.md")]}, False),
        ("(a) no files", {"files": []}, False),
        ("(a) the file list unread (null)", {"files": None}, False),
        ("(a) a file with no name", {"files": [{"status": "modified"}]}, False),
        ("(a) an empty CONFIG_ONLY_PATHS", {"extra": {"CONFIG_ONLY_PATHS": ""}}, False),
        # (b) the label
        ("(b) no ci label on the PR", {"labels": ("code-review", "task:ready")}, False),
        ("(b) ci added only by the lane App", {"events": [labeled(APP, "ci")]}, False),
        ("(b) ci added by the Tenant, then again by the lane App", {"events": BY_TENANT + [labeled(APP, "ci")]}, False),
        ("(b) ci added by the PR author's look-alike of the Tenant", {"events": [labeled("automatethethings-agent", "ci")]}, False),
        ("(b) ci added by an outsider", {"events": [labeled("mallory", "ci")]}, False),
        ("(b) the Tenant added another label only", {"events": [labeled(APP, "ci"), labeled(TENANT, "code-review")]}, False),
        ("(b) the Tenant removed ci, the App added it", {"events": [labeled(TENANT, "ci"), labeled(TENANT, "ci", "unlabeled"),
                                                                    labeled(APP, "ci")]}, False),
        ("(b) no timeline events", {"events": []}, False),
        ("(b) the timeline unread (null)", {"events": None}, False),
        ("(b) an empty CONFIG_APPROVERS", {"extra": {"CONFIG_APPROVERS": ""}}, False),
        # (d) the head and the forge
        ("(d) a fork head", {"fork": True}, False),
        ("(d) Gitea", {"extra": {"FORGE": "gitea"}}, False),
        ("a closed PR", {"state": "closed"}, False),
    ]
    for what, kw, want in cases:
        check(pr_ok(**kw) == want, f"P {what}: config-only={want}")


def section_a(env):
    def approver(reviews, author=APP, extra=None):
        p = jq_eval(env["CONFIG_ONLY_APPROVER"], {"pr": live_pr(author), "reviews": reviews, "head": HEAD}, env, extra)
        return p.stdout.strip() if p.returncode == 0 else None
    cases = [
        ("the Tenant approved the head", OK_REVIEWS, {}, TENANT),
        ("the owner approved the head", [review(OWNER)], {}, OWNER),
        ("Software approved the head, a lane App commented", [review(APP, "COMMENTED"), review(SOFTWARE)], {}, SOFTWARE),
        ("the Tenant rejected, then approved the head", [review(TENANT, "CHANGES_REQUESTED", rid=1, at="2026-12-02T01:00:00Z"),
                                                         review(TENANT, rid=2)], {}, TENANT),
        ("an earlier Codex rejection of an older head", [review(REVIEWER, "CHANGES_REQUESTED", OLD), review(TENANT)], {}, TENANT),
        ("(c) no review", [], {}, ""),
        ("(c) the Tenant approved an older head", [review(TENANT, commit=OLD)], {}, ""),
        ("(c) the Tenant approved, then requested changes on the head",
         [review(TENANT, rid=1, at="2026-12-02T01:00:00Z"), review(TENANT, "CHANGES_REQUESTED", rid=2)], {}, ""),
        ("(c) the Tenant approved, Software requested changes on the head",
         [review(TENANT), review(SOFTWARE, "CHANGES_REQUESTED", rid=2)], {}, ""),
        ("(c) the Tenant approved, Codex requested changes on the head",
         [review(TENANT), review(REVIEWER, "CHANGES_REQUESTED", rid=2)], {}, ""),
        ("(c) the approval was dismissed", [dict(review(TENANT), state="DISMISSED")], {}, ""),
        ("(c) the Tenant authored the PR and approved it", OK_REVIEWS, {"author": TENANT}, ""),
        ("(c) a lane App approved the head", [review(APP)], {}, ""),
        ("(c) a look-alike login approved the head", [review("jeremyhahn-bot")], {}, ""),
        ("(c) the Codex reviewer approved, listed as an approver too", [review(REVIEWER)],
         {"extra": {"CONFIG_APPROVERS": "^(" + re.escape(REVIEWER) + "|jeremyhahn)$"}}, ""),
        ("(c) a review with no user", [{"id": 3, "user": None, "state": "APPROVED", "commit_id": HEAD}], {}, ""),
        ("(c) the reviews unread (null)", None, {}, None),
    ]
    for what, reviews, kw, want in cases:
        got = approver(reviews, **kw)
        check(got == want, f"A {what}: approver {want!r} (got {got!r})")


def section_c(src, env):
    scope_step = step(job(src, "scope"), CODE_STEP)
    folded_step = step(job(src, "review"), CODE_STEP)
    check(run_script(scope_step).rstrip() == run_script(folded_step).rstrip(), "C1 the scope job's and the codex job's code steps are equal")
    check("      config: ${{ steps.code.outputs.config }}\n" in job(src, "scope"), "C1 the scope job outputs config")
    code = run_script(scope_step)
    cenv = dict(env, HEAD_REF="ci/template-v5147")

    def run(files=ROLLOUT, events=BY_TENANT, tl_code=200, **kw):
        routes = [["/pulls/7/files?*&page=1", 200, json.dumps(files)], ["/pulls/7/files?*", 200, "[]"],
                  ["/issues/7/timeline?*&page=1", tl_code, json.dumps(events)], ["/issues/7/timeline?*", 200, "[]"],
                  ["/pulls/7", 200, json.dumps(live_pr(**kw))]]
        return run_fake(code, routes, cenv)
    rc, out, reqs, o = run()
    check(rc == 0 and o.get("config") == "true" and o.get("code") == "true", f"C2 a config-only rollout: config=true (rc={rc}, {o}, {tail(out, -300)})")
    for what, kw in (("ci added last by the lane App", {"events": [labeled(APP, "ci")]}),
                     ("a product file", {"files": ROLLOUT + [f("main.go")]}),
                     ("a release workflow", {"files": [f(".github/workflows/release.yml")]}),
                     ("no ci label", {"labels": ("code-review", "task:ready")}),
                     ("a fork head", {"fork": True}),
                     ("the timeline answers 500", {"tl_code": 500})):
        rc, out, reqs, o = run(**kw)
        check(rc == 0 and o.get("config") == "false", f"C2 {what}: config=false and the step passes (rc={rc}, {o})")
    rc, out, reqs, o = run(labels=("code-review", "task:ready"))
    check(not any(r.startswith("/issues/7/timeline") for r in reqs), "C2 no ci label: the timeline is not read")
    rc, out, reqs, o = run_fake(code, [["/pulls/7/files?*&page=1", 200, json.dumps(ROLLOUT)], ["/pulls/7/files?*", 200, "[]"],
                                       ["/pulls/7", 200, json.dumps(live_pr())]], dict(cenv, FORGE="gitea"))
    check(o.get("config") == "false", f"C2 Gitea: config=false ({o})")

    guard_step = step(job(src, "review"), GUARD)
    check("          && (steps.code.outputs.config || needs.scope.outputs.config) != 'true'\n" in guard_step,
          "C3 the guard's `if:` does not run a requested review on a config-only change")


def section_n(src, env):
    """The trusted no-code exemption no longer passes workflow, release or excluded files."""
    code = run_script(step(job(src, "scope"), CODE_STEP))
    cenv = dict(env, HEAD_REF="ci/x")
    for files, want in (([f(".github/workflows/release.yml")], "true"), ([f(".github/workflows/ci.yml")], "true"),
                        ([f(".goreleaser.yaml")], "true"), ([f(".github/CODEOWNERS")], "true"),
                        ([f(".github/workflows/Nightly.YML")], "true"), ([f(".gitea/workflows/docs-ci.yml")], "true"),
                        ([f("docs/x.md"), f("README.md")], "false"), ([f("config/app.yml")], "false")):
        routes = [["/pulls/7/files?*&page=1", 200, json.dumps(files)], ["/pulls/7/files?*", 200, "[]"],
                  ["/issues/7/timeline?*", 200, "[]"], ["/pulls/7", 200, json.dumps(live_pr(labels=("code-review",)))]]
        rc, out, reqs, o = run_fake(code, routes, cenv)
        names = ", ".join(x["filename"] for x in files)
        check(rc == 0 and o.get("code") == want and o.get("trusted") == "true",
              f"N1 code step, a trusted author's {names}: code={want} (rc={rc}, {o})")
    rc, out, reqs, o = run_fake(code, [["/pulls/7/files?*&page=1", 200, json.dumps([f("docs/x.md")])], ["/pulls/7/files?*", 200, "[]"],
                                       ["/pulls/7", 200, json.dumps(live_pr(labels=()))]], dict(cenv, REVIEWED_PATHS=""))
    check(rc != 0, f"N1 code step with an empty REVIEWED_PATHS fails closed (rc={rc})")

    genv = dict(env, REVIEWER=REVIEWER, EVENT_SHA=HEAD, BASE_SHA=BASE, BASE_REF="main", GITHUB_RUN_ID="77",
                SCOPE_RESULT="success", REVIEW_RESULT="skipped", HEAD_REF="ci/x", GUARD_SKIP="",
                CODEX_ATTEMPT_JQ=once(r"\n  CODEX_ATTEMPT_JQ: \|\n(.*?)\n\njobs:\n", src, "CODEX_ATTEMPT_JQ").replace("\n    ", "\n").lstrip())
    for name, script in (("hosted", run_script(step(job(src, "gate"), GATE))), ("folded", run_script(step(job(src, "review"), GATE)))):
        nolabel = live_pr(labels=("code-review", "task:ready"))
        for files in ([f(".github/workflows/release.yml")], [f(".github/workflows/ci.yml")], [f(".goreleaser.yaml")],
                      [f(".github/allowed_signers")], [f(".github/workflows/code-review.yml"), f("docs/x.md")]):
            rc, out, reqs, _ = run_fake(script, gate_routes(files=files, events=[], reviews=[], pr=nolabel), genv)
            names = ", ".join(x["filename"] for x in files)
            # allowed_signers was never no-code; the others were, so the gate says why.
            why = "allowed_signers" in names or "reviewed like code" in out
            check(rc == 3 and "documentation or configuration" not in out and why,
                  f"N2 {name} gate: a trusted author's {names}, no approval: not exempt, fails naming why (rc={rc}, {tail(out, -200)})")
        rc, out, reqs, _ = run_fake(script, gate_routes(files=[f("docs/x.md"), f(".changelog/unreleased/x.md")], events=[],
                                                        reviews=[], pr=nolabel), genv)
        check(rc == 0 and "documentation or configuration" in out, f"N3 {name} gate: a trusted author's docs-only PR: exempt as before (rc={rc})")
        files = [f(".github/workflows/ci.yml", patch=SAFE)]
        rc, out, reqs, _ = run_fake(script, gate_routes(files=files), genv)
        check(rc == 0 and "config-only change, approved by" in out, f"N4 {name} gate: a workflow-only PR passes on the config-only approval (rc={rc})")
        rc, out, reqs, _ = run_fake(script, gate_routes(files=[f(".goreleaser.yaml")], events=[], reviews=[review(REVIEWER)], pr=nolabel),
                                    dict(genv, HEAD_REF="row/12-x"))
        check(rc == 0 and f"{REVIEWER} approved {HEAD}" in out, f"N5 {name} gate: release configuration on a row PR passes on a Codex approval (rc={rc})")
    rc, out, reqs, _ = run_fake(run_script(step(job(src, "gate"), GATE)),
                                gate_routes(files=[f("docs/x.md")], events=[], reviews=[], pr=live_pr(labels=())),
                                dict(genv, REVIEWED_PATHS=""))
    check(rc == 3 and "REVIEWED_PATHS or CONFIG_ONLY_EXCLUDE is empty" in out, f"N6 the gate fails closed on an empty REVIEWED_PATHS (rc={rc})")


def load_v5130():
    spec = importlib.util.spec_from_file_location("code_review_v5130", HERE / "code-review-v5130-tests.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def section_c_eval(src, v, ev):
    guard_if = v.step_if(v.step_text(v.job_text(src, "review"), GUARD))
    for config, want in (("true", False), ("false", True), ("", True)):
        ctx = v.context("synchronize", False, ("code-review", "task:ready", "ci"))
        ctx["env"] = {"FORGE": "github"}
        outs = {"skip": "false", "code": "true", "row": "true", "trusted": "true", "deps": "false", "config": config}
        ctx["steps"] = {"code": {"outputs": outs}, "scope": {"outputs": outs}}
        got = ev["truthy"](ev["evaluate"](guard_if, ctx, True)[0])
        check(got == want, f"C3 guard `if:` on a requested row review with config={config!r}: runs={want}")


def section_r(src):
    copies = [m.group(0).replace("\n" + m.group(1), "\n") for m in READER.finditer(src)]
    check(len(copies) == 3 and len(set(copies)) == 1, f"R1 the config-only reader is verbatim in both gates and the queue job ({len(copies)} copies)")
    hosted = run_script(step(job(src, "gate"), GATE))
    folded = run_script(step(job(src, "review"), GATE))
    check(hosted.rstrip() == folded.rstrip(), "R2 the hosted and the folded gate steps are equal")


def gate_routes(files=ROLLOUT, events=BY_TENANT, reviews=OK_REVIEWS, rv_code=200, pr=None, pr2=None):
    pr = pr or live_pr()
    return [[f"/compare/{BASE}...{HEAD}", 200, json.dumps({"files": files})],
            ["/pulls/7/files?*&page=1", 200, json.dumps(files)], ["/pulls/7/files?*", 200, "[]"],
            ["/issues/7/timeline?*&page=1", 200, json.dumps(events)], ["/issues/7/timeline?*", 200, "[]"],
            ["/pulls/7/reviews?*page=1", rv_code, json.dumps(reviews)], ["/pulls/7/reviews?*", 200, "[]"],
            ["/actions/runs/77", 200, json.dumps({"workflow_id": 5})],
            ["/actions/workflows/5/runs?*", 200, json.dumps({"total_count": 0, "workflow_runs": []})],
            ["/pulls/7", 200, json.dumps(pr)]]


def section_g(src, env):
    rjob = job(src, "review")
    genv = dict(env, REVIEWER=REVIEWER, EVENT_SHA=HEAD, BASE_SHA=BASE, BASE_REF="main", GITHUB_RUN_ID="77",
                SCOPE_RESULT="success", REVIEW_RESULT="skipped", HEAD_REF="ci/template-v5147", GUARD_SKIP="",
                CODEX_ATTEMPT_JQ=once(r"\n  CODEX_ATTEMPT_JQ: \|\n(.*?)\n\njobs:\n", src, "CODEX_ATTEMPT_JQ").replace("\n    ", "\n").lstrip())
    for name, script in (("hosted", run_script(step(job(src, "gate"), GATE))), ("folded", run_script(step(rjob, GATE)))):
        rc, out, reqs, _ = run_fake(script, gate_routes(), genv)
        check(rc == 0 and f"config-only change, approved by {TENANT}" in out and "no Codex round" in out,
              f"G1 {name} gate: a config-only rollout the Tenant approved on the head passes, saying so (rc={rc}, {tail(out, -300)})")
        rc, out, reqs, _ = run_fake(script, gate_routes(reviews=[review(SOFTWARE)]), genv)
        check(rc == 0 and f"approved by {SOFTWARE}" in out, f"G1 {name} gate: approved by Software: passes (rc={rc})")
        refusals = (
            ("no approval", {"reviews": []}),
            ("the approval is of an older head", {"reviews": [review(TENANT, commit=OLD)]}),
            ("the author's own approval", {"reviews": OK_REVIEWS, "pr": live_pr(TENANT), "events": [labeled(OWNER, "ci")]}),
            ("Codex requested changes on the head", {"reviews": OK_REVIEWS + [review(REVIEWER, "CHANGES_REQUESTED", rid=2)]}),
            ("ci added last by the lane App", {"events": BY_TENANT + [labeled(APP, "ci")]}),
            ("a product file", {"files": ROLLOUT + [f("pkg/x/x.go")]}),
            ("a release workflow", {"files": ROLLOUT + [f(".github/workflows/release.yml")]}),
            ("the reviews answer 502", {"rv_code": 502}),
            ("the head moved during the reads", {"pr": live_pr(), "pr2": True}),
        )
        for what, kw in refusals:
            routes = gate_routes(**{k: v for k, v in kw.items() if k != "pr2"})
            if kw.get("pr2"):
                # The gate's two live reads see the head; the reader's re-read sees it moved.
                routes = [r for r in routes if r[0] != "/pulls/7"] + [
                    ["/pulls/7", "seq", [[200, json.dumps(live_pr())], [200, json.dumps(live_pr())],
                                         [200, json.dumps(live_pr(head=OLD))]]]]
                rc, out, reqs, _ = run_fake(script, routes, genv)
            else:
                rc, out, reqs, _ = run_fake(script, routes, genv)
            check(rc != 0 and "config-only change" not in out,
                  f"G2 {name} gate: {what}: the normal path, which fails without a Codex approval (rc={rc})")
        rc, out, reqs, _ = run_fake(script, gate_routes(pr=live_pr(labels=("ci", "needs-owner"))), genv)
        check(rc == 3 and "on hold (needs-owner)" in out, f"G3 {name} gate: a config-only PR under needs-owner is held (rc={rc})")
        rc, out, reqs, _ = run_fake(script, gate_routes(reviews=[review(REVIEWER)], events=[labeled(APP, "ci")]),
                                    dict(genv, HEAD_REF="row/12-x"))
        check(rc == 0 and "config-only change" not in out and f"{REVIEWER} approved {HEAD}" in out,
              f"G4 {name} gate: not config-only, a Codex approval of the head: passes as before (rc={rc}, {tail(out, -200)})")


def section_q(src, env):
    q = run_script(step(job(src, "queue"), QUEUE_STEP))
    qenv = dict(env, REVIEWER=REVIEWER, QUEUE_REF=f"refs/heads/gh-readonly-queue/main/pr-7-{QS}", QUEUE_BASE="refs/heads/main",
                QUEUE_SHA=QS, GITHUB_RUN_ID="77",
                CODEX_ATTEMPT_JQ=once(r"\n  CODEX_ATTEMPT_JQ: \|\n(.*?)\n\njobs:\n", src, "CODEX_ATTEMPT_JQ").replace("\n    ", "\n").lstrip())
    rc, out, reqs, _ = run_fake(q, gate_routes(), qenv)
    check(rc == 0 and f"config-only change, approved by {TENANT}" in out, f"Q1 the queue job passes a config-only PR the Tenant approved (rc={rc}, {tail(out, -300)})")
    for what, kw in (("no approval", {"reviews": []}), ("ci added last by the lane App", {"events": [labeled(APP, "ci")]}),
                     ("a product file", {"files": ROLLOUT + [f("main.go")]})):
        rc, out, reqs, _ = run_fake(q, gate_routes(**kw), qenv)
        check(rc == 3 and "config-only change" not in out and "no " + REVIEWER + " approval" in out,
              f"Q2 the queue job, {what}: needs the Codex approval, fails (rc={rc})")
    rc, out, reqs, _ = run_fake(q, gate_routes(pr=live_pr(labels=("ci", "needs-owner"))), qenv)
    check(rc == 3 and "needs-owner" in out, f"Q3 the queue job holds a config-only PR under needs-owner (rc={rc})")


def section_u(src, v, ev):
    on = src.split("\non:\n", 1)[1].split("\n\n", 1)[0]
    check("types: [opened, reopened, synchronize, labeled, unlabeled, ready_for_review]" in on, "U1 pull_request_target takes unlabeled")
    expr = once(r"\nconcurrency:\n  group: (\$\{\{ [^\n]* \}\})\n", src, "the workflow concurrency group")
    for action, want in (("unlabeled", "code-review-run-1234"), ("labeled", "code-review-run-1234"), ("synchronize", "code-review-pr-7")):
        ctx = v.context(action, False, ("code-review",), label="needs-owner" if action != "synchronize" else None)
        ctx["github"]["run_id"] = 1234
        ctx["github"]["event_name"] = "pull_request_target"
        got = ev["evaluate"](expr, ctx)[0]
        check(got == want, f"U2 a {action} run's workflow group is {want} (got {got!r})")

    jobs = v.jobs_of(src)

    def outcome(label, labels, fork=False, server=v.GH):
        ctx = v.context("unlabeled", False, labels, label=label, fork=fork, server=server)
        ctx["github"]["event_name"] = "pull_request_target"
        ctx["needs"]["scope"]["outputs"]["config"] = "false"
        ctx["needs"]["scope"]["outputs"]["deps"] = "false"
        ran = v.simulate(ev, jobs, copy.deepcopy(ctx))
        folded, did_fold = v.fold_ran(src, copy.deepcopy(ctx), ran, ev["evaluate"], ev["truthy"])
        return ran, folded, did_fold, v.names(ev, src, ctx)
    ready = ("code-review", "task:ready")
    ran, folded, did, names = outcome("needs-owner", ready)
    check(ran["review"] and did and folded["review"] and names["review"] == REQUIRED,
          f"U3 needs-owner removed (same repository, ready): the codex job runs as {REQUIRED} and its guard starts a review ({ran}, {folded})")
    ran, folded, did, names = outcome("needs-owner", ("code-review",))
    check(ran["review"] and did and not folded["review"] and folded["gate"],
          f"U3 needs-owner removed with task:ready off: the gate steps run, no review is requested ({folded})")
    ran, folded, did, names = outcome("needs-owner", ready, fork=True)
    check(ran["scope"] and ran["gate"] and not ran["review"] and names["gate"] == REQUIRED,
          f"U3 needs-owner removed on a fork head: the hosted scope job and gate run ({ran})")
    ran, folded, did, names = outcome("needs-owner", ready, server=v.GITEA)
    check(ran["scope"] and ran["review"] and ran["gate"], f"U3 needs-owner removed on Gitea: scope, review and gate run ({ran})")
    for label in ("ci", "dept:software", "task:in-progress", "code-review", "needs-coordinator", "agent:opencode"):
        for fork in (False, True):
            for server in (v.GH, v.GITEA):
                ran, folded, did, names = outcome(label, ready, fork=fork, server=server)
                # v5.15.2 (go-xkms PR #2518, Codex round 4 P1): every removal keeps the
                # required check as an API-only gate; only needs-owner
                # starts a review round.
                where = f"{label} removed ({'fork' if fork else 'same repository'}, {'GitHub' if server == v.GH else 'Gitea'})"
                if server == v.GH and not fork:
                    check(ran["review"] and did and names["review"] == REQUIRED and folded["gate"] and not folded["review"]
                          and not ran["scope"] and not ran["gate"],
                          f"U4 {where}: the codex job runs as {REQUIRED} with the gate steps only, no guard or review ({ran}, {folded})")
                else:
                    check(ran["scope"] and ran["gate"] and not ran["review"] and names["gate"] == REQUIRED,
                          f"U4 {where}: scope and the gate run as {REQUIRED}, no review ({ran}, {names})")

    # U5: the guard reads the removal as a fresh request on the live head.
    guard = run_script(step(job(src, "review"), GUARD))
    lab = once(r'\n(case "\$\{EVENT_ACTION\}:\$\{EVENT_LABEL\}" in\n.*?\nesac\n)', guard, "the guard's label case")
    again = once(r'\n(again=""\ncase "\$\{agent\}:\$\{EVENT_ACTION\}:\$\{EVENT_LABEL\}" in\n.*?\nesac\n)', guard, "the guard's reuse case")
    stubs = ("set -euo pipefail\ndie() { echo \"die: $*\"; exit 9; }\nowner_hold() { :; }\n"
             "reusable() { echo ok; }\nagent=codex\nlabels='[]'\n")
    for mine, want in (('[{"state": "APPROVED", "id": 1}]', "reviewed"), ("[]", None)):
        rc, out, _, o = run_fake(stubs + "mine=" + shlex.quote(mine) + "\n" + lab + again + "echo REVIEWS\n", [],
                                 {"EVENT_ACTION": "unlabeled", "EVENT_LABEL": "needs-owner", "EVENT_SHA": HEAD, "REVIEWER": REVIEWER})
        if want:
            check(rc == 0 and o.get("skip") == "reviewed" and "REVIEWS" not in out,
                  f"U5 needs-owner removed on a head Codex approved: the guard ends skip=reviewed, no new round ({rc}, {o})")
        else:
            check(rc == 0 and "skip" not in o and "REVIEWS" in out,
                  f"U5 needs-owner removed on an unreviewed head: the guard goes on to review it ({rc}, {o}, {tail(out, -200)})")
    # And the gate passes on that standing approval (no config-only, the review step ended skip=reviewed).
    env = env_of(src)
    genv = dict(env, REVIEWER=REVIEWER, EVENT_SHA=HEAD, BASE_SHA=BASE, BASE_REF="main", GITHUB_RUN_ID="77",
                SCOPE_RESULT="success", REVIEW_RESULT="success", HEAD_REF="row/12-x", GUARD_SKIP="reviewed",
                CODEX_ATTEMPT_JQ=once(r"\n  CODEX_ATTEMPT_JQ: \|\n(.*?)\n\njobs:\n", src, "CODEX_ATTEMPT_JQ").replace("\n    ", "\n").lstrip())
    files = [f("pkg/x/x.go")]
    routes = gate_routes(files=files, events=[], reviews=[dict(review(REVIEWER), body="ok")],
                         pr=live_pr(labels=("code-review", "task:ready")))
    rc, out, reqs, _ = run_fake(run_script(step(job(src, "review"), GATE)), routes, genv)
    check(rc == 0 and f"{REVIEWER} approved {HEAD}" in out,
          f"U6 needs-owner removed on a head Codex approved: the gate passes on that approval (rc={rc}, {tail(out, -300)})")


def main():
    if not WORKFLOW.is_file():
        fatal(f"no workflow at {WORKFLOW}")
    for tool in ("jq", "bash", "python3"):
        if shutil.which(tool) is None:
            fatal(f"{tool} is not on PATH")
    src = WORKFLOW.read_text()
    v = load_v5130()
    ev = v.load_ev(WORKFLOW)
    env = env_of(src)
    section_v(src)
    section_e(env)
    section_p(env)
    section_a(env)
    section_c(src, env)
    section_c_eval(src, v, ev)
    section_r(src)
    section_n(src, env)
    section_g(src, env)
    section_q(src, env)
    section_u(src, v, ev)
    print(f"{'ALL PASS' if not FAILS else f'{len(FAILS)} FAILED'} (code-review v5.14.7)")
    sys.exit(1 if FAILS else 0)


main()
