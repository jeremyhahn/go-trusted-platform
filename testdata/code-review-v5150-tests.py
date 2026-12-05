"""code-review.yml v5.15.0: the local model's pre-review and fallback review.

Run: python3 -I code-review-v5150-tests.py [path/to/code-review.yml]

A  review-opencode has no server_url fence: it runs on GitHub too.
F  The fork guard: a fork head never reaches the self-hosted `qwen` runner.
B  The fallback runs only when Codex is unavailable (codex_unavailable,
   set from root evidence only), never over a Codex verdict.
C  The verdict line fails closed: missing, duplicate, not last or garbage
   gives no event, and the fallback posts nothing.
E  The posted event is APPROVE or REQUEST_CHANGES, as the codex reviewer.
O  The Ollama address: the runner's OLLAMA_URL, else vars.OLLAMA_URL,
   else fail closed.
V  The version line, the changelog entry and no IP address.

The security review of #210 (MERGE AFTER FIXES):
U  unavailable_text reads 401 only in an HTTP or status form.
T  A run that timed out (exit 124) or was killed (137) never approves.
Z  The fallback refuses an oversize diff or path list, and a binary diff.
R  The opencode log tail and error text are redacted of the model endpoint.
H  The post-time holds: retarget, needs-owner, task:in-progress.
P  An APPROVE whose body names a P0 or P1 is refused.
K  review-opencode's concurrency group: one review per PR and head.
X  The ruling: Codex reviews a head the local model approved; while Codex
   is unavailable the fallback approval stands.

Expressions are evaluated by the v5.12.10 tests' evaluator (loaded through
code-review-v5130-tests.py). Shell snippets run under bash with no network.
"""
import importlib.util
import os
import pathlib
import re
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
WORKFLOW = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else HERE.parent / "code-review.yml"
GH = "https://github.com"
GITEA = "https://gitea.example"
REPO = "o/r"
FAILS = []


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
    return once(r"\n      - name: " + re.escape(name) + r"\n(.*?)(?=\n      - (?:name|uses): |\Z)",
                text, f"the step '{name}'")


def block(text, k):
    m = re.search(r"\n    " + k + r": >-\n((?:      [^\n]*\n?)+)", "\n" + text)
    return " ".join(l.strip() for l in m.group(1).splitlines() if l.strip()) if m else ""


def key(text, k):
    m = re.search(r"\n      " + k + r": ([^\n]*)", "\n" + text)
    return m.group(1).strip() if m else ""


def between(text, start, end, what):
    i = text.find(start)
    if i < 0:
        fatal(f"{what}: no start {start!r}")
    j = text.find(end, i)
    if j < 0:
        fatal(f"{what}: no end {end!r}")
    lines = text[i:j + len(end)].split("\n")
    pad = len(lines[-1]) - len(lines[-1].lstrip()) if len(lines) > 1 else 0
    first = lines[0]
    return "\n".join([first] + [l[pad:] if l.startswith(" " * pad) else l.lstrip() for l in lines[1:]])


def bash(script, env=None):
    r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=60,
                       env=dict({"PATH": os.environ.get("PATH", "/usr/bin:/bin")}, **(env or {})))
    return r.returncode, r.stdout + r.stderr


def load_ev():
    spec = importlib.util.spec_from_file_location("code_review_v5130", HERE / "code-review-v5130-tests.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.load_ev(WORKFLOW)


def ctx(server=GH, fork=False, result="success", agent="codex", ran="true", unavailable="false"):
    pr = {"number": 7, "state": "open", "draft": False,
          "labels": [{"name": "code-review"}, {"name": "task:ready"}],
          "head": {"repo": {"full_name": "fork/r" if fork else REPO}, "sha": "a" * 40}, "base": {"ref": "main"}}
    return {"github": {"server_url": server, "repository": REPO,
                       "event": {"action": "synchronize", "pull_request": pr}},
            "vars": {"CODEX_REVIEWER": "review-codex[bot]", "OLLAMA_URL": "http://ollama.example:11434"},
            "needs": {"review": {"result": result, "outputs": {
                "agent": agent, "model": "m", "codex_ran": ran, "codex_unavailable": unavailable, "round": "1"}}}}


def runs(ev, cond, c):
    return ev["truthy"](ev["evaluate"](cond, c, True)[0])


def value(ev, expr, c):
    return ev["evaluate"](expr, c, True)[0]


def section_a_f_b(src, ev):
    oc = job(src, "review-opencode")
    cond = block(oc, "if")
    check(cond != "", "A0 review-opencode has a folded `if:`")
    check("github.server_url != 'https://github.com'" not in cond,
          "A1 review-opencode's `if:` has no server_url != GitHub fence")
    check(runs(ev, cond, ctx()), "A2 on GitHub a same-repo head the codex job reviewed runs the pre-review")
    check(runs(ev, cond, ctx(server=GITEA)), "A3 on Gitea the same head runs the pre-review")
    check(runs(ev, cond, ctx(agent="opencode", ran="false")), "A4 a head routed agent:opencode runs it on GitHub")

    check("&& github.event.pull_request.head.repo.full_name == github.repository" in cond,
          "F1 the `if:` names the fork guard itself")
    bad = []
    for server in (GH, GITEA):
        for result in ("success", "failure"):
            for agent in ("codex", "opencode"):
                for ran in ("true", "false"):
                    for un in ("true", "false"):
                        if runs(ev, cond, ctx(server, True, result, agent, ran, un)):
                            bad.append((server, result, agent, ran, un))
    check(not bad, f"F2 a fork head never runs review-opencode, in any of 32 cases ({bad[:2]})")
    check(re.search(r"\n    runs-on: qwen  # CUSTOMIZE: [^\n]*# self-hosted: ", "\n" + oc) is not None,
          "F3 review-opencode stays on `runs-on: qwen` with its CUSTOMIZE and self-hosted waivers")
    check(re.search(r"\$\{\{\s*secrets\.", oc) is None, "F4 review-opencode reads no secret")

    mode = once(r"\n      MODE: ([^\n]*)", "\n" + oc, "MODE")
    want = {("success", "false", GH): "prereview", ("success", "true", GH): "prereview",
            ("failure", "false", GH): "prereview", ("failure", "true", GH): "fallback",
            ("failure", "true", GITEA): "prereview", ("cancelled", "true", GH): "prereview"}
    bad = [(k, value(ev, mode, ctx(result=k[0], unavailable=k[1], server=k[2])))
           for k in want if value(ev, mode, ctx(result=k[0], unavailable=k[1], server=k[2])) != want[k]]
    check(not bad, f"B1 MODE is fallback only for a red codex job with codex_unavailable on GitHub ({bad})")
    check(runs(ev, cond, ctx(result="failure", ran="false", unavailable="true")),
          "B2 a red codex job with Codex unavailable runs the fallback even when codex never ran")
    check(not runs(ev, cond, ctx(result="failure", ran="false", unavailable="false")),
          "B3 a red codex job that never ran Codex, and is not unavailable, runs nothing")
    check(not runs(ev, cond, ctx(result="failure", ran="false", unavailable="true", server=GITEA)),
          "B4 Gitea has no fallback")

    rv = job(src, "review")
    out = once(r"\n      codex_unavailable: ([^\n]*)", "\n" + rv, "the codex_unavailable output")
    check(out == "${{ steps.guard.outputs.unavailable == 'true' || steps.codex.outputs.unavailable == 'true' }}",
          "B5 the codex job's output codex_unavailable reads only the guard's and the codex step's `unavailable`")
    writes = [m.start() for m in re.finditer(r'echo "unavailable=true"', rv)]
    fn = rv.find("codex_unavailable() {")
    check(len(writes) == 1 and fn >= 0 and 0 < writes[0] - fn < 200,
          f"B6 `unavailable=true` is written only inside codex_unavailable() ({len(writes)} writes)")
    calls = re.findall(r"unavailable_text ([^;\n|&]*)", rv)
    check(calls and all("codex.log" not in c and "findings" not in c for c in calls),
          f"B7 the unavailability text is read only from root logs, never codex.log ({calls})")
    post = step(oc, "Post the opencode review")
    fb = post[post.find("# FALLBACK"):]
    check(fb.find("standing=$(decided") >= 0 and fb.find("standing=$(decided") < fb.find('api POST "/pulls/$PR_NUM/reviews"'),
          "B8 the fallback reads any decisive review on the head before posting, and posts nothing over it")
    guard = step(oc, "Check the token, the request, the head, any standing verdict and the model")
    check('echo "skip=decided"' in guard or "skip=decided" in guard,
          "B9 the fallback guard ends skip=decided when a decisive review stands")


def section_c(src):
    oc = job(src, "review-opencode")
    rs = step(oc, "Review the head with opencode")
    snip = between(rs, 'event=""', 'echo "The local model\'s fallback verdict on $EVENT_SHA: $event."\n          fi',
                   "the verdict parse")
    snip = snip.replace('"$WORK/', '"$W/')
    cases = (
        ("approve", "Fine.\n\nVERDICT: APPROVE\n", "fallback", 1, 0, "APPROVE"),
        ("request", "P1 bug.\nVERDICT: REQUEST_CHANGES\n\n", "fallback", 1, 0, "REQUEST_CHANGES"),
        ("missing", "Looks fine to me.\n", "fallback", 1, 1, None),
        ("duplicate", "VERDICT: REQUEST_CHANGES\nVERDICT: APPROVE\n", "fallback", 1, 1, None),
        ("not last", "VERDICT: APPROVE\nmore text\n", "fallback", 1, 1, None),
        ("garbage", "VERDICT: approve-ish\n", "fallback", 1, 1, None),
        ("lowercase", "verdict: APPROVE\n", "fallback", 1, 1, None),
        ("empty", "", "fallback", 1, 1, None),
        ("unclean approve", "VERDICT: APPROVE\n", "fallback", 0, 1, None),
        ("unclean request", "VERDICT: REQUEST_CHANGES\n", "fallback", 0, 0, "REQUEST_CHANGES"),
        ("prereview missing", "No verdict.\n", "prereview", 1, 0, None),
    )
    for name, body, mode, clean, rc_want, ev_want in cases:
        with tempfile.TemporaryDirectory() as d:
            pathlib.Path(d, "body.md").write_text(body)
            script = ("set -euo pipefail\nW=" + d + "\nEVENT_SHA=abc\nMODE=" + mode + "\nclean=" + str(clean) + "\n"
                      "die() { echo \"::error::$*\" >&2; exit 1; }\n" + snip + "\necho DONE\n")
            rc, out = bash(script)
            ev_file = pathlib.Path(d, "event")
            got = ev_file.read_text().strip() if ev_file.exists() else None
            ok = (rc != 0) == bool(rc_want) and got == ev_want and (rc == 0 or "::error::" in out)
            check(ok, f"C {name}: rc={rc} event={got!r} (want fail={bool(rc_want)}, event={ev_want!r})")
    check("[ \"$(cat \"$WORK/rc.1\")\" != 0 ] || clean=1" in rs,
          "C+ only a first run that exited 0 with a marked body is clean")


def section_e(src):
    oc = job(src, "review-opencode")
    env_rev = once(r"\n      REVIEWER: ([^\n]*)", "\n" + oc, "REVIEWER")
    check(env_rev == "${{ github.server_url != 'https://github.com' && 'opencode' || vars.CODEX_REVIEWER }}",
          "E1 on GitHub the reviewer is vars.CODEX_REVIEWER, the codex job's identity")
    lt = once(r"\n          load_token\(\) \{\n(.*?)\n          \}\n", "\n" + oc, "load_token")
    check("^ghs_" in lt and "Authorization: Bearer" in lt and 'chmod 600 "$HDR"' in lt,
          "E2 the GitHub token is the App installation token, sent as Bearer, root-only")
    post = step(oc, "Post the opencode review")
    case = between(post, 'case "$event" in', "esac", "the event case")
    for ev_in, want_rc, want in (("APPROVE", 0, "APPROVED"), ("REQUEST_CHANGES", 0, "CHANGES_REQUESTED"),
                                 ("COMMENT", 1, ""), ("", 1, ""), ("approve", 1, "")):
        rc, out = bash("set -euo pipefail\nEVENT_SHA=abc\nevent='" + ev_in + "'\n"
                       "die() { echo \"::error::$*\" >&2; exit 1; }\n" + case + "\necho \"want=$want\"\n")
        check((rc != 0) == bool(want_rc) and (want_rc or f"want={want}" in out),
              f"E3 event {ev_in!r} -> {'fail closed' if want_rc else want} (rc={rc})")
    check("'{event: $e, commit_id: $s," in post, "E4 the fallback posts the parsed event, not COMMENT")
    check('[ "$(jq -r \'.state // empty\' <<<"$got")" = "$want" ]' in post
          and '[ "$(jq -r \'.user.login // empty\' <<<"$got")" = "$REVIEWER" ]' in post,
          "E5 the fallback verifies the filed state and that it was filed as the reviewer")
    check("<!-- codex-review:verdict head=\\($s) round=\\($r) -->" in post and "patch=" not in post,
          "E6 the fallback carries the codex verdict marker with head= and round=, no patch=")
    check('[ "$FORGE" = github ] || die' in post, "E7 the fallback posts on GitHub only")


def section_o(src):
    oc = job(src, "review-opencode")
    check(re.search(r"\n      OLLAMA_URL: ", "\n" + oc) is None,
          "O1 the job sets no OLLAMA_URL of its own (the runner's would be hidden)")
    check("\n      OLLAMA_URL_VAR: ${{ vars.OLLAMA_URL }}" in "\n" + oc, "O2 the repo variable comes in as OLLAMA_URL_VAR")
    line = "OLLAMA_URL=${OLLAMA_URL:-${OLLAMA_URL_VAR:-}}"
    check(line in oc, "O3 lib.sh resolves the runner's OLLAMA_URL first")
    guard = step(oc, "Check the token, the request, the head, any standing verdict and the model")
    empty = between(guard, '[ -n "$OLLAMA_URL" ] ||', "(v5.15.0)\"", "the empty-address check")
    for runner, var, want in (("http://runner.example", "http://var.example", "http://runner.example"),
                              ("", "http://var.example", "http://var.example"),
                              (None, "http://var.example", "http://var.example"),
                              ("", "", None), (None, None, None)):
        env = {}
        if runner is not None:
            env["OLLAMA_URL"] = runner
        if var is not None:
            env["OLLAMA_URL_VAR"] = var
        rc, out = bash("set -euo pipefail\ndie() { echo \"::error::$*\" >&2; exit 1; }\n" + line + "\n"
                       + empty + "\necho \"url=$OLLAMA_URL\"\n", env)
        ok = (rc != 0 and "::error::" in out) if want is None else (rc == 0 and f"url={want}" in out)
        check(ok, f"O4 runner={runner!r} var={var!r} -> {want or 'fail closed'} (rc={rc})")


def section_v(src):
    check(re.match(r"# code-review-template: v5\.(15\.([1-9]\d*)|(1[6-9]|[2-9]\d)\.\d+) ", src) is not None,
          "V1 line 1 is v5.15.1 or later (v5.15.0 plus ci-template v1.81)")
    head = src.split("\njobs:\n")[0]
    check("\n# v5.15.0 (" in head and head.find("\n# v5.15.0 (") < head.find("\n# v5.14.8 ("),
          "V2 the v5.15.0 changelog entry comes before v5.14.8's")
    entry = head[head.find("\n# v5.15.0 ("):head.find("\n# v5.14.8 (")]
    check("OLLAMA_URL" in entry and "code-review-v5150-tests.py" in entry,
          "V3 the entry names the OLLAMA_URL choice and this test file")
    check(re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", src) is None, "V4 the workflow holds no IP address")
    check(re.search(r"\bCA\b", entry) is None, "V5 the entry says Tenant Agent, never the abbreviation")


def fn(text, name):
    """A shell function at the steps' 10-space indentation, dedented."""
    body = once(r"\n(          " + re.escape(name) + r"\(\) \{.*?\n          \}\n)", "\n" + text, f"the function {name}")
    return "\n".join(l[10:] if l.startswith(" " * 10) else l for l in body.split("\n"))


DIE = "die() { echo \"::error::$*\" >&2; exit 1; }\n"


def section_u(src):
    ut = fn(job(src, "review"), "unavailable_text")
    for text, want in (("HTTP 401", True), ("error: http/1.1 401 Unauthorized", True), ("HTTP/2 401", True),
                       ("status 401", True), ('{"status":401,"error":"x"}', True), ("status code: 401", True),
                       ("error code 401", True), ("401 Unauthorized", True), ("You've hit your usage limit", True),
                       ("processed 401 files", False), ("line 401: ok", False), ("PR #401 merged", False),
                       ("pid 14012 exited", False), ("listening on port 4010", False), ("took 401ms", False),
                       ("status 4010", False), ("HTTP 4012", False), ("", False)):
        with tempfile.TemporaryDirectory() as d:
            f = pathlib.Path(d, "log")
            f.write_text(text + "\n" if text else "")
            rc, _ = bash(ut + f"\nunavailable_text {f}\n")
            check((rc == 0) == want, f"U {text!r} -> {'unavailable' if want else 'not unavailable'} (rc={rc})")


def verdict_run(rs, rc1, out1, rc2=0, out2="", mode="fallback"):
    """Runs the step from `clean=0` to the verdict with run_reviewer stubbed."""
    snip = between(rs, "clean=0", 'echo "The local model\'s fallback verdict on $EVENT_SHA: $event."\n          fi',
                   "the clean flag and the verdict")
    with tempfile.TemporaryDirectory() as d:
        w = pathlib.Path(d)
        nonce = "n" * 24
        mark = lambda b: f"<!-- opencode-review:start {nonce} -->\n{b}<!-- opencode-review:end {nonce} -->\n" if b else "no marks\n"
        (w / "o1").write_text(mark(out1))
        (w / "o2").write_text(mark(out2))
        stub = ("run_reviewer() { cp \"$WORK/o$1\" \"$WORK/out.$1\"; case $1 in 1) echo " + str(rc1) + ";; *) echo "
                + str(rc2) + ";; esac > \"$WORK/rc.$1\"; }\n")
        script = ("set -euo pipefail\nWORK=" + d + "\nEVENT_SHA=abc\nMODE=" + mode + "\nnonce=" + nonce + "\n" + DIE
                  + stub + fn(rs, "body_of") + "\nrun_reviewer 1\n" + snip + "\necho DONE\n")
        rc, out = bash(script)
        ev = (w / "event").read_text().strip() if (w / "event").exists() else None
    return rc, out, ev


def section_t(src):
    rs = step(job(src, "review-opencode"), "Review the head with opencode")
    ok_body = "Read all of it. No findings.\nVERDICT: APPROVE\n"
    for rc1 in (124, 137, 1):
        rc, out, ev = verdict_run(rs, rc1, ok_body)
        check(rc != 0 and ev is None and "::error::" in out,
              f"T1 a first run that exited {rc1} with a marked APPROVE never approves (rc={rc}, event={ev!r})")
        rc, out, ev = verdict_run(rs, rc1, "", 0, ok_body)
        check(rc != 0 and ev is None, f"T2 exit {rc1} with no body, then a resumed APPROVE: no approval (rc={rc}, event={ev!r})")
        rc, out, ev = verdict_run(rs, rc1, "P1 race.\nVERDICT: REQUEST_CHANGES\n")
        check(rc == 0 and ev == "REQUEST_CHANGES", f"T3 exit {rc1} with REQUEST_CHANGES still rejects (event={ev!r})")
    rc, out, ev = verdict_run(rs, 0, ok_body)
    check(rc == 0 and ev == "APPROVE", f"T4 a clean exit-0 run approves (rc={rc}, event={ev!r})")
    check('echo "opencode run $n ended with exit $rc."' in rs and "timeout -k 30" in rs,
          "T5 the run is bounded by timeout -k and its exit recorded")


def section_p(src):
    rs = step(job(src, "review-opencode"), "Review the head with opencode")
    for name, body, want in (
            ("a listed P1", "- **P1** unchecked length in `a.go:12`\nVERDICT: APPROVE\n", None),
            ("a P0 heading", "### P0\nRCE in the parser.\nVERDICT: APPROVE\n", None),
            ("P1 after a negation elsewhere", "No tests; P1 race in b.go\nVERDICT: APPROVE\n", None),
            ("severity: P1", "Finding: x (severity: P1)\nVERDICT: APPROVE\n", None),
            ("no P0 or P1", "No P0 or P1 findings.\nVERDICT: APPROVE\n", "APPROVE"),
            ("0 P0, 0 P1", "Counts: 0 P0, 0 P1, 2 P2.\nVERDICT: APPROVE\n", "APPROVE"),
            ("without P0/P1", "Reviewed whole, without P0/P1 issues.\nVERDICT: APPROVE\n", "APPROVE"),
            ("only P2/P3", "- **P2** naming\n- **P3** typo\nVERDICT: APPROVE\n", "APPROVE"),
            ("P1 with REQUEST_CHANGES", "- **P1** bug\nVERDICT: REQUEST_CHANGES\n", "REQUEST_CHANGES")):
        rc, out, ev = verdict_run(rs, 0, body)
        ok = (ev == want and rc == 0) if want else (ev is None and rc != 0 and "names a P0 or P1" in out)
        check(ok, f"P {name} -> {want or 'refused'} (rc={rc}, event={ev!r})")


def section_z(src):
    oc = job(src, "review-opencode")
    ff = fn(oc, "fallback_fits")
    lim_d = int(once(r"\n      FALLBACK_MAX_DIFF_BYTES: ([0-9]+)\n", "\n" + oc, "FALLBACK_MAX_DIFF_BYTES"))
    lim_f = int(once(r"\n      FALLBACK_MAX_FILES_BYTES: ([0-9]+)\n", "\n" + oc, "FALLBACK_MAX_FILES_BYTES"))
    check(0 < lim_d <= 192 * 1024 and 0 < lim_f <= lim_d,
          f"Z0 the limits are set and leave a model slot room for the prompt ({lim_d}, {lim_f}; v5.16.1: 192 KiB at most)")
    prep = step(oc, "Prepare the reviewer's config, the change and the prompt")
    i, j = prep.find('fallback_fits "$OC_DATA/change.diff" "$OC_DATA/files.txt"'), prep.find("nonce=$(od")
    check(0 < i < j and 'if [ "$MODE" = fallback ]; then' in prep[i - 80:i],
          "Z1 the fallback sizes the change before the prompt is written")
    small = "diff --git a/x.go b/x.go\n+ok\n"
    for name, diff, files, env, want in (
            ("a small text diff", small, "x.go\n", {}, 0),
            ("a diff one byte over", "x" * (lim_d + 1), "x.go\n", {}, 1),
            ("a diff at the limit", "x" * lim_d, "x.go\n", {}, 0),
            ("a path list over", small, "p\n" * (lim_f // 2 + 1), {}, 1),
            ("a binary file", small + "Binary files a/i.png and b/i.png differ\n", "i.png\n", {}, 1),
            ("a binary patch", small + "GIT binary patch\n", "i.png\n", {}, 1),
            ("an unset limit", small, "x.go\n", {"FALLBACK_MAX_DIFF_BYTES": ""}, 1),
            ("a garbage limit", small, "x.go\n", {"FALLBACK_MAX_FILES_BYTES": "8k"}, 1)):
        with tempfile.TemporaryDirectory() as d:
            pathlib.Path(d, "c").write_text(diff)
            pathlib.Path(d, "f").write_text(files)
            e = {"FALLBACK_MAX_DIFF_BYTES": str(lim_d), "FALLBACK_MAX_FILES_BYTES": str(lim_f)}
            e.update(env)
            rc, out = bash("set -euo pipefail\n" + DIE + ff + f"\nfallback_fits {d}/c {d}/f\necho FITS\n", e)
            ok = (rc == 0 and "FITS" in out) if want == 0 else (rc != 0 and "::error::" in out and "FITS" not in out)
            check(ok, f"Z {name} -> {'fits' if want == 0 else 'refused'} (rc={rc})")


def section_r(src):
    oc = job(src, "review-opencode")
    rd = fn(oc, "redact")
    ip4 = ".".join(["10", "20", "30", "40"])
    ip6 = "fd00:" + ":1"
    url = "http://GPU-Box.Example.test:11434/"
    log = "\n".join([
        f"ERROR service=ollama baseURL={url}v1 failed",
        "dial tcp gpu-box.EXAMPLE.test:11434: connect: connection refused",
        "retrying gpu-box in 5s",
        f"resolved to {ip4}:11434 and [{ip6}]:11434",
        "proxy https://proxy.corp.example/x and a full v6 2001:db8:1:2:3:4:5:6",
        "plain line, P1 at 12:34:56"])
    with tempfile.TemporaryDirectory() as d:
        pathlib.Path(d, "log").write_text(log + "\n")
        rc, out = bash("set -euo pipefail\n" + rd + f"\nredact < {d}/log\n", {"OLLAMA_URL": url})
    low = out.lower()
    leaks = [s for s in ("gpu-box", "example.test", "11434/", ip4, ip6, "proxy.corp", "2001:db8") if s.lower() in low]
    check(rc == 0 and not leaks, f"R1 no endpoint URL, host, short name or IP survives ({leaks}, rc={rc})")
    check(out.count("\n") == log.count("\n") + 1 and "plain line, P1 at 12:34:56" in out and "[endpoint]" in out,
          "R2 every line is kept, the rest of the text (timestamps too) unchanged")
    rc, out = bash("set -euo pipefail\n" + rd + "\nprintf 'a\\nb' | redact\n", {"OLLAMA_URL": ""})
    check(rc == 0 and out == "a\nb\n", f"R3 with no OLLAMA_URL, ordinary text passes through ({out!r})")
    rs = step(oc, "Review the head with opencode")
    check('tail -n 20 "$WORK/log.$n" 2>/dev/null | redact > "$WORK/tail.$n"' in rs
          and 'tail -n 20 "$WORK/log.$n" || true' not in rs
          and "withheld: it could not be redacted" in rs,
          "R4 run_reviewer prints the log tail only through redact, and withholds it when redact fails")
    check(len(re.findall(r'tail -c 2000 "\$WORK/(?:resolved|agent)\.err" \| redact', rs)) == 2
          and not re.search(r'tail -c 2000 "\$WORK/(?:resolved|agent)\.err"\)', rs),
          "R5 the opencode debug errors are redacted too")
    clean = step(oc, "Remove the credential header, uid 1000's processes and the review files")
    check('head -c 2000 "$WORK/error" | redact' in clean and '$(head -c 2000 "$WORK/error")' not in clean,
          "R6 the closing ::error prints the error text only through redact")


def section_h(src):
    oc = job(src, "review-opencode")
    lib = fn(oc, "owner_hold") + fn(oc, "post_hold")
    codex_hold = fn(job(src, "review"), "owner_hold")
    strip = lambda t: [l for l in t.split("\n") if l.strip() and not l.strip().startswith("#")]
    check(strip(codex_hold) == strip(fn(oc, "owner_hold")), "H0 owner_hold is the codex job's, line for line")
    post = step(oc, "Post the opencode review")
    fb = post[post.find("# FALLBACK"):]
    check(0 < fb.find('post_hold "$event"') < fb.find('api POST "/pulls/$PR_NUM/reviews"')
          and fb.find("standing=$(decided") < fb.find('post_hold "$event"'),
          "H1 the fallback runs post_hold after the standing-verdict read and immediately before the POST")
    sha = "a" * 40
    base = {"state": "open", "head": {"sha": sha}, "base": {"ref": "main"}, "draft": False,
            "labels": [{"name": "code-review"}, {"name": "task:ready"}]}
    lab = lambda *n: [{"name": x} for x in ("code-review", "task:ready") + n]
    for name, pr, event, want_rc, want_post, want_out in (
            ("clean, APPROVE", base, "APPROVE", 0, True, None),
            ("retargeted, APPROVE", dict(base, base={"ref": "dev"}), "APPROVE", 0, False, "retargeted"),
            ("retargeted, REQUEST_CHANGES", dict(base, base={"ref": "dev"}), "REQUEST_CHANGES", 0, False, "retargeted"),
            ("needs-owner, APPROVE", dict(base, labels=lab("needs-owner")), "APPROVE", 1, False, "needs-owner"),
            ("needs-owner, REQUEST_CHANGES", dict(base, labels=lab("needs-owner")), "REQUEST_CHANGES", 0, True, None),
            ("task:in-progress, APPROVE", dict(base, labels=lab("task:in-progress")), "APPROVE", 0, False, "in-progress"),
            ("moved head, APPROVE", dict(base, head={"sha": "b" * 40}), "APPROVE", 0, False, "moved"),
            ("closed, APPROVE", dict(base, state="closed"), "APPROVE", 0, False, "closed"),
            ("draft, APPROVE", dict(base, draft=True), "APPROVE", 0, False, "draft")):
        with tempfile.TemporaryDirectory() as d:
            pathlib.Path(d, "pr.json").write_text(__import__("json").dumps(pr))
            script = ("set -euo pipefail\n" + DIE + "api() { cat \"$WORK/pr.json\"; }\n" + lib
                      + f"\npost_hold {event}\necho POSTING\n")
            rc, out = bash(script, {"WORK": d, "PR_NUM": "7", "EVENT_SHA": sha, "BASE_REF": "main",
                                    "GITHUB_OUTPUT": d + "/out"})
            o = pathlib.Path(d, "out").read_text() if pathlib.Path(d, "out").exists() else ""
        ok = rc == want_rc and ("POSTING" in out) == want_post and (want_out is None or want_out in out)
        if want_out == "needs-owner":
            ok = ok and "skip=needs-owner" in o
        check(ok, f"H {name} -> {'posts' if want_post else 'posts nothing'}, rc {want_rc} (rc={rc})")


def section_k(src, ev):
    oc = job(src, "review-opencode")
    grp = once(r"\n    concurrency:\n      group: ([^\n]*)\n      cancel-in-progress: false\n", "\n" + oc,
               "review-opencode's concurrency group")
    c = ctx()
    g1 = value(ev, grp, c)
    c2 = ctx()
    c2["github"]["event"]["action"] = "labeled"
    c2["github"]["event"]["label"] = {"name": "task:ready"}
    c3 = ctx()
    c3["github"]["event"]["pull_request"]["head"]["sha"] = "b" * 40
    check(g1 == "code-review-opencode-7-" + "a" * 40, f"K1 the group is the PR and its head ({g1})")
    check(value(ev, grp, c2) == g1, "K2 a `labeled` event on the same head joins the same group")
    check(value(ev, grp, c3) != g1, "K3 another head is another group")
    rv_grp = once(r"\n    concurrency:\n      group: >-\n(.*?)\n      cancel-in-progress: false\n", "\n" + job(src, "review"),
                  "the codex job's group")
    rv = value(ev, "".join(l.strip() + " " for l in rv_grp.splitlines()).strip(), c)
    check(rv != g1, f"K4 it never shares the codex job's group ({rv})")


def section_x(src):
    rv = job(src, "review")
    m = once(r"\[ \"\$FORGE\" = github \] &&\n\s+! jq -e '([^\n]*)' <<<\"\$mine\" >/dev/null; then\n\s+: > \"\$WORK/fallback-approved\"",
             rv, "the fallback-approval test")
    sha = "a" * 40
    fb = {"state": "APPROVED", "body": f"<!-- codex-review:verdict head={sha} round=2 -->\n<!-- opencode-review:verdict head={sha} -->\n## Fallback review: APPROVED\n"}
    cx = {"state": "APPROVED", "body": f"<!-- codex-review:verdict head={sha} patch={'b' * 40} round=1 -->\n## Codex review: Approve\n"}
    forged = {"state": "APPROVED", "body": f"<!-- codex-review:verdict head={sha} round=1 -->\n## Codex review: Approve\n<!-- opencode-review:verdict head={sha} -->\n"}
    rc_ = {"state": "REQUEST_CHANGES", "body": "x"}
    import json as _j
    for name, mine, codex_has in (("only the fallback's approval", [fb], False),
                                  ("a Codex approval", [cx], True),
                                  ("the fallback's and a Codex approval", [fb, cx], True),
                                  ("a Codex approval quoting the opencode marker later", [forged], True)):
        r = subprocess.run(["jq", "-e", m], input=_j.dumps(mine), capture_output=True, text=True)
        check((r.returncode == 0) == codex_has,
              f"X1 {name}: {'reused (skip=reviewed)' if codex_has else 'Codex reviews the head'} (jq rc={r.returncode})")
    cu = fn(rv, "codex_unavailable")
    for has_fb in (True, False):
        with tempfile.TemporaryDirectory() as d:
            if has_fb:
                pathlib.Path(d, "fallback-approved").touch()
            rc, out = bash("set -euo pipefail\n" + cu + "\ncodex_unavailable 'usage limit'\necho RETURNED\n",
                           {"WORK": d, "EVENT_SHA": sha, "GITHUB_OUTPUT": d + "/out"})
            o = pathlib.Path(d, "out").read_text()
        if has_fb:
            check(rc == 0 and "RETURNED" not in out and "skip=reviewed" in o and "unavailable=true" in o,
                  "X2 Codex unavailable on a fallback-approved head: the approval stands, skip=reviewed, green")
        else:
            check("RETURNED" in out and "skip=" not in o and "unavailable=true" in o,
                  "X3 Codex unavailable on any other head: unchanged (the caller dies, the fallback runs)")
    post = step(rv, "Post the verdict")
    check(post.find('[ -e "$WORK/fallback-approved" ] && [ -s "$WORK/codex-unavailable" ]') < post.find('if [ "$NOCODE" = true ]; then'),
          "X4 the posting step posts nothing when the review step found Codex unavailable on a fallback-approved head")
    head = src.split("\njobs:\n")[0]
    entry = head[head.find("\n# v5.15.0 ("):head.find("\n# v5.14.8 (")]
    check("CODEX REVIEWS EVERY PR" in entry and "NOT YET BUILT" in entry,
          "X5 the entry documents the ruling and the missing post-merge path")


def main():
    if not WORKFLOW.is_file():
        fatal(f"no workflow at {WORKFLOW}")
    src = WORKFLOW.read_text()
    ev = load_ev()
    section_v(src)
    section_a_f_b(src, ev)
    section_c(src)
    section_e(src)
    section_o(src)
    section_u(src)
    section_t(src)
    section_p(src)
    section_z(src)
    section_r(src)
    section_h(src)
    section_k(src, ev)
    section_x(src)
    print(f"{'ALL PASS (code-review v5.15.0)' if not FAILS else f'{len(FAILS)} FAILED'}")
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
