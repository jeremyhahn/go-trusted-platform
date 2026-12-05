"""Tests for code-review v5.16.1 (Tenant Agent order 13:34Z, 2026-12-05).

Every fallback review refused that day was refused for size: the limits were
written for a 64k-token context, while each of the model server's 8 slots now
has 262144 tokens. v5.16.1 sets FALLBACK_MAX_DIFF_BYTES to 196608 and
FALLBACK_MAX_FILES_BYTES to 16384, corrects the refusal message, and tries the
model-server check three times, 20 s apart, so a server restart does not fail a
running job. A change over the limits still fails closed.

  V  line 1 and the header entry
  L  the limits and the retry settings in the opencode job's env
  M  no refusal names the 64k-token context
  R  the server check, run with a stubbed curl and sleep: served on the first
     try, served after a restart, never served (fails closed after three tries)
  Z  fallback_fits at the new limits
  S  the file stays under the workflow size ceiling; the moved changelog is in
     README.md

Run: python3 -I software/templates/github-actions/testdata/code-review-v5161-tests.py [code-review.yml]
"""
import os
import pathlib
import re
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
WORKFLOW = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else HERE.parent / "code-review.yml"
README = HERE.parent / "README.md"
CEILING = 480_000
FAILS = []


def fatal(msg):
    print(f"FATAL: {msg}")
    sys.exit(2)


def check(ok, what):
    print(f"{'ok  ' if ok else 'FAIL'} {what}")
    if not ok:
        FAILS.append(what)


def once(pattern, text, what):
    m = re.findall(pattern, text, re.S)
    if len(m) != 1:
        fatal(f"{what}: {len(m)} matches")
    return m[0]


def job(src, name):
    return once(r"\n  " + re.escape(name) + r":\n(.*?)(?=\n  [a-z][a-z0-9-]*:\n|\Z)", src, f"the job '{name}'")


def fn(text, name):
    body = once(r"\n(          " + re.escape(name) + r"\(\) \{.*?\n          \}\n)", "\n" + text, f"the function {name}")
    return "\n".join(l[10:] if l.startswith(" " * 10) else l for l in body.split("\n"))


def env_int(text, k):
    return int(once(r"\n      " + k + r": ([0-9]+)\n", "\n" + text, k))


DIE = "die() { echo \"::error::$*\" >&2; exit 1; }\n"


def bash(script, env, path_dir):
    e = {"PATH": f"{path_dir}:" + os.environ.get("PATH", "/usr/bin:/bin")}
    e.update(env)
    r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=60, env=e)
    return r.returncode, r.stdout + r.stderr


def server_check(oc):
    """The model-server check: model_served() through its die line, dedented."""
    body = once(r"\n(          model_served\(\) \{.*?\n            die \"the model server \(OLLAMA_URL\)[^\n]*\n)",
                "\n" + oc, "the server check")
    return "\n".join(l[10:] if l.startswith(" " * 10) else l for l in body.split("\n"))


# A curl stub: fails while the count file is below DOWN, then writes the
# response for the URL it is asked for (TAGS or MODELS, empty = no answer).
CURL = r"""#!/bin/bash
n=$(cat "$STUB/count" 2>/dev/null || echo 0)
out="" url=""
while [ $# -gt 0 ]; do
  case "$1" in -o) out="$2"; shift 2 ;; http*) url="$1"; shift ;; *) shift ;; esac
done
case "$url" in */api/tags) echo $((n + 1)) > "$STUB/count" ;; esac
[ "$n" -lt "$DOWN" ] && exit 7
case "$url" in
  */api/tags) [ -n "$TAGS" ] || exit 22; printf '%s' "$TAGS" > "$out" ;;
  */v1/models) [ -n "$MODELS" ] || exit 22; printf '%s' "$MODELS" > "$out" ;;
esac
"""
SLEEP = "#!/bin/bash\necho \"$1\" >> \"$STUB/sleeps\"\n"


def section_v(src):
    check(re.match(r"# code-review-template: v5\.(16\.([1-9]|\d\d+)|(1[7-9]|[2-9]\d)\.\d+) --", src) is not None,
          "V1 line 1 is v5.16.1 or later")
    head = src.split("\njobs:\n", 1)[0]
    check("\n# v5.16.1 (2026-12-05, Tenant Agent order 13:34Z)" in head and "code-review-v5161-tests.py" in head,
          "V2 the header has the v5.16.1 entry and names this suite")


def section_l(oc):
    check(env_int(oc, "FALLBACK_MAX_DIFF_BYTES") == 196608, "L1 FALLBACK_MAX_DIFF_BYTES is 196608")
    check(env_int(oc, "FALLBACK_MAX_FILES_BYTES") == 16384, "L2 FALLBACK_MAX_FILES_BYTES is 16384")
    check(env_int(oc, "SERVE_TRIES") == 3, "L3 SERVE_TRIES is 3")
    check(env_int(oc, "SERVE_WAIT") == 20, "L4 SERVE_WAIT is 20")


def section_m(oc):
    code = "\n".join(l for l in oc.split("\n") if not l.lstrip().startswith("#"))
    check("64k" not in code, "M1 no line of the opencode job's code names a 64k-token context")
    ff = fn(oc, "fallback_fits")
    check(ff.count("one model slot's context") == 2, "M2 both size refusals name the model slot's context")
    check(ff.count("failing closed, nothing is posted") >= 4, "M3 every refusal still fails closed")


def section_r(oc):
    sc = server_check(oc)
    check("sleep \"$SERVE_WAIT\"" in sc and "$SERVE_TRIES" in sc, "R0 the check retries by SERVE_TRIES and SERVE_WAIT")
    tags = '{"models":[{"name":"qwen"}]}'
    models = '{"data":[{"id":"qwen"}]}'
    for name, down, t, m, want, sleeps in (
            ("served on the first try (/api/tags)", 0, tags, "", "tags", 0),
            ("served on the first try (/v1/models)", 0, "", models, "v1", 0),
            ("a restart: two failed tries, then served", 2, tags, "", "tags", 2),
            ("never answers", 99, tags, models, None, 2),
            ("answers without the model", 0, '{"models":[{"name":"other"}]}', '{"data":[]}', None, 2)):
        with tempfile.TemporaryDirectory() as d:
            stub = pathlib.Path(d)
            for n, body in (("curl", CURL), ("sleep", SLEEP)):
                pathlib.Path(d, n).write_text(body)
                os.chmod(pathlib.Path(d, n), 0o755)
            env = {"STUB": d, "DOWN": str(down), "TAGS": t, "MODELS": m, "WORK": d,
                   "OLLAMA_URL": "http://model.test:8080", "ROUTED_MODEL": "qwen", "MODE": "fallback",
                   "EVENT_SHA": "a" * 40, "SERVE_TRIES": "3", "SERVE_WAIT": "20"}
            rc, out = bash("set -euo pipefail\n" + DIE + sc + "\necho \"SERVED=$served\"\n", env, d)
            slept = (stub / "sleeps").read_text().split() if (stub / "sleeps").exists() else []
            if want:
                ok = rc == 0 and f"SERVED={want}" in out and len(slept) == sleeps and all(s == "20" for s in slept)
            else:
                ok = (rc != 0 and "::error::" in out and "after 3 tries 20 s apart" in out
                      and "SERVED=" not in out and len(slept) == sleeps)
            check(ok, f"R {name} -> {want or 'fails closed'} after {len(slept)} waits (rc={rc})")


def section_z(oc):
    ff = fn(oc, "fallback_fits")
    lim_d, lim_f = env_int(oc, "FALLBACK_MAX_DIFF_BYTES"), env_int(oc, "FALLBACK_MAX_FILES_BYTES")
    small = "diff --git a/x.go b/x.go\n+ok\n"
    for name, diff, files, want in (
            ("a 100 KiB diff (refused before v5.16.1)", "x" * (100 * 1024), "x.go\n", 0),
            ("a diff at the limit", "x" * lim_d, "x.go\n", 0),
            ("a diff one byte over", "x" * (lim_d + 1), "x.go\n", 1),
            ("a 12 KiB path list", small, "p\n" * (6 * 1024), 0),
            ("a path list over", small, "p\n" * (lim_f // 2 + 1), 1)):
        with tempfile.TemporaryDirectory() as d:
            pathlib.Path(d, "c").write_text(diff)
            pathlib.Path(d, "f").write_text(files)
            env = {"FALLBACK_MAX_DIFF_BYTES": str(lim_d), "FALLBACK_MAX_FILES_BYTES": str(lim_f)}
            rc, out = bash("set -euo pipefail\n" + DIE + ff + f"\nfallback_fits {d}/c {d}/f\necho FITS\n", env, d)
            ok = (rc == 0 and "FITS" in out) if want == 0 else (
                rc != 0 and "one model slot's context" in out and "FITS" not in out)
            check(ok, f"Z {name} -> {'fits' if want == 0 else 'refused'} (rc={rc})")


def section_s(src):
    size = len(src.encode())
    check(size <= CEILING, f"S1 the workflow is {size} bytes, at most {CEILING}")
    if README.is_file() and HERE.parent.parts[-3:] == ("software", "templates", "github-actions"):
        rd = README.read_text()
        check("\n## code-review.yml changelog\n" in rd and "\n# v2, changed from v1 (the trusted-firmware pilot):" in rd,
              "S2 README.md holds the moved changelog")
    else:
        print("skip S2: not the handbook's template directory (a repository's copy)")


def main():
    if not WORKFLOW.is_file():
        fatal(f"no workflow at {WORKFLOW}")
    src = WORKFLOW.read_text()
    oc = job(src, "review-opencode")
    section_v(src)
    section_l(oc)
    section_m(oc)
    section_r(oc)
    section_z(oc)
    section_s(src)
    print(f"{'ALL PASS (code-review v5.16.1)' if not FAILS else f'{len(FAILS)} FAILED'}")
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
