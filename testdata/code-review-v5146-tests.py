"""code-review-v5146-tests.py -- the regression tests for code-review.yml
v5.14.6: the Codex default is gpt-6.2-sol, and the review tier is picked by
rule (model-usage.md §4, Review tiers).

  V. Version: line 1 is v5.14.8 or later (v5.14.7 shipped first), with the
     v5.14.6 and v5.14.8 changelog entries.
  L. DEEP_REVIEW_PATHS parses: every entry is `<repository> <path>`, and
     every repository and path prefix security-review.md §1 names in its
     table is on it.
  T. REVIEW_TIER (the workflow env's jq): a model: or effort: label beats
     the automatic tier; model:<deep model> alone is deep; an unread or
     empty file list fails closed to deep; a changed or previous path on
     the list (per repository, `*` for every one, `**` for every path) is
     deep; REVIEW_LARGE_FILES files or more is complex; else default; a
     malformed entry is an error; a hostile path is reduced in the rule.
  G. The guard's tier step, run under bash against a fake forge: label
     beats automatic; a security path runs CODEX_DEEP_MODEL at high; no
     match runs the routed model at medium; 300 files runs it at high; an
     unreadable or over-long file list runs the deep tier, never the
     default; agent:opencode's own model: label does not count as codex's;
     the tier and its rule are step outputs.
  P. The posted review states the tier and its rule.

Nothing reaches the network.

Run: python3 -I code-review-v5146-tests.py [workflow]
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
SECURITY_REVIEW = HERE.parent.parent.parent / "conventions" / "security-review.md"
FAILS = []
DEEP = "gpt-6.2-astra"
SOL = "gpt-6.2-sol"


def fatal(msg):
    print(f"FATAL: {msg}")
    sys.exit(9)


def check(ok, name):
    print(f"{'ok  ' if ok else 'FAIL'} {name}")
    if not ok:
        FAILS.append(name)


def env_block(src):
    """The workflow's top-level env: as {name: value}, read without a YAML library."""
    m = re.search(r"^env:\n(.*?)^\S", src, re.M | re.S)
    if not m:
        fatal("no top-level env: block")
    out, lines, i = {}, m.group(1).split("\n"), 0
    while i < len(lines):
        line = lines[i]
        km = re.match(r"^  ([A-Z_][A-Z0-9_]*): (.*)$", line)
        i += 1
        if not km:
            continue
        name, val = km.group(1), km.group(2)
        if val == "|":
            body = []
            while i < len(lines) and (lines[i].startswith("    ") or lines[i] == ""):
                body.append(lines[i][4:])
                i += 1
            out[name] = "\n".join(body).rstrip("\n") + "\n"
        elif val.startswith("'") and val.endswith("'"):
            out[name] = val[1:-1].replace("''", "'")
        else:
            out[name] = val
    return out


def guard_tier_block(src):
    start = src.find("          # v5.14.6: THE REVIEW TIER (model-usage.md §4, Review tiers; REVIEW_TIER over")
    end_marker = '          { echo "tier=$tier_name"; echo "tier_rule=$tier_rule"; } >> "$GITHUB_OUTPUT"\n'
    end = src.find(end_marker, start)
    if start < 0 or end < 0:
        fatal("the guard's review tier block is missing")
    block = src[start:end + len(end_marker)]
    return "\n".join(l[10:] if l.startswith("          ") else l for l in block.split("\n"))


# --- V -------------------------------------------------------------------------

def section_v(src):
    m = re.match(r"# code-review-template: v5\.(14\.(\d+)|(1[5-9]|[2-9]\d)\.\d+) ", src)
    check(m is not None and (m.group(2) is None or int(m.group(2)) >= 6), "V1 line 1 is v5.14.6 or later")
    head = src.split("\njobs:\n", 1)[0]
    check("\n# v5.14.6 (" in head and "code-review-v5146-tests.py" in head, "V2 the header has the v5.14.6 changelog entry")
    # v5.14.8: v5.14.7 shipped first, so this change ships as v5.14.8, never
    # under a version another file already carries.
    check(m is not None and (m.group(2) is None or int(m.group(2)) >= 8), "V3 line 1 is v5.14.8 or later")
    check("\n# v5.14.8 (" in head, "V4 the header has the v5.14.8 changelog entry")


# --- L -------------------------------------------------------------------------

def section_l(env):
    entries = [l.strip() for l in env["DEEP_REVIEW_PATHS"].split("\n") if l.strip()]
    pairs = [tuple(e.split()) for e in entries]
    check(len(entries) > 0 and all(len(p) == 2 for p in pairs), "L1 every DEEP_REVIEW_PATHS entry is <repository> <path>")
    listed = set(pairs)
    # The §1 table: each `go-<repo>` names the repository its backticked paths
    # that follow belong to; {a,b} expands. Rows with no path (a new trust
    # boundary, PIN material in transit) name none.
    text = SECURITY_REVIEW.read_text(encoding="utf-8")
    sec = text.split("## 1. What triggers a review", 1)[1].split("### Traps", 1)[0]
    want = set()
    for row in sec.split("\n"):
        if not row.startswith("| **"):
            continue
        cells = row.split("|")[2]
        repo = None
        for tok in re.finditer(r"(go-[a-z0-9-]+)(?![a-z0-9-]*/)|`([^`]+)`", cells):
            if tok.group(1):
                repo = tok.group(1)
                continue
            path = tok.group(2)
            if "/" not in path:
                continue
            m = re.match(r"^(go-[a-z0-9-]+)/(.*)$", path)
            r, p = (m.group(1), m.group(2)) if m else (repo, path)
            if r is None:
                continue
            b = re.match(r"^(.*)\{([^}]*)\}(.*)$", p)
            for q in ([b.group(1) + x + b.group(3) for x in b.group(2).split(",")] if b else [p]):
                want.add((r, q))
    # Sub-paths of a listed prefix are covered by it (go-qrdb pkg/seal/ covers encfs/).
    def covered(r, p):
        return (r, p) in listed or any(lr in (r, "*") and (lp == "**" or (lp.endswith("/") and p.startswith(lp))) for lr, lp in listed)
    missing = sorted(f"{r} {p}" for r, p in want if p.startswith("pkg/") and not covered(r, p))
    check(len(want) > 20 and not missing, f"L2 every security-review.md §1 path is on DEEP_REVIEW_PATHS (missing: {missing})")
    check(("go-frost", "**") in listed and ("go-truststrap", "**") in listed, "L3 go-frost and go-truststrap are deep in full")


# --- T -------------------------------------------------------------------------

def tier(env, labels, files, repo="go-xkms", deep=DEEP, paths=None):
    e = dict(os.environ, DEEP_REVIEW_PATHS=paths if paths is not None else env["DEEP_REVIEW_PATHS"],
             REVIEW_LARGE_FILES=env["REVIEW_LARGE_FILES"])
    inp = {"labels": labels, "files": files, "repo": repo, "deep_model": deep}
    p = subprocess.run(["jq", "-c", env["REVIEW_TIER"]], input=json.dumps(inp), capture_output=True, text=True, env=e)
    if p.returncode != 0:
        return {"error": p.stderr.strip()}
    return json.loads(p.stdout)


def files(*names):
    return [{"filename": n} for n in names]


def section_t(env):
    t = tier(env, [], files("pkg/acme/issuance/x.go"))
    check(t.get("tier") == "deep" and "pkg/acme/issuance/x.go" in t["rule"] and "go-xkms pkg/acme/" in t["rule"],
          f"T1 a security path is deep, and the rule names it and its entry ({t})")
    t = tier(env, ["effort:medium"], files("pkg/acme/x.go"))
    check(t.get("tier") == "labelled", f"T2 an effort: label beats the automatic tier ({t})")
    t = tier(env, [f"model:{SOL}"], None)
    check(t.get("tier") == "labelled", f"T3 a model: label beats an unread file list ({t})")
    t = tier(env, [f"model:{DEEP}"], files("README.go"))
    check(t.get("tier") == "deep" and "high" in t["rule"], f"T4 model:{DEEP} with no effort: label is deep ({t})")
    t = tier(env, [f"model:{DEEP}", "effort:medium"], files("README.go"))
    check(t.get("tier") == "labelled", f"T5 model:{DEEP} with effort:medium runs as labelled ({t})")
    t = tier(env, ["code-review", "task:ready", "agent:codex", "priority:high"], files("cmd/main.go"))
    check(t.get("tier") == "default", f"T6 no model: or effort: label and no security path is default ({t})")
    t = tier(env, [], None)
    check(t.get("tier") == "deep" and "fails closed" in t["rule"], f"T7 an unread file list fails closed to deep ({t})")
    t = tier(env, [], [])
    check(t.get("tier") == "deep", f"T8 an empty file list fails closed to deep ({t})")
    t = tier(env, [], files(*[f"f{i}.go" for i in range(300)]))
    check(t.get("tier") == "complex" and "300" in t["rule"], f"T9 300 changed files is complex ({t})")
    t = tier(env, [], files(*[f"f{i}.go" for i in range(299)]))
    check(t.get("tier") == "default", f"T10 299 changed files is default ({t})")
    t = tier(env, [], files(*[f"f{i}.go" for i in range(400)] + ["pkg/seal/s.go"]))
    check(t.get("tier") == "deep", f"T11 a security path beats a large head ({t})")
    t = tier(env, [], [{"filename": "pkg/moved.go", "previous_filename": "pkg/seal/old.go"}])
    check(t.get("tier") == "deep", f"T12 a rename out of a security path is deep ({t})")
    t = tier(env, [], files("pkg/acme/x.go"), repo="go-qrdb")
    check(t.get("tier") == "default", f"T13 an entry is scoped to its repository ({t})")
    t = tier(env, [], files("anything/at/all.go"), repo="go-frost")
    check(t.get("tier") == "deep", f"T14 `**` covers every path of its repository ({t})")
    t = tier(env, [], files("x/y.go"), repo="any-repo", paths="* x/\n")
    check(t.get("tier") == "deep", f"T15 `*` names every repository ({t})")
    t = tier(env, [], files("pkg/ca/tcg.go.bak"))
    check(t.get("tier") == "default", f"T16 a file entry matches that file only ({t})")
    t = tier(env, [], files("pkg/ca/tcg.go"))
    check(t.get("tier") == "deep", f"T17 a file entry matches its file ({t})")
    t = tier(env, [], files("x.go"), paths="go-xkms\n")
    check("error" in t and "malformed" in t["error"], f"T18 a malformed entry is an error ({t})")
    t = tier(env, [], files("pkg/seal/a\nb`*.go"))
    check(t.get("tier") == "deep" and "\n" not in t["rule"] and "`" not in t["rule"] and "*" not in t["rule"],
          f"T19 a hostile path is reduced in the rule ({t})")
    t = tier(env, [], files("x.go"), deep="")
    check(t.get("tier") == "default", f"T20 an engine with no deep model still gets a tier ({t})")


# --- G -------------------------------------------------------------------------

FAKE_CURL = r'''import json, os, re, sys
args = sys.argv[1:]
out = args[args.index("-o") + 1]
url = args[-1]
state = os.environ["FAKE_STATE"]
with open(os.path.join(state, "calls"), "a") as f:
    f.write(url + "\n")
mode = open(os.path.join(state, "mode")).read().strip()
if mode == "down":
    sys.exit(7)
if mode == "500":
    open(out, "w").write("{}")
    sys.stdout.write("500")
    sys.exit(0)
page = int(re.search(r"[?&]page=(\d+)", url).group(1))
size = int(re.search(r"[?&](?:per_page|limit)=(\d+)", url).group(1))
names = json.load(open(os.path.join(state, "files")))
chunk = names[(page - 1) * size: page * size]
if mode == "notlist":
    chunk = {"message": "x"}
open(out, "w").write(json.dumps(chunk if mode == "notlist" else [{"filename": n} for n in chunk]))
sys.stdout.write("200")
'''


def run_guard(env, block, labels, names, mode="ok", agent="codex", model=SOL, effort="medium", repo="o/go-xkms"):
    with tempfile.TemporaryDirectory() as d:
        d = pathlib.Path(d)
        (d / "bin").mkdir()
        (d / "fake_curl.py").write_text(FAKE_CURL)
        (d / "bin" / "curl").write_text(f'#!/bin/sh\nexec python3 -I {d / "fake_curl.py"} "$@"\n')
        (d / "bin" / "curl").chmod(0o755)
        (d / "mode").write_text(mode)
        (d / "files").write_text(json.dumps(names))
        (d / "out").write_text("")
        (d / "hdr").write_text("Authorization: token x\n")
        script = (
            "set -euo pipefail\nshopt -s inherit_errexit\n"
            'die() { echo "DIE: $*" >&2; exit 1; }\n'
            f"labels={json.dumps(json.dumps(labels))}\n"
            f"agent={agent} codex_model={model} codex_effort={effort}\n"
            + block
            + 'echo "MODEL=$codex_model EFFORT=$codex_effort"\n'
        )
        e = dict(os.environ, PATH=f"{d / 'bin'}:{os.environ['PATH']}", FAKE_STATE=str(d), WORK=str(d),
                 HDR=str(d / "hdr"), FORGE="github", REPO_API="https://api.github.test/repos/o/r", PR_NUM="7",
                 GITHUB_REPOSITORY=repo, GITHUB_OUTPUT=str(d / "out"),
                 DEEP_REVIEW_PATHS=env["DEEP_REVIEW_PATHS"], REVIEW_TIER=env["REVIEW_TIER"],
                 CODEX_DEEP_MODEL=env["CODEX_DEEP_MODEL"], REVIEW_LARGE_FILES=env["REVIEW_LARGE_FILES"])
        p = subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=e)
        calls = (d / "calls").read_text().split("\n") if (d / "calls").exists() else []
        outputs = dict(l.split("=", 1) for l in (d / "out").read_text().split("\n") if "=" in l)
        m = re.search(r"MODEL=(\S+) EFFORT=(\S+)", p.stdout)
        return {"rc": p.returncode, "model": m and m.group(1), "effort": m and m.group(2),
                "out": outputs, "calls": [c for c in calls if c], "stdout": p.stdout, "stderr": p.stderr}


def section_g(env, src):
    block = guard_tier_block(src)
    r = run_guard(env, block, ["effort:low"], ["pkg/seal/x.go"])
    check(r["rc"] == 0 and (r["model"], r["effort"]) == (SOL, "medium") and r["calls"] == [] and r["out"].get("tier") == "labelled",
          f"G1 a label beats the automatic tier, and no file list is read ({r['model']} {r['effort']} {r['out']})")
    r = run_guard(env, block, ["code-review", "task:ready"], ["cmd/a.go", "pkg/acme/b.go"])
    check(r["rc"] == 0 and (r["model"], r["effort"]) == (DEEP, "high") and r["out"].get("tier") == "deep"
          and "pkg/acme/b.go" in r["out"].get("tier_rule", ""),
          f"G2 a security path runs {DEEP} at high, and says why ({r['model']} {r['effort']} {r['out']})")
    r = run_guard(env, block, ["code-review", "task:ready"], ["cmd/a.go"])
    check(r["rc"] == 0 and (r["model"], r["effort"]) == (SOL, "medium") and r["out"].get("tier") == "default",
          f"G3 no match runs {SOL} at medium ({r['model']} {r['effort']} {r['out']})")
    r = run_guard(env, block, [], [f"f{i}.go" for i in range(300)])
    check(r["rc"] == 0 and (r["model"], r["effort"]) == (SOL, "high") and r["out"].get("tier") == "complex",
          f"G4 300 changed files runs {SOL} at high ({r['model']} {r['effort']} {r['out']})")
    check(len(r["calls"]) == 4 and all("per_page=100" in c for c in r["calls"]),
          f"G5 the file list is read page by page to its end ({len(r['calls'])} calls)")
    for mode in ("500", "down", "notlist"):
        r = run_guard(env, block, [], ["cmd/a.go"], mode=mode)
        check(r["rc"] == 0 and (r["model"], r["effort"]) == (DEEP, "high") and "fails closed" in r["out"].get("tier_rule", ""),
              f"G6 an unreadable file list ({mode}) fails closed to the deep tier ({r['model']} {r['effort']} {r['out']} {r['stderr'][-200:]})")
    r = run_guard(env, block, [], [f"f{i}.go" for i in range(3000)])
    check(r["rc"] == 0 and (r["model"], r["effort"]) == (DEEP, "high"),
          f"G7 a list as long as the forge lists (3000) is unread: deep ({r['model']} {r['effort']})")
    r = run_guard(env, block, ["agent:opencode", "model:review-q8"], ["pkg/seal/a.go"], agent="opencode")
    check(r["rc"] == 0 and (r["model"], r["effort"]) == (DEEP, "high"),
          f"G8 agent:opencode's model: label is not codex's: the automatic tier applies ({r['model']} {r['effort']})")
    r = run_guard(env, block, [f"model:{DEEP}"], ["cmd/a.go"], model=DEEP)
    check(r["rc"] == 0 and (r["model"], r["effort"]) == (DEEP, "high"),
          f"G9 model:{DEEP} alone runs at high ({r['model']} {r['effort']})")
    r = run_guard(env, block, [f"model:{DEEP}", "effort:medium"], ["cmd/a.go"], model=DEEP)
    check(r["rc"] == 0 and (r["model"], r["effort"]) == (DEEP, "medium"),
          f"G10 model:{DEEP} with effort:medium runs at medium ({r['model']} {r['effort']})")
    check("Review tier: " in r["stdout"], "G11 the job log states the tier")
    bad = dict(env, DEEP_REVIEW_PATHS="go-xkms\n")
    r = run_guard(bad, block, [], ["cmd/a.go"])
    check(r["rc"] != 0 and "REVIEW_TIER decided no tier" in r["stderr"], "G12 a malformed DEEP_REVIEW_PATHS stops the review loudly")
    r = run_guard(dict(env, CODEX_DEEP_MODEL=""), block, [], ["cmd/a.go"])
    check(r["rc"] != 0 and "CODEX_DEEP_MODEL is empty" in r["stderr"], "G13 an empty CODEX_DEEP_MODEL stops the review")


# --- P -------------------------------------------------------------------------

def section_p(src):
    post = src.split("      - name: Post the verdict\n", 1)[1].split("\n      - name: ", 1)[0]
    check("TIER: ${{ steps.guard.outputs.tier }}" in post and "TIER_RULE: ${{ steps.guard.outputs.tier_rule }}" in post,
          "P1 the post step reads the guard's tier and rule")
    check('(env.TIER // "") as $t | (env.TIER_RULE // "") as $w | if $t == "" then "" else "Review tier: **\\($t)**, because \\($w).\\n\\n" end' in post,
          "P2 the review states the tier and the rule, read from the step's env")


def main():
    src = WORKFLOW.read_text(encoding="utf-8")
    env = env_block(src)
    for k in ("DEEP_REVIEW_PATHS", "REVIEW_TIER", "CODEX_DEEP_MODEL", "REVIEW_LARGE_FILES"):
        if k not in env:
            fatal(f"the workflow env has no {k}")
    check(env["CODEX_DEEP_MODEL"] == DEEP and env["REVIEW_LARGE_FILES"] == "300", "E1 the deep model and the large-head count")
    section_v(src)
    # CARRIER (project repository, not in the template): section L checks
    # DEEP_REVIEW_PATHS against the handbook's conventions/security-review.md,
    # which a project repository does not carry; it runs where that file is.
    if SECURITY_REVIEW.is_file():
        section_l(env)
    else:
        print(f"L not run: {SECURITY_REVIEW.name} is the handbook's, not in this repository")
    section_t(env)
    section_g(env, src)
    section_p(src)
    print(f"{'ALL PASS' if not FAILS else f'{len(FAILS)} FAILED'} (code-review v5.14.6)")
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
