"""ci-template v1.81.1 (Tenant Agent order 2026-12-04 19:35Z): no label
trigger, and a literal CI Gate name.

trusted-firmware kept v1.70's `unlabeled` customization: `unlabeled` among
the pull_request types, an `unlabeled` clause in the preflight, Signatures
and CI Gate `if:`s, and CI Gate's `name:` as an expression (`CI Gate` or
`CI Gate (not run)`). Removing any label but needs-owner started a run that
skipped every job; a skipped job never evaluates its name expression, so the
newest run on the head carried no `CI Gate` check and the merge queue said
"Required status check CI Gate is expected" (trusted-firmware #1388, #1400,
#1402). This suite refuses both, in the template and in a repository's own
ci.yml:

  T1  `on.pull_request.types` takes neither `labeled` nor `unlabeled`.
  T2  the CI Gate job's `name:` is the literal `CI Gate`: no `${{`.
  T3  fixtures made from the template: one with `unlabeled` in the types,
      one with `labeled`, one with a name expression, and one with both
      fail; the template itself passes.
  T4  line 1 is ci-template v1.81.1 or later (template only).

Run: python3 -I software/templates/github-actions/testdata/ci-trigger-gate-name-tests.py [ci.yml]
With a path, only T1 and T2 run, against that file.
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TEMPLATE = os.path.join(os.path.dirname(HERE), "ci.yml")
FAILS = []


def check(cond, msg):
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        FAILS.append(msg)


def pull_request_types(text):
    """The pull_request trigger's types, or None when it has no types line."""
    on = re.search(r"^on:\n(.*?)\n(?=\S)", text, re.M | re.S)
    if on is None:
        return None
    pr = re.search(r"^  pull_request:\n((?:    .*\n|\s*\n)*)", on.group(1) + "\n", re.M)
    if pr is None:
        return None
    m = re.search(r"^    types:\s*\[([^\]]*)\]", pr.group(1), re.M)
    if m is None:
        return None
    return [t.strip().strip("'\"") for t in m.group(1).split(",") if t.strip()]


def gate_name(text):
    """The `name:` of the ci-gate job, a trailing comment dropped, or None."""
    body = text.split("\njobs:\n", 1)
    if len(body) != 2:
        return None
    jobs = "\n" + body[1]
    i = jobs.find("\n  ci-gate:\n")
    if i < 0:
        return None
    end = re.compile(r"\n  [a-z][\w-]*:\n").search(jobs, i + 1)
    job = jobs[i:end.start() if end else len(jobs)]
    m = re.search(r"^    name:\s*(.*?)\s*$", job, re.M)
    return re.sub(r"\s+#.*$", "", m.group(1)) if m else None


def problems(text):
    """Every reason this ci.yml is refused; empty when it passes."""
    out = []
    types = pull_request_types(text)
    if types is None:
        out.append("no on.pull_request.types list")
    else:
        for t in ("labeled", "unlabeled"):
            if t in types:
                out.append(f"pull_request types take `{t}`")
    name = gate_name(text)
    if name is None:
        out.append("no ci-gate job name")
    elif "${{" in name:
        out.append(f"CI Gate's name is an expression: {name}")
    elif name.strip("'\"") != "CI Gate":
        out.append(f"CI Gate's name is {name!r}, not `CI Gate`")
    return out


def run_on(path, tag):
    text = open(path).read()
    types = pull_request_types(text)
    check(types is not None and "labeled" not in types and "unlabeled" not in types,
          f"T1 {tag}: pull_request types take neither labeled nor unlabeled (got {types})")
    name = gate_name(text)
    check(name is not None and "${{" not in name and name.strip("'\"") == "CI Gate",
          f"T2 {tag}: CI Gate's name is the literal `CI Gate` (got {name!r})")


def main():
    if len(sys.argv) > 1:
        run_on(sys.argv[1], sys.argv[1])
    else:
        text = open(TEMPLATE).read()
        run_on(TEMPLATE, "template")
        check(problems(text) == [], f"T3 the template passes ({problems(text)})")

        types_line = "    types: [opened, synchronize, reopened, ready_for_review]\n"
        check(text.count(types_line) == 1, "T3 the template has one pull_request types line to mutate")
        name_line = "  ci-gate:\n    name: CI Gate\n"
        check(text.count(name_line) == 1, "T3 the template has one ci-gate name line to mutate")
        expr = ("  ci-gate:\n    name: ${{ (github.event.action != 'unlabeled' || "
                "github.event.label.name == 'needs-owner') && 'CI Gate' || 'CI Gate (not run)' }}\n")
        unl = text.replace(types_line, types_line.replace("ready_for_review]", "ready_for_review, unlabeled]"))
        lab = text.replace(types_line, types_line.replace("ready_for_review]", "ready_for_review, labeled]"))
        nam = text.replace(name_line, expr)
        both = unl.replace(name_line, expr)
        for tag, fx, want in (("unlabeled in types", unl, "pull_request types take `unlabeled`"),
                              ("labeled in types", lab, "pull_request types take `labeled`"),
                              ("name expression", nam, "CI Gate's name is an expression"),
                              ("both", both, None)):
            p = problems(fx)
            if want is None:
                check(len(p) == 2, f"T3 fixture `{tag}` fails on both counts ({p})")
            else:
                check(len(p) == 1 and p[0].startswith(want), f"T3 fixture `{tag}` fails: {p}")
        # A quoted literal is the same check name.
        check(problems(text.replace(name_line, "  ci-gate:\n    name: 'CI Gate'\n")) == [],
              "T3 a quoted literal 'CI Gate' passes")

        v = re.match(r"# ci-template: v1\.(\d+)(?:\.(\d+))? ", text)
        check(v is not None and (int(v.group(1)), int(v.group(2) or 0)) >= (81, 1),
              "T4 line 1 is ci-template v1.81.1 or later")
    print()
    if FAILS:
        print(f"{len(FAILS)} FAILED")
        sys.exit(1)
    print("ALL PASS")


main()
