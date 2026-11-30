#!/usr/bin/env bash
# Print the repo-relative paths of the files outside web/ that the Web Console
# unit tests read, one per line, sorted and unique.
#
# CI's preflight step uses this list: a pull request that changes one of these
# files runs the Web Console unit job and is not docs-only (main CI run
# 46355026591: a PR that changed docs/ui/coverage-matrix.md skipped that job).
#
# It scans web/src for *.test.ts and *.test.tsx and parses every call of the
# form path.resolve(process.cwd(), '..', 'seg', 'seg', ...) written on one
# line with quoted literal segments. Any other use of process.cwd(), '..' (a
# variable, a template string, a bare repo-root resolve, another call) is
# reported on stderr with its file and line, and the script exits 1, so a new
# read form fails CI instead of being missed.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

# Any reference to the parent of web/ through process.cwd().
any_re="process\.cwd\(\), *['\"\`]\.\.['\"\`]"
# The one form we can parse: literal segments, closed on the same line.
call_re="path\.resolve\(process\.cwd\(\), *['\"]\.\.['\"](, *['\"][^'\"\`\$]+['\"])+ *\)"

bad=0
out=()
while IFS= read -r hit; do
  [ -n "$hit" ] || continue
  file="${hit%%:*}"
  rest="${hit#*:}"
  lineno="${rest%%:*}"
  text="${rest#*:}"
  total=$(printf '%s\n' "$text" | grep -oE "$any_re" | wc -l)
  calls=$(printf '%s\n' "$text" | grep -oE "$call_re" || true)
  ncalls=0
  if [ -n "$calls" ]; then
    ncalls=$(printf '%s\n' "$calls" | wc -l)
  fi
  if [ "$total" -ne "$ncalls" ]; then
    echo "web-test-read-paths: $file:$lineno: cannot parse a process.cwd(), '..' read into literal segments" >&2
    bad=1
    continue
  fi
  while IFS= read -r call; do
    [ -n "$call" ] || continue
    # Drop the prefix up to and including '..', and the closing paren.
    segs="${call#*..}"
    segs="${segs#[\'\"]}"
    segs="${segs%)}"
    rel=""
    IFS=',' read -r -a parts <<<"$segs"
    for p in "${parts[@]}"; do
      p="${p#"${p%%[![:space:]]*}"}"
      p="${p%"${p##*[![:space:]]}"}"
      [ -n "$p" ] || continue
      p="${p#[\'\"]}"
      p="${p%[\'\"]}"
      rel="${rel:+$rel/}$p"
    done
    out+=("$rel")
  done <<<"$calls"
done < <(grep -rnE --include='*.test.ts' --include='*.test.tsx' "$any_re" web/src || true)

if [ "$bad" -ne 0 ]; then
  exit 1
fi
if [ "${#out[@]}" -gt 0 ]; then
  printf '%s\n' "${out[@]}" | LC_ALL=C sort -u
fi
