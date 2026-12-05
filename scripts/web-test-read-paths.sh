#!/usr/bin/env bash
# Print the repo-relative paths of the files outside web/ that the Web Console
# unit tests read, one per line, sorted and unique.
#
# CI's preflight step uses this list: a pull request that changes one of these
# files runs the Web Console unit job and is not docs-only (main CI run
# 46355026591: a PR that changed docs/ui/coverage-matrix.md skipped that job).
#
# Usage: web-test-read-paths.sh [dir]   (dir to scan, default web/src)
#
# It scans dir for *.test.ts and *.test.tsx. Every line that mentions the
# working directory (process.cwd, or a cwd( call) or holds a literal with a ..
# part (at its start or after a /) is a candidate, whatever the syntax around
# it. It accepts, each complete on one line with any whitespace between tokens:
#   path.resolve(process.cwd(), '..', 'seg', 'seg', ...)   listed: seg/seg
#   path.resolve(process.cwd(), 'seg', 'seg', ...)
#     a read inside web/, not listed; each literal must be a canonical
#     relative path (no empty, . or .. part, no leading, trailing or doubled
#     /, no backslash), or it could resolve outside web/
# Any other candidate (a call split over lines, a join, a variable path or
# segment, a template segment after '..', a bare repo-root resolve, a literal
# with a .. part held elsewhere, another use) is reported on stderr with its
# file and line, and the script exits 1, so a read form it cannot parse fails
# CI instead of being missed. A test that reads a web/ file through a
# variable calls webPath() from web/src/lib/web-path.ts, which refuses at run
# time a path that leaves web/.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
dir="${1:-web/src}"

# Any mention of the working directory: candidates, independent of syntax.
any_re='process[[:space:]]*\.[[:space:]]*cwd|cwd[[:space:]]*\('
# Any literal with a parent part, at its start or after a /: '..', '../...',
# 'src/../...' or 'a/..' (not an ellipsis such as "... more").
up_re="['\"\`]([^'\"\`]*/)?\\.\\.(['\"\`/\\\\\$]|\$)"
s='[[:space:]]*'
q="['\"]"
lit="${q}[^'\"\`\$\\\\]+${q}"
head="path${s}\\.${s}resolve${s}\\(${s}process\\.cwd\\(\\)${s},${s}"
# The one form we list: literal segments after '..', closed on the same line.
call_re="${head}${q}\\.\\.${q}(${s},${s}${lit})+${s},?${s}\\)"
# A read inside web/: literal segments, the first not starting with . or /
# (issue #2683). A name is not accepted: the scanner cannot confine it (tests
# read through webPath()).
in_re="${head}(${q}[^./'\"\`\$\\\\][^'\"\`\$\\\\]*${q})(${s},${s}${lit})*${s},?${s}\\)"

# True when $1 is a canonical relative path: not empty, no leading, trailing
# or doubled /, no backslash, no . or .. part.
canonical() {
  local p="$1"
  [[ -n "$p" && "$p" != /* && "$p" != */ && "$p" != *//* && "$p" != *\\* &&
    "/$p/" != */./* && "/$p/" != */../* ]]
}

bad=0
out=()
while IFS= read -r hit; do
  [ -n "$hit" ] || continue
  file="${hit%%:*}"
  rest="${hit#*:}"
  lineno="${rest%%:*}"
  text="${rest#*:}"
  total=$(printf '%s\n' "$text" | grep -oE "$any_re" | wc -l || true)
  ups=$(printf '%s\n' "$text" | grep -oE "$up_re" | wc -l || true)
  calls=$(printf '%s\n' "$text" | grep -oE "$call_re" || true)
  inweb=$(printf '%s\n' "$text" | grep -oE "$in_re" | wc -l || true)
  ncalls=0
  if [ -n "$calls" ]; then
    ncalls=$(printf '%s\n' "$calls" | wc -l)
  fi
  if [ "$total" -ne $((ncalls + inweb)) ] || [ "$ups" -ne "$ncalls" ]; then
    echo "web-test-read-paths: $file:$lineno: cannot parse this working-directory or '..' use into one-line path.resolve(process.cwd(), '..', 'literal', ...) segments" >&2
    bad=1
    continue
  fi
  # A read inside web/ is exempted, not listed: each of its literals must be
  # canonical too, or a .. part could resolve outside web/ and go unlisted.
  if [ "$inweb" -ne 0 ]; then
    while IFS= read -r m; do
      while IFS= read -r p; do
        [ -n "$p" ] || continue
        p="${p:1:${#p}-2}"
        if ! canonical "$p"; then
          echo "web-test-read-paths: $file:$lineno: inside-web literal '$p' is not a canonical web/-relative path (no empty, . or .. part, no leading, trailing or doubled /, no backslash)" >&2
          bad=1
        fi
      done < <(printf '%s\n' "${m#*cwd()}" | grep -oE "$lit" || true)
    done < <(printf '%s\n' "$text" | grep -oE "$in_re")
  fi
  while IFS= read -r call; do
    [ -n "$call" ] || continue
    # The quoted tokens after process.cwd(): '..' first, then the segments.
    segs=$(printf '%s\n' "${call#*cwd()}" | grep -oE "$lit")
    rel=""
    first=1
    while IFS= read -r p; do
      if [ "$first" -eq 1 ]; then
        first=0
        continue
      fi
      p="${p:1:${#p}-2}"
      # Segments are joined, not resolved: refuse any that is not canonical
      # (an empty, . or .. part, a leading, trailing or doubled /, a
      # backslash), so every listed path is exactly the path git reports.
      if ! canonical "$p"; then
        echo "web-test-read-paths: $file:$lineno: segment '$p' is not a canonical repo-relative path (no empty, . or .. part, no leading, trailing or doubled /, no backslash)" >&2
        bad=1
        rel=""
        break
      fi
      rel="${rel:+$rel/}$p"
    done <<<"$segs"
    [ -n "$rel" ] || continue
    out+=("$rel")
  done <<<"$calls"
done < <(grep -rnE --include='*.test.ts' --include='*.test.tsx' "$any_re|$up_re" "$dir" || true)

if [ "$bad" -ne 0 ]; then
  exit 1
fi
if [ "${#out[@]}" -gt 0 ]; then
  printf '%s\n' "${out[@]}" | LC_ALL=C sort -u
fi
