#!/usr/bin/env bash
# Names a published release as the newest one: in README.md, docs/start.md and CONTRIBUTING.md, and in the
# list of the checks that it has, which it takes from docs/checks.md at its tag. It commits nothing.
# The date is the day of publishing (UTC). Without it, the GitHub CLI is asked. Run "make docs" afterwards.
# Usage: bash scripts/name-release.sh v0.1.0 [2026-01-31]
set -euo pipefail
cd "$(dirname "$0")/.."

number="${1:-}" day="${2:-}" form='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
stop() { echo "Nothing changed: $1" >&2; exit 1; }
[[ "$number" =~ $form ]] || stop "the version must look like v0.1.0, not \"$number\"."
if [ -z "$day" ]; then
  day=$(gh release view "$number" --json publishedAt --jq '.publishedAt[:10]') || stop "$number is not published."
fi
[[ "$day" =~ ^([0-9]{4})-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])$ ]] || stop "the date must look like 2026-01-31, not \"$day\"."
months=(January February March April May June July August September October November December)
date="$((10#${BASH_REMATCH[3]})) ${months[10#${BASH_REMATCH[2]} - 1]} ${BASH_REMATCH[1]}"

page=$(git show "refs/tags/$number:docs/checks.md") || stop "the tag $number is not here. Fetch the tags first."
checks=$(printf '%s\n' "$page" | sed -nE 's/^### ([A-Z]+-[0-9]+):.*/\1/p')
[ -n "$checks" ] || stop "docs/checks.md of $number lists no checks."

new=$(mktemp -d)
trap 'status=$?; rm -rf "$new"; exit $status' EXIT

v='v[0-9]+\.[0-9]+\.[0-9]+'
sed -E "s#^The newest release is \[$v\]\((.*/releases/tag/)$v\), released on [0-9]+ [A-Za-z]+ [0-9]{4}\.#The newest release is [$number](\1$number), released on $date.#" README.md >"$new/README.md"
sed -E "s/besfort-$v-windows/besfort-$number-windows/g; s/^release, $v, /release, $number, /; s/begins with \*\*Not in $v\*\*/begins with **Not in $number**/" docs/start.md >"$new/start.md"
sed -E "s#git show $v:docs/checks\.md#git show $number:docs/checks.md#" CONTRIBUTING.md >"$new/CONTRIBUTING.md"
grep -qF "The newest release is [$number](" "$new/README.md" || stop "README.md does not have the line of the newest release."
grep -qF "begins with **Not in $number**" "$new/start.md" || stop "docs/start.md does not say how a newer part begins."

cat "$new/README.md" >README.md
cat "$new/start.md" >docs/start.md
cat "$new/CONTRIBUTING.md" >CONTRIBUTING.md
printf '%s\n' "$number" "$checks" >cmd/besfort/testdata/released-checks.txt
echo "$number is named as the newest release. Now run: make docs"
