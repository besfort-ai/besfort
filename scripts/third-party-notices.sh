#!/usr/bin/env bash
# Writes THIRD_PARTY_NOTICES from the licences of every dependency compiled
# into the server binary and of the fonts, and fails if any dependency has a licence that is not
# allowed: no GPL or AGPL, MPL only as an unmodified library.
# Usage: scripts/third-party-notices.sh [--check]
set -euo pipefail
cd "$(dirname "$0")/.."

GO_LICENSES="go run github.com/google/go-licenses/v2@v2.0.1"
SELF=github.com/besfort-ai/besfort
PKGS="./cmd/besfort-server"

# One library has a licence that the tool does not know: MIT-0, which is MIT without the duty to
# name the author. Only this module passes, and only with exactly this text as its one licence.
MIT0_MODULE=github.com/segmentio/asm
MIT0_TEXT=cca993712df289a5958bdef69031a5dac0f951ac15afeb313f9eeea55ed59443 # SHA-256 of its LICENSE
# A Mac may have no sha256sum, or one with other options. So it gets no option here.
sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | awk '{print $1}'; }
ignore=(--ignore "$SELF")
mit0=""
# The tool ignores by the beginning of a path, so another module below this path has to stop it.
mit0_dirs=$(go list -deps -f '{{with .Module}}{{.Path}} {{.Dir}} {{end}}{{.ImportPath}}' $PKGS |
  awk -v m="$MIT0_MODULE" 'index($NF, m "/") == 1 { print ($1 == m ? $2 : "another module") }' | sort -u)
if [[ -d "$mit0_dirs" ]]; then
  licences=$(find "$mit0_dirs" -type f \( -iname '*licen[cs]e*' -o -iname '*copying*' -o -iname '*notice*' \))
  if [[ "$licences" == "$mit0_dirs/LICENSE" ]] && [[ "$(sha256 "$licences")" == "$MIT0_TEXT" ]]; then
    mit0=$licences
    ignore+=(--ignore "$MIT0_MODULE/") # what it imports is still checked
  fi
fi

# forbidden = AGPL and the like, restricted = GPL and LGPL, unknown = no licence found.
$GO_LICENSES check $PKGS "${ignore[@]}" --disallowed_types=forbidden,restricted,unknown

out=$(mktemp)
trap 'rm -f "$out"' EXIT
$GO_LICENSES report $PKGS "${ignore[@]}" --template scripts/notices.tpl 2>/dev/null > "$out"
if [[ -n "$mit0" ]]; then
  {
    printf '\n%s\n%s\nLicence: MIT-0\n%s\n' "$(printf '=%.0s' {1..80})" "$MIT0_MODULE" "$(printf -- '-%.0s' {1..80})"
    cat "$mit0"
  } >> "$out"
fi

# The fonts that the server brings with it. The tool above only knows Go modules.
for licence in web/static/fonts/*-OFL.txt; do
  name=$(basename "$licence" -OFL.txt)
  {
    printf '\n%s\n%s (font)\nLicence: OFL-1.1\nChanged: only Latin letters and some weights, see scripts/fonts.sh\n%s\n' \
      "$(printf '=%.0s' {1..80})" "$name" "$(printf -- '-%.0s' {1..80})"
    cat "$licence"
  } >> "$out"
done

if [[ "${1:-}" == "--check" ]]; then
  if ! diff -u THIRD_PARTY_NOTICES "$out"; then
    echo "THIRD_PARTY_NOTICES is out of date: run scripts/third-party-notices.sh and commit the result." >&2
    exit 1
  fi
  echo "THIRD_PARTY_NOTICES is up to date."
else
  cat "$out" > THIRD_PARTY_NOTICES
  echo "Wrote THIRD_PARTY_NOTICES."
fi
