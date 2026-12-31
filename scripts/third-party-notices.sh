#!/usr/bin/env bash
# Writes THIRD_PARTY_NOTICES from the licences of every dependency compiled
# into the relay, and fails if any dependency has a licence that is not
# allowed (no GPL or AGPL, MPL only as an unmodified library).
# Usage: scripts/third-party-notices.sh [--check]
set -euo pipefail
cd "$(dirname "$0")/.."

GO_LICENSES="go run github.com/google/go-licenses/v2@v2.0.1"
SELF=github.com/besfort-ai/besfort
PKGS="./cmd/besfort"
# Other programs import these, so their dependencies need an allowed licence as well.
LIBS="./pkg/..."

# forbidden = AGPL and the like, restricted = GPL and LGPL, unknown = no licence found.
$GO_LICENSES check $PKGS $LIBS --ignore "$SELF" --disallowed_types=forbidden,restricted,unknown

out=$(mktemp)
trap 'rm -f "$out"' EXIT
$GO_LICENSES report $PKGS --ignore "$SELF" --template scripts/notices.tpl 2>/dev/null > "$out"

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
