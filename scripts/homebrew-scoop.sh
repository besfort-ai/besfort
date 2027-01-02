#!/usr/bin/env bash
# Writes a published release into Formula/besfort.rb (Homebrew) and bucket/besfort.json (Scoop):
# the version, the commit of its tag and the SHA-256 of the two zips for Windows. It reads them from
# GitHub and changes nothing when something doesn't fit. It commits nothing.
# Usage: bash scripts/homebrew-scoop.sh v0.1.0
set -euo pipefail
cd "$(dirname "$0")/.."

number="${1:-}" form='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
stop() { echo "Nothing changed: $1" >&2; exit 1; }
[[ "$number" =~ $form ]] || stop "the version must look like v0.1.0, not \"$number\"."
repository=https://github.com/besfort-ai/besfort

new=$(mktemp -d)
trap 'status=$?; rm -rf "$new"; exit $status' EXIT

# The files of a draft have no public address, so this works only for a published release.
fetch() { curl -fsSL --retry 2 -o "$new/$1" "$repository/releases/download/$number/$1"; }
fetch SHA256SUMS || stop "$number is not published, or it has no SHA256SUMS."

# sum_of gives the SHA-256 of a zip, after it has downloaded the zip and compared it with SHA256SUMS.
sum_of() {
  local file="besfort-$number-windows-$1.zip" want got
  want=$(awk -v file="$file" '$2 == file { print $1 }' "$new/SHA256SUMS")
  [[ "$want" =~ ^[0-9a-f]{64}$ ]] || stop "SHA256SUMS of $number does not have exactly one SHA-256 for $file."
  fetch "$file" || stop "$file of $number could not be downloaded."
  if command -v sha256sum >/dev/null; then got=$(sha256sum "$new/$file"); else got=$(shasum -a 256 "$new/$file"); fi
  [[ "${got%% *}" == "$want" ]] || stop "$file is not the file that SHA256SUMS of $number names."
  echo "$want"
}
amd64=$(sum_of amd64)
arm64=$(sum_of arm64)

# An annotated tag has a second line, which ends in ^{}, with its commit. It sorts last.
tags=$(git ls-remote "$repository" "refs/tags/$number" "refs/tags/$number^{}")
commit=$(printf '%s\n' "$tags" | LC_ALL=C sort -k2 | awk 'END { print $1 }')
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || stop "the repository has no tag $number."

awk -v number="$number" -v commit="$commit" '
  /^ +tag: / { sub(/"[^"]*"/, "\"" number "\""); tag++ }
  /^ +revision: / { sub(/"[^"]*"/, "\"" commit "\""); revision++ }
  { print }
  END { exit !(tag == 1 && revision == 1) }
' Formula/besfort.rb >"$new/besfort.rb" || stop "Formula/besfort.rb does not have the lines for tag and revision."

# Each sum belongs to the address before it and is used once, so no zip can get the sum of the other one.
awk -v number="$number" -v amd64="$amd64" -v arm64="$arm64" '
  /"version": / { sub(/: "[^"]*"/, ": \"" substr(number, 2) "\""); version++ }
  /"url": / { sum = ""; urls++ }
  /"url": .*-windows-amd64\.zip"/ { sum = amd64; amd++ }
  /"url": .*-windows-arm64\.zip"/ { sum = arm64; arm++ }
  /"url": |"extract_dir": / { gsub(/v[0-9]+\.[0-9]+\.[0-9]+/, number) }
  /"hash": / { if (sum == "") wrong = 1; sub(/: "[^"]*"/, ": \"" sum "\""); sum = ""; hashes++ }
  { print }
  END { exit !(version == 1 && urls == 2 && amd == 1 && arm == 1 && hashes == 2 && !wrong) }
' bucket/besfort.json >"$new/besfort.json" || stop "bucket/besfort.json does not have the lines for version, url and hash."

# The README names the newest release, and a test compares it with these two files. A release it names keeps its day.
if ! grep -qF "The newest release is [$number](" README.md; then
  sed -E "s#^The newest release is \[v[0-9.]+\]\([^)]*\), released on [0-9]+ [A-Za-z]+ [0-9]{4}#The newest release is [$number]($repository/releases/tag/$number), released on $(LC_ALL=C date -u '+%e %B %Y' | sed 's/^ //')#" README.md >"$new/README.md"
  cat "$new/README.md" >README.md
fi
cat "$new/besfort.rb" >Formula/besfort.rb
cat "$new/besfort.json" >bucket/besfort.json
echo "Formula/besfort.rb and bucket/besfort.json now name $number ($commit)."
