#!/usr/bin/env bash
# Writes which ready-made image servers take, into deploy/compose.image.yaml.
# Usage: scripts/image.sh <commit the image was built from, 40 characters> <sha256:fingerprint>, or scripts/image.sh --check
# --check says whether the image that is named there fits its files, and that nobody changed its fingerprint. It doesn't load it.
set -euo pipefail
cd "$(dirname "$0")/.."
file=deploy/compose.image.yaml image=ghcr.io/besfort-ai/besfort-server
fail() { echo "$1" >&2; exit 1; }
# A server takes the files of this commit together with that image. So what works with the image has to be the same.
fits() {
  local changed
  git merge-base --is-ancestor "$1" "$2" || fail "The commit $1 is not part of this line."
  changed=$(git diff --name-only "$1" "$2" -- deploy migrations ":!$file" ':!deploy/*_test.go')
  [ -z "$changed" ] || fail "These files changed after ${1:0:12}, so they may not fit the image. Build a new one:
$changed"
}
if [ "$*" = --check ]; then
  [ "$(git rev-parse --is-shallow-repository)" = false ] || fail "This needs the whole history."
  version=$(sed -n 's/^# version: //p' $file)
  [[ $version =~ [^0] ]] || { echo "No image is named yet."; exit; }
  fits "$version" "$(git log -1 --format=%H -- $file)"
  # Servers compare only the version. So one version has one fingerprint, the one that came with it.
  came=$(git log --format=%H -G"^# version: $version" -- $file)
  [ "$(git show "$came:$file" 2>/dev/null | grep -o '@sha256:.*')" = "$(grep -o '@sha256:.*' $file)" ] ||
    fail "The image of ${version:0:12} was named with another fingerprint before. Build one from a newer commit."
  echo "The image of ${version:0:12} fits."
  exit
fi
[[ ${1:-} =~ ^[0-9a-f]{40}$ && ${2:-} =~ ^sha256:[0-9a-f]{64}$ ]] || { sed -n '3s/^# //p' "$0" >&2; exit 2; }
fits "$1" HEAD
# Servers compare only the version, so a second image of the same one would not reach them.
[ -z "$(git log --format=%H -G"^# version: $1" -- $file)" ] || fail "An image of ${1:0:12} was named before. Build one from a newer commit."
says=$(docker run --rm "$image@$2" version) || fail "The image with this fingerprint does not start. The line above says why."
[ "$says" = "${1:0:12}" ] || fail "The image with this fingerprint says that its version is \"$says\", not ${1:0:12}."
sed -i -E "s/^# version: .*/# version: $1/; s|image: ghcr\.io/.*|image: $image@$2|" "$file"
echo "Wrote $file. Commit it alone."
