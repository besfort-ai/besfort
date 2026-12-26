#!/usr/bin/env bash
# Says whether this commit can become a release: scripts/release.sh v0.1.0. It changes nothing and makes no tag.
# With --check: whether the line in VERSION is still right. Only the release itself may call itself by its number.
# It knows the tags that are in this folder, so after a new one: git fetch --tags
set -euo pipefail
cd "$(dirname "$0")/.."
file=internal/release/VERSION image=deploy/compose.image.yaml
fail() { echo "$1" >&2; exit 1; }
line=$(cat $file)
if [ "$*" = --check ]; then
  number=${line%% *}
  tag=$(git rev-parse --verify --quiet "refs/tags/$number^{commit}") || { echo "VERSION is fine: $line"; exit; }
  [ "$tag" = "$(git rev-parse HEAD)" ] || fail "$number is out, so $file has to say \"after $number\" now."
  echo "This is $number."
  exit
fi
[[ ${1:-} =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { sed -n '2s/^# //p' "$0" >&2; exit 2; }
[ -z "$(git status --porcelain)" ] || fail "There are changes here that are in no commit."
git fetch -q --no-tags origin main
commit=$(git rev-parse HEAD)
[ "$commit" = "$(git rev-parse FETCH_HEAD)" ] || fail "This is not the newest commit of main."
[ "${line%% *}" = "$1" ] || fail "$file says \"$line\", not $1."
newest=$(git ls-remote --tags --refs origin 'v*' | sed -nE 's|.*refs/tags/(v[0-9]+\.[0-9]+\.[0-9]+)$|\1|p' | sort -V | tail -n 1)
[ "$newest" != "$1" ] && [ "$(printf '%s\n' "$newest" "$1" | sort -V | tail -n 1)" = "$1" ] || fail "$newest is out already, so the number has to be higher."
# The image was built from an earlier commit, and has to know its number as well.
scripts/image.sh --check
from=$(sed -n 's/^# version: //p' $image)
[ "$(git show "$from:$file" 2>/dev/null)" = "$line" ] || fail "The image of ${from:0:12} doesn't call itself \"$line\". Build a new one."
# Anybody has to be able to load it, so this asks without signing in.
read -r name print < <(sed -nE 's|.*image: ghcr\.io/([^@]+)@(sha256:[0-9a-f]{64}).*|\1 \2|p' $image)
token=$(curl -fsS --max-time 30 "https://ghcr.io/token?scope=repository:$name:pull" | sed -E 's/.*"token":"([^"]*)".*/\1/') || fail "Nobody can load the image without signing in."
index() { curl -fsS --max-time 30 -H @- -H "Accept: application/vnd.oci.image.index.v1+json" "https://ghcr.io/v2/$name/manifests/$1" <<<"Authorization: Bearer $token"; }
index=$(index "$print") || fail "Nobody can load the image without signing in."
[ "sha256:$(printf %s "$index" | sha256sum | cut -d' ' -f1)" = "$print" ] || fail "The registry answers with another image than the one that is named."
# A build after that one takes the number over, and then the number would lead to another image than this file.
numbered=$(index "$1") || fail "No image has the number $1. Build it once more, and name that one."
[ "$numbered" = "$index" ] || fail "The number $1 leads to another image than the one that is named. Name the newer one."
for kind in amd64 arm64; do
  grep -q "\"$kind\"" <<<"$index" || fail "The image is not there for $kind."
done
echo "This commit can become $1, with the image of ${from:0:12}. The day in it is ${line#* }. After the last yes:"
echo "    git push origin $commit:refs/tags/$1"
echo "    gh release create $1 -R besfort-ai/besfort --verify-tag --title \"Besfort server $1\" --notes-file text.md"
echo "README.md names it only when it is out, so that no link leads nowhere: merge that change right after."
