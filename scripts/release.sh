#!/bin/sh
# Builds the files of a release into dist/: one archive for each system, a .deb and an
# .rpm for Linux, the extension for Claude Desktop, and SHA256SUMS. The same commit and number always give the same files. It uploads
# nothing and sets no tag.
# Usage: scripts/release.sh v0.1.0
# It runs all checks first. With "without-checks" behind the number it only builds: release.yml runs
# the checks in another job, so that their tools don't run where the files are made.
# shellcheck shell=bash

# Only the commit may decide what is in the files, not the computer. So the script starts itself again
# with an empty environment. It begins as sh, because bash would first run what BASH_ENV names.
if [ "${1:-}" != again ]; then
  exec /usr/bin/env -i PATH="$PATH" HOME="$HOME" ${GOPATH:+GOPATH="$GOPATH"} ${GOCACHE:+GOCACHE="$GOCACHE"} \
    ${GOMODCACHE:+GOMODCACHE="$GOMODCACHE"} ${GOPROXY:+GOPROXY="$GOPROXY"} bash "$0" again "${1:-}" "${2:-}"
fi

set -euo pipefail
cd "$(dirname "$0")/.."

number="$2" checks="$3" form='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
stop() { echo "No release: $1" >&2; exit 1; }
[[ "$number" =~ $form ]] || stop "the version must look like v0.1.0, not \"$number\"."
[[ -z "$checks" || "$checks" == without-checks ]] || stop "\"$checks\" is not known, only without-checks."

# The home folder can have settings too. Of those only four count: where Go keeps modules and its
# cache, and where it loads modules from. It checks them against go.sum.
own=$(mktemp -d)
trap 'status=$?; rm -rf "$own"; exit $status' EXIT
mkdir "$own/home" "$own/dist"
GOPATH=$(go env GOPATH) GOCACHE=$(go env GOCACHE) GOMODCACHE=$(go env GOMODCACHE) GOPROXY=$(go env GOPROXY)
export GOPATH GOCACHE GOMODCACHE GOPROXY
export HOME="$own/home" GIT_CONFIG_NOSYSTEM=1 GIT_ATTR_NOSYSTEM=1 GOENV=off GOWORK=off

[[ -z "$(git status --porcelain --untracked-files=all)" ]] || stop "this folder has changes that are not committed."
commit=$(git rev-parse HEAD)
git fetch --quiet https://github.com/besfort-ai/besfort main
git merge-base --is-ancestor "$commit" FETCH_HEAD || stop "this commit is not on main."

# The build runs in a fresh copy of the commit, without the tags, because Go writes the newest tag
# into the program. dist/ comes last, so it is there only when everything went well.
out=$PWD/dist
rm -rf "$out"
git clone --quiet --no-tags --no-checkout . "$own/relay"
cd "$own/relay"
git checkout --quiet --detach "$commit"
GOTOOLCHAIN="go$(go list -m -f '{{.GoVersion}}')"
export GOTOOLCHAIN

if [[ -z "$checks" ]]; then
  make check
  [[ -z "$(git status --porcelain --untracked-files=all --ignored)" ]] || stop "the tests left files behind."
fi

desktop=$own/dist/besfort-$number-claude-desktop
mkdir "$desktop"
cp LICENSE NOTICE THIRD_PARTY_NOTICES "$desktop/"
here=$(go env GOHOSTOS)/$(go env GOHOSTARCH)
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
  os=${target%/*} arch=${target#*/}
  system=$os program=besfort
  case $os in
    darwin) system=macos ;;
    windows) program=besfort.exe ;;
  esac
  folder=$own/dist/besfort-$number-$system-$arch
  mkdir "$folder"
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -buildvcs=true \
    -ldflags "-s -w -X main.number=$number" -o "$folder/$program" ./cmd/besfort
  if [[ $target == "$here" ]]; then
    said=$("$folder/$program" --version)
    [[ "$said" == "besfort $number ("* ]] || stop "the program says \"$said\" instead of $number."
  fi
  cp LICENSE NOTICE THIRD_PARTY_NOTICES "$folder/"
  [[ $os != linux ]] || cp service/besfort.service "$folder/"
  case $target in # the extension has these three in it
    darwin/*) cp "$folder/$program" "$desktop/besfort-$arch" ;;
    windows/amd64) cp "$folder/$program" "$desktop/" ;;
  esac
  go run ./scripts/pack "$folder" "$(git show -s --format=%ct HEAD)"
  rm -r "$folder"
done
go run ./scripts/pack "$desktop" "$(git show -s --format=%ct HEAD)"
rm -r "$desktop"
cd "$own/dist"
if command -v sha256sum >/dev/null; then sha256sum besfort-*; else shasum -a 256 besfort-*; fi > SHA256SUMS
mv "$own/dist" "$out" || { rm -rf "$out"; stop "the files could not be moved to $out."; }

echo "Built from $commit with $GOTOOLCHAIN:"
cat "$out/SHA256SUMS"
