#!/bin/sh
# Prints the commit that a checkout stands on, or "dev". It only reads Git's own small files, because the
# build of the image has neither Git nor the history. Usage: scripts/version.sh [folder]
set -eu
git=${1:-.}/.git
head=$(cat "$git/HEAD" 2>/dev/null) || head=
case $head in
  "ref: "*)
    ref=${head#ref: }
    head=$(cat "$git/$ref" 2>/dev/null) || head=$(awk -v ref="$ref" '$2 == ref {print $1}' "$git/packed-refs" 2>/dev/null) || head= ;;
esac
case $head in
  *[!0-9a-f]* | "") echo dev ;;
  *) echo "$head" | cut -c 1-12 ;;
esac
