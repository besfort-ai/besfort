#!/usr/bin/env bash
# Makes the font files in web/static/fonts from the originals in github.com/google/fonts, at one fixed
# commit. All three fonts are under the SIL Open Font License 1.1 and reserve no name.
# What is changed: only Latin letters stay, in two parts, and only the weights that the pages use.
# "calt" goes too: it draws "->" or "!=" as one sign, and people have to see what was really asked.
# Inter keeps "tnum", digits of the same width, so that times stand in line.
# The copyright, the trademark and the licence stay in the files.
# Needs Python 3 with fonttools 4.61.0 and brotli 1.2.0. The same versions give the same files.
# Usage: scripts/fonts.sh, then scripts/third-party-notices.sh. The addresses in web/styles/fonts.css
# and web/views/layout.templ end with the start of the SHA-256 of the file. A test compares them.
set -euo pipefail
cd "$(dirname "$0")/../web/static/fonts"

COMMIT=ba5b6e57f9ba58c967fbe54dafb5eaa12fcc77c9 # 18 December 2026
LATIN=U+0000-00FF,U+0131,U+0152-0153,U+02BB-02BC,U+02C6,U+02DA,U+02DC,U+2000-206F,U+20AC,U+2122,U+2190-2193,U+2212,U+2215,U+FEFF,U+FFFD
LATIN_EXT=U+0100-0130,U+0132-0151,U+0154-02BA,U+02BD-02C5,U+02C7-02CC,U+02CE-02D7,U+02DD-02FF,U+0300-036F,U+1E00-1EFF,U+20A0-20AB,U+20AD-20C0,U+2113,U+2C60-2C7F,U+A720-A7FF

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# make <name> <folder> <file, for an address> <axes> [<feature to keep>]
make() {
  local from="https://raw.githubusercontent.com/google/fonts/$COMMIT/ofl/$2"
  curl -sSfL -o "$tmp/$1.ttf" "$from/$3"
  curl -sSfL "$from/OFL.txt" | tr -d '\r' > "$1-OFL.txt"
  # shellcheck disable=SC2086 # several axes
  python3 -m fontTools.varLib.instancer -q --no-recalc-timestamp -o "$tmp/$1-cut.ttf" "$tmp/$1.ttf" $4
  local part=latin letters
  for letters in "$LATIN" "$LATIN_EXT"; do
    python3 -m fontTools.subset "$tmp/$1-cut.ttf" --unicodes="$letters" --flavor=woff2 --layout-features-=calt \
      --layout-features+="${5:-}" \
      --name-IDs+=7,13,14 \
      --output-file="$1-$part.woff2"
    part=latin-ext
  done
}

make inter inter 'Inter%5Bopsz,wght%5D.ttf' 'opsz=14 wght=400:700' tnum
make sora sora 'Sora%5Bwght%5D.ttf' wght=600
make jetbrains-mono jetbrainsmono 'JetBrainsMono%5Bwght%5D.ttf' wght=400
ls -l
