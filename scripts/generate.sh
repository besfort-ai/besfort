#!/usr/bin/env bash
# Regenerates the templ Go code and the portal CSS. CI runs it with --check and fails
# when the committed files are out of date.
set -euo pipefail
cd "$(dirname "$0")/.."

TEMPL_VERSION=v0.3.1118
TAILWIND_VERSION=v4.3.5

go run github.com/a-h/templ/cmd/templ@"$TEMPL_VERSION" generate -path web/views >/dev/null

# Tailwind's standalone command-line tool (no Node). Downloaded once into .cache/, checked
# against the release's own checksum file.
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) asset=tailwindcss-linux-x64 ;;
  Linux-aarch64) asset=tailwindcss-linux-arm64 ;;
  Darwin-arm64) asset=tailwindcss-macos-arm64 ;;
  Darwin-x86_64) asset=tailwindcss-macos-x64 ;;
  *) echo "no Tailwind build for $(uname -s)-$(uname -m)" >&2; exit 1 ;;
esac
bin=".cache/tailwindcss-$TAILWIND_VERSION"
if [ ! -x "$bin" ]; then
  mkdir -p .cache
  base="https://github.com/tailwindlabs/tailwindcss/releases/download/$TAILWIND_VERSION"
  curl -sSfL -o "$bin.tmp" "$base/$asset"
  want=$(curl -sSfL "$base/sha256sums.txt" | awk -v a="./$asset" '$2 == a {print $1}')
  got=$( (command -v sha256sum >/dev/null && sha256sum "$bin.tmp" || shasum -a 256 "$bin.tmp") | awk '{print $1}')
  [ -n "$want" ] && [ "$want" = "$got" ] || { echo "Tailwind checksum mismatch" >&2; rm -f "$bin.tmp"; exit 1; }
  chmod +x "$bin.tmp" && mv "$bin.tmp" "$bin"
fi
(cd web && "../$bin" -i styles/input.css -o static/app.css --minify 2>/dev/null)

if [ "${1:-}" = "--check" ]; then
  if ! git diff --quiet -- web/; then
    echo "Generated files are out of date. Run scripts/generate.sh and commit the result:" >&2
    git diff --stat -- web/ >&2
    exit 1
  fi
fi
