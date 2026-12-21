#!/usr/bin/env bash
# Copies the shared colours and type from a checkout of besfort-ai/design.
# Usage: scripts/update_design.sh ../design
set -euo pipefail
src="${1:?path to the design repo}"
cd "$(dirname "$0")/.."
sed 's/^:root {/@theme {/' "$src/tokens.css" > web/styles/tokens.css
scripts/generate.sh
