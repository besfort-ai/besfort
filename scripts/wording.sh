#!/usr/bin/env bash
# Finds internal notes that mean nothing to people outside the project: milestone, task and
# decision codes, and "coming soon" lines. Say what works now, or leave the line out.
set -euo pipefail
cd "$(dirname "$0")/.."

pattern='\bM[0-9][a-z]?\b|\bt[0-9]{2,3}\b|\b(decisions?|milestones?|tasks?|sprints?) #?[0-9]+|\bmilestones?\b|\broadmap\b|coming (soon|in|with)\b|\b(comes|come|coming) (later|next)\b|\(later\)|\bfor now\b|\bTODO\b|\bFIXME\b'

found=$(git ls-files -z -- . ':!AGENTS.md' ':!scripts/wording.sh' ':!go.sum' \
  ':!THIRD_PARTY_NOTICES' ':!*.svg' ':!*.min.js' ':!*.css' ':!*/fixtures/*' |
  xargs -0 grep -nIiE "$pattern" /dev/null || true)
if [ -n "$found" ]; then
  echo "$found"
  echo "Internal notes found. Say what works now in plain words, or remove the line." >&2
  exit 1
fi

# The README says what a visitor needs. How something was tested, and what other makers sell, isn't part of it.
if grep -niE 'simulated|made-up AI|(^|[^a-z])(un)?tested([^a-z]|$)|tried (it |them )?(on|with|against) |(was|were|been|has|have) (not |never )?tried([^a-z]|$)|paid [a-z0-9 ]*licen[cs]e|(needs?|requires?) an? ([a-z0-9]+ )*licen[cs]e' README.md; then
  echo "Leave this out of the README: it is about tests, or about the license of another product." >&2
  exit 1
fi
