#!/bin/sh
# ADR 0001 Phase 4: reject commits in <range> that carry `Advisory-Generated: true` (added by the advisory plane,
# aegis/fleet/forge.py) and touch core/**. Usage: scripts/advisory-trailer-check.sh <rev-range> [repo]
# A tripwire: the trailer is self-asserted. Required code-owner review on core/** is the control.
set -eu
range=${1:?usage: advisory-trailer-check.sh <rev-range> [repo]}
repo=${2:-.}
bad=0
for c in $(git -C "$repo" rev-list "$range"); do
  if git -C "$repo" log -1 --format='%(trailers:key=Advisory-Generated,valueonly)' "$c" | grep -qix 'true'; then
    files=$(git -C "$repo" diff-tree --no-commit-id --name-only -r --root "$c" -- core)
    if [ -n "$files" ]; then
      echo "REJECT $c: Advisory-Generated commit touches core/**:"; echo "$files" | sed 's/^/  /'
      bad=1
    fi
  fi
done
[ "$bad" = 0 ] && echo "advisory trailer check OK ($range)"
exit "$bad"
