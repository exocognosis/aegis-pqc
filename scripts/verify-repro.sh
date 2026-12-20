#!/usr/bin/env bash
# Bit-reproducibility check for the Deterministic Core (ADR 0001, Phase 1).
# Builds twice, each in a fresh container with --network=none and an empty target dir, and compares SHA-256.
# Exit 0 = identical, 1 = differ, 2 = could not build.
# Scope of the claim: same pinned image digest + same platform + same source tree => same bytes.
# Cross-OS / cross-arch host identity is NOT claimed (the build always runs in the pinned linux/amd64 image).
set -euo pipefail
source "$(dirname "$0")/core-env.sh"
A="$(mktemp -d)"; B="$(mktemp -d)"
trap 'rm -rf "$A" "$B"' EXIT
"$REPO_ROOT/scripts/core-airgap-build.sh" "$A" >/dev/null || exit 2
"$REPO_ROOT/scripts/core-airgap-build.sh" "$B" >/dev/null || exit 2
ha="$(cut -d' ' -f1 "$A/SHA256SUMS")"; hb="$(cut -d' ' -f1 "$B/SHA256SUMS")"
echo "build A: $ha"
echo "build B: $hb"
if [ "$ha" = "$hb" ]; then echo "REPRODUCIBLE ($CORE_TARGET, $CORE_IMAGE)"; exit 0; fi
echo "NOT REPRODUCIBLE" >&2; exit 1
