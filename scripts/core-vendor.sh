#!/usr/bin/env bash
# Fetch every Core dependency into core/vendor (the ONLY step that uses the network). Carry core/vendor plus the
# repository across the air gap; scripts/core-airgap-build.sh and scripts/verify-repro.sh then build with
# --network=none. Integrity: cargo checks each vendored crate against the checksums in core/Cargo.lock.
set -euo pipefail
source "$(dirname "$0")/core-env.sh"
cd "$CORE_DIR"
cargo vendor -q --locked --versioned-dirs vendor >/dev/null
find vendor -maxdepth 1 -mindepth 1 -type d | sort | sed 's|^vendor/||'
echo "vendored $(find vendor -maxdepth 1 -mindepth 1 -type d | wc -l | tr -d ' ') crates into core/vendor" >&2
