#!/usr/bin/env bash
# Build and test the Deterministic Core inside the pinned image with networking disabled (docker --network=none).
# Proves: the Core compiles and its tests pass with zero network access, from vendored sources only.
# Output: core/dist/aegis-core-<target>, core/dist/aegis-probe-<target> and core/dist/SHA256SUMS.
set -euo pipefail
source "$(dirname "$0")/core-env.sh"
[ -d "$CORE_DIR/vendor" ] || { echo "core/vendor missing: run scripts/core-vendor.sh first (online side)" >&2; exit 2; }
SDE="${SOURCE_DATE_EPOCH:-$(git -C "$REPO_ROOT" log -1 --format=%ct)}"
OUT="${1:-$CORE_DIR/dist}"
mkdir -p "$OUT"
docker run --rm --network=none --platform "$CORE_PLATFORM" \
  -e SOURCE_DATE_EPOCH="$SDE" -e CARGO_INCREMENTAL=0 \
  -e RUSTFLAGS="--remap-path-prefix=/src=. --remap-path-prefix=/usr/local/cargo=cargo -C target-feature=+crt-static" \
  -v "$CORE_DIR":/src:ro -v "$OUT":/out \
  --tmpfs /build:exec,size=2g -w /src "$CORE_IMAGE" sh -euc '
    test "$(rustc --version | cut -d" " -f2)" = "$(sed -n "s/^channel = \"\(.*\)\"/\1/p" rust-toolchain.toml)"
    export CARGO_TARGET_DIR=/build/target CARGO_HOME=/build/cargo-home
    cargo --config .cargo/vendor-config.toml test  --release --locked --offline --target '"$CORE_TARGET"' -q
    cargo --config .cargo/vendor-config.toml build --release --locked --offline --target '"$CORE_TARGET"' -q
    for b in aegis-core aegis-probe; do cp /build/target/'"$CORE_TARGET"'/release/$b /out/$b-'"$CORE_TARGET"'; done
    cd /out && sha256sum aegis-core-'"$CORE_TARGET"' aegis-probe-'"$CORE_TARGET"' > SHA256SUMS'
cat "$OUT/SHA256SUMS"
