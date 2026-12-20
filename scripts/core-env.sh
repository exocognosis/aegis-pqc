# Shared pins for the Deterministic Core build scripts (ADR 0001). Sourced, not executed.
# The builder image is pinned by digest; its rustc must equal core/rust-toolchain.toml's channel.
CORE_IMAGE="rust:1.99.1-alpine@sha256:44819b27be4c97b0e4d7203bd2e02c4820f97700211b6a37fb4c246a2de59383"
CORE_PLATFORM="linux/amd64"
CORE_TARGET="x86_64-unknown-linux-musl"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CORE_DIR="$REPO_ROOT/core"
