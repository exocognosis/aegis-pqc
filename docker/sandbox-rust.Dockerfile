# Sandbox image for Rust remediation runs: `cargo test` executes with --network none.
# The target repository's crates are NOT baked in: `aegis remediate` first runs `cargo vendor` in this same image
# (network through the allowlisting proxy, only Cargo.toml/Cargo.lock and empty target stubs mounted, nothing built),
# and the offline test run mounts that vendor directory read-only in place of crates.io.
# python3 is here only for the egress proxy that phase runs in this image (aegis/egress_proxy.py, stdlib only).
# Build: aegis sandbox build --rust   (or: docker build -f docker/sandbox-rust.Dockerfile -t aegis-sandbox-rust:local -)
# Use:   aegis remediate <repo> --out out --image aegis-sandbox-rust:local  (picked automatically for a Cargo repo)
# Base pinned by multi-arch index digest (linux/amd64 + linux/arm64). Bump tag and digest together:
#   docker buildx imagetools inspect rust:1-slim-bookworm
FROM rust:1-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc
RUN apt-get update && apt-get install -y --no-install-recommends python3 \
    && ln -s /usr/bin/python3 /usr/local/bin/python && rm -rf /var/lib/apt/lists/*
RUN useradd --create-home --uid 10001 sandbox
USER sandbox
