# Sandbox image for Go remediation runs: `go test` executes with --network none.
# The target repository's modules are NOT baked in: `aegis remediate` first runs `go mod download` in this same image
# (network through the allowlisting proxy, only go.mod/go.sum mounted, no repository code, nothing built), and the
# offline test run mounts that module cache read-only (GOPROXY=off, -mod=readonly).
# GOTOOLCHAIN=local: a go.mod that wants a newer Go than this image fails with a clear error instead of downloading one.
# python3 is here only for the egress proxy that phase runs in this image (aegis/egress_proxy.py, stdlib only).
# Build: aegis sandbox build --go   (or: docker build -f docker/sandbox-go.Dockerfile -t aegis-sandbox-go:local -)
# Use:   aegis remediate <repo> --out out --image aegis-sandbox-go:local  (picked automatically for a go.mod repo)
# Base pinned by multi-arch index digest (linux/amd64 + linux/arm64). Bump tag and digest together:
#   docker buildx imagetools inspect golang:1.25-bookworm
FROM golang:1.25-bookworm@sha256:3b4a11519ad929d1e1d261a12cff056f0c85b735253d7d861346b9c6f8b36437
ENV GOTOOLCHAIN=local
RUN apt-get update && apt-get install -y --no-install-recommends python3 \
    && ln -s /usr/bin/python3 /usr/local/bin/python && rm -rf /var/lib/apt/lists/*
RUN useradd --create-home --uid 10001 sandbox
USER sandbox
