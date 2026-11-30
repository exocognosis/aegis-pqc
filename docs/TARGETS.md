# Trojan Horse Target Criteria (list built in Month 2, gated)

Profile: widely depended-on open-source library, classical-only signatures or
key exchange, active maintainers, no PQC migration already in progress.
Categories to scout (20 slots): Rust/Go JWT libraries, TLS/gRPC stacks,
wallet/signer libraries, CometBFT-adjacent tooling, enterprise SDKs.

Rules before any PR opens:
- Read the full issue/PR context; skip if assigned, in progress, or a
  competing PQC PR exists (context gate).
- One open PR per org. Minimal-fix discipline. Rick opens every PR himself.
- The PR is the product demo: migration + tests + benchmarks + attestation
  bundle, nothing else. No pitch in the PR body beyond what the code shows.
