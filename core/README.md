# Aegis-PQC Deterministic Core

Zero-LLM, zero-egress, reproducible PQC discovery and policy enforcement ([ADR 0001](../docs/adr/0001-deterministic-core.md)). Apache-2.0, extractable on its own.

```
aegis-core scan  <dir>                    # inventory JSON (rules/tree/findings SHA-256, no absolute paths, no clock)
aegis-core check <dir> --policy <file>    # exit 0 compliant | 1 violation | 2 error (fail closed)
aegis-core equiv <claims.json>             # migration claims vs the mode matrix (E_KEX_NOT_AUTH, E_NOT_CNSA2, ...)
aegis-core assess <dir>                    # KEX_NOT_AUTH: PQC key exchange but classical-only authentication
aegis-core model-check                     # exhaustive transition model: agreement, downgrade, rollout deadlock
aegis-core providers <manifest> [--deployment production|development]  # provider config vs registry; CMVP operator-asserted
aegis-core candidate <dir> --base <tree>   # rollback.patch is the exact inverse; dual-verify tests declared (not run)
aegis-core cbom <dir> | sarif <dir>         # CycloneDX 1.6 CBOM / SARIF 2.1.0 (byte-stable; schemas in schemas/)
aegis-core dsse-pae <type> <payload>       # exact DSSE bytes to sign (HSM or `aegis sign-pae`); Core never signs
aegis-core dsse-envelope <type> <payload> --keyid <id> --sig <file>   # assemble envelope (signature not verified)
aegis-core rules | matrix | registry | version
aegis-probe tls|ssh|ike --target host:port [--mode pqc-required|transitional] [--profile fips|cnsa2]   # separate binary; the only one with sockets (ike: UDP, IKEv2 + IKEv1)
```

Formal models: `formal/run.sh` (ProVerif 2.05, pinned image). Probe validation against real peers: `scripts/probe-fixtures.sh`.

| Step | Command | Network |
|---|---|---|
| Fetch crates (online side) | `scripts/core-vendor.sh` | yes, crates.io, checksums from `Cargo.lock` |
| Build and test, air-gapped | `scripts/core-airgap-build.sh` | none (`docker --network=none`) |
| Reproducibility | `scripts/verify-repro.sh` | none |
| Dependency boundary | `scripts/core-boundary.sh` | none |

Carry `core/` (including `core/vendor/`) and the pinned image across the air gap. Verify the binary with `sha256sum -c SHA256SUMS`.

The reproducibility claim is limited to this: the same image digest, `linux/amd64`, the same source tree and the same `x86_64-unknown-linux-musl` binary give the same bytes. Host-native builds (macOS and others) are not covered by that claim.

Phase 1 runs the line pass only. The Python engine (`aegis scan`) stays the reference for the lexer tiers, the tree-sitter pass and confidence scoring. `tests/test_core_parity.py` holds the two engines to identical results on the raw-line tier only. The full Python scanner finds about 40% more (binding, AST and non-code passes), and the Core finds none that Python misses. `check` fails closed: exit 2 on unreadable paths or zero supported files, and exit 1 on unmatched over-long lines unless `allow_long_lines` is set.
