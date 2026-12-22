# Audit checklist (ADR 0001)

Each item names the claim, the command that shows it, and the expected result. Run from the repository root. Only
`scripts/core-vendor.sh` uses the network.

| # | Claim | Command | Expected |
|---|---|---|---|
| 1 | Core builds bit-reproducibly with no network | `scripts/core-vendor.sh && scripts/verify-repro.sh` | `REPRODUCIBLE`, hashes equal to ADR §12 |
| 2 | No network, TLS, async or LLM crate in the Core; `aegis-core` does not link the probe | `scripts/core-boundary.sh` | `boundary OK` |
| 3 | `core/` stands alone, includes stay inside it, vendored licences on the allowlist | `scripts/core-isolation.sh` | `core isolation OK` |
| 4 | Exit codes 0 / 1 / 2 (fail closed) | CI "Exit-code contract" steps; `cargo test --workspace --offline` | all pass |
| 5 | Hybrid KEX is never accepted as authentication | `aegis-core equiv core/tests/fixtures/claims/kex-as-auth.json` | `E_KEX_NOT_AUTH`, exit 1 |
| 6 | Negotiated-mode probes reject downgrade and fallback | `scripts/probe-fixtures.sh` (Docker) | 32/32 plus liveness |
| 7 | Rollback restores the base tree; dual-verify declared | `aegis-core candidate core/tests/fixtures/candidate/<case> --base core/tests/fixtures/candidate/base` | good 0; others 1 |
| 8 | FIPS provider configuration (operator-asserted CMVP) | `aegis-core providers core/tests/fixtures/providers/<case>.json` | see ADR §11 table |
| 9 | CBOM and SARIF are schema-valid and byte-stable | `pytest tests/test_export_schemas.py`; `cli.rs` golden test | pass |
| 10 | Signing hook: Core PAE equals the DSSE spec; envelope verifies only with a pinned key | `pytest tests/test_core_dsse_hook.py` | pass |
| 11 | The advisory plane writes only under its output directory | `pytest tests/test_advisory_writes.py` | pass |
| 12 | Advisory commits can't touch `core/**` unnoticed | `scripts/advisory-trailer-check.sh origin/main..HEAD` | `OK`, or `REJECT` lines |
| 13 | Dependency manifest matches the lockfiles of this commit | `scripts/gen-dependency-manifest.py` (or the release's `DEPENDENCY-MANIFEST.md`, listed in the signed `SHA256SUMS`) | every `core/Cargo.lock` crate with its checksum and every `requirements.txt` pin |

**The operator supplies these.** Nothing in this repository can show them:
- A NIST CMVP certificate for the deployed OpenSSL FIPS provider or HSM firmware, checked against the NIST listing.
- That the FIPS module's validated boundary covers each algorithm bound in the providers manifest.
- HSM key provenance for production signing keys. The repository signs only with a software key file.
- Required code-owner review on `core/**`, enabled in the repository's branch protection (`docs/audit/CODEOWNERS.template`).
