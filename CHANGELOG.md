# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/) (pre-1.0: minor versions may break).

## [Unreleased]

### Security
- **Hybrid signature wire format v2 (`AEGIS-HYBRID-2`), breaking.** Both halves of a hybrid
  Ed25519 + ML-DSA-65 signature now sign `AEGIS-HYBRID-2 || 0x00 || payload` instead of the
  bare payload. Under v1 an attacker could strip the ML-DSA half and replay the Ed25519 half
  to any classical verifier of the same key (signature-stripping downgrade). This applies to
  the Python, Rust and Go templates and to the staged-rollout helper (`HELPER_VERSION` 2).
  Classical-mode signatures are unchanged. v1 and v2 do not interoperate in either direction,
  so a fleet already in `sign-hybrid` or `hybrid-only` has no safe partial-upgrade order:
  set every service back to `accept-both` (which signs classical only), install the v2
  helper everywhere, then advance the mode again, and re-issue long-lived hybrid tokens. An
  installed v1 helper no longer matches the shipped SHA3, so the gate's intact check rejects it
  until the v2 file replaces it. ML-DSA uses a message prefix rather than a FIPS 204 context string,
  because the helper's one-argument `sign_pqc` callables cannot pass a context; the prefix
  gives the same separation and one format across all three languages.

### Added
- Mutation gate operators: `weaken-combiner` (`verify_a and verify_b` → `or`; Python, Go,
  Rust) and `const-rng` (`os.urandom(n)` / `secrets.token_bytes(n)` / `random.randbytes(n)` /
  `get_random_bytes(n)` → `bytes(n)`; Python only). A `const-rng` mutant is killed only by a
  test that two fresh nonces, seeds or keys differ; mark a justified one equivalent by fingerprint.

### Changed
- **License: Aegis-PQC is now fully open source under Apache-2.0.** The Business Source
  License 1.1 no longer applies to new releases, there is no commercial license and no
  contributor license agreement, and the whole project (engine, verifier and attestation
  spec) is under the one license. Free to use, fork, embed, host and build commercial
  products on. Earlier BSL-1.1 versions remain governed by the license they shipped with.

### Added
- **MCP server (`aegis mcp`).** External coding agents (Claude Code, Cursor, any MCP client) drive migrations over
  stdio: `aegis_scan`, `aegis_plan`, `aegis_context`, `aegis_qualify_patch` (guarded applier, sandboxed tests,
  patch-derived mutation gate, signed bundle), `aegis_verify` (pinned keys required) and `aegis_explain_hold`. No tool
  argument can weaken verification; paths are confined to `--workspace`; attempts are budgeted per work item; agent
  submissions are signed provenance (`provider: mcp-agent`). Optional extra `aegis-pqc[mcp]` (MCP SDK 2.x).
  `Orchestrator.run(..., only=...)` runs selected work items. See docs/MCP.md.
- **Deterministic-first remediation.** `aegis remediate` first tries the matching template refactorer
  (PY-ED25519-001, PY-X25519-001, GO-ED25519-001, RS-ED25519-001) as a patch through the same guards as a model
  patch, and falls back to the model with its full budget on any failure. The model still writes the differential
  tests. Recorded as a `rule:<pattern>` provenance record. `--no-rule-first` turns it off; qualification and
  answer-book replays never use it. Templates fit example-shaped services only, so most real items use the model.
- **Large target files no longer HOLD.** A file over the context cap is sent as an excerpt: imports plus the minimal
  enclosing function/class of each finding (Python, via `ast`) or a ±60-line window (other languages), with real line
  numbers. The model's unified diff is still checked by the guarded applier against the real file.
- **`endpoint_host`** (hostname only) in signed inference records for network adapters.
- **Scanner: multi-rule lines.** When the binding pass resolves a different rule on a line that already has a
  finding, it adds a finding (`multi_rule: true`), e.g. `Signature.getInstance("SHA1withRSA")` is RSA and SHA-1.
  Existing findings and their IDs never change: new findings take their ID ordinals after every older one.
- **Scanner: C, C++ and C# binding pass.** OpenSSL and libsodium (bound through `#include`, also via the
  repository's own headers) and .NET crypto, X509, `SslStream` and IdentityModel JWT (bound through `using`,
  `global using` and aliases). New core dependencies: `tree-sitter-c`, `tree-sitter-cpp`, `tree-sitter-c-sharp`.
- Scanner dev corpus: `c`, `cpp` and `csharp` buckets (104 positives, 44 hard negatives).
- `aegis remediate --answers DIR [--answers-model NAME]`: replay one repository's recorded answer book with no
  API call, as `aegis qualify --answers` already did for fixtures.
- `tools/pilot-dryrun.sh`: the partner flow end to end with no model key and no network after install. It builds and
  installs the wheel, then runs keygen, scan, remediate under the pilot scope in the Docker sandbox, standalone
  verification with policy flags, and DSSE export and verification.
- `docs/PILOT-RUNBOOK.md`: the implementation partner's week-one playbook.
- **RFC 3161 timestamps for re-anchors.** `aegis reanchor` and `aegis reanchor-artifact` take `--tsa URL` and store
  a TimeStampToken over the exact signed payload in an unsigned `rfc3161` field. Anchor formats 2 and 3 are
  unchanged (no version bump). `aegis reanchor verify` and `tools/aegis-verify.py` (`anchor`, `reanchor-artifact`)
  verify it with a new pinned TSA set (`--tsa-trust <sha256 of the TSA cert DER>`, `AEGIS_TSA_TRUSTED_CERTS`), and
  `--anchored-not-after` prefers the TSA genTime. The standalone `anchor` command now honours `--anchored-not-after`
  (it was ignored before). `--require-tsa` makes a missing or untrusted token fail (`rfc3161_required`); it is implied
  by `--anchored-not-after` with a pinned TSA, so a stripped token cannot pass on the signer's clock.
- **Signed multi-arch container images.** `.github/workflows/container.yml` builds the scanner
  (`ghcr.io/exocognosis/aegis-pqc`) and sandbox (`ghcr.io/exocognosis/aegis-sandbox-python`) images for linux/amd64
  and linux/arm64 on `vX.Y.Z` tags, with SBOM and provenance attestations, and signs each digest keylessly with cosign.
- **Offline bundle.** `tools/make-offline-bundle.sh` produces `aegis-offline-<version>-<platform>.tar.gz`
  (wheelhouse, optional images, `SHA256SUMS`, `install.sh`) for networks that block package downloads; see
  [docs/OFFLINE-INSTALL.md](docs/OFFLINE-INSTALL.md).

### Changed
- Both Dockerfiles pin `python:3.12-slim-bookworm` by multi-arch index digest.

### Fixed
- `aegis export-dsse` crashed on every `aegis remediate` bundle, because `subject.repo` there is a string, not
  `{"url": ...}`.

## [0.10.0] - 2026-12-03

First release published to PyPI (`pip install aegis-pqc`), with Sigstore-signed artifacts and a CycloneDX SBOM.

### Added
- **Remediation engine (bring your own model).** `aegis remediate` migrates Ed25519 and X25519 code to hybrid
  PQC with the customer's own model. The model is reached through a typed inference port: Anthropic API, Bedrock,
  Vertex, Foundry, OpenAI-compatible, or a recorded answer book. Each work item runs through the same steps:
  - a guarded patch applier;
  - the target's existing tests, run in a Docker sandbox with no network;
  - differential tests written by the model;
  - a mutation gate whose mutants are derived from the patch (Python AST; Go and Rust via tree-sitter);
  - a signed bundle.
- **Dependency phase.** It runs with network access and is limited to an egress allow-list, a dependency cache
  quota and allowlisted packages. Go and Rust declared dependencies are added with `go get` / `cargo add`;
  source-only packages HOLD with a named reason.
- **Eligibility.**
  - Every finding has a stable ID.
  - Each remediation policy declares its preconditions, its anchor evidence and a minimum confidence.
  - Anchor and companion findings.
  - A versioned pilot scope (default `aegis/scope/pilot-v2.json`; v1 still loadable) with a signed override.
  - Wire-identifier and already-hybrid flags keep protocol literals and existing hybrids out of patches.
  - A post-patch re-scan HOLDs classical sign/verify paths left without a PQC companion, and side-channel hybrid
    signatures.
- **Model qualification.** `aegis qualify` runs 14 scored fixtures under its own qualification scope. In-app
  Opus 5.5 runs are recorded in `bench/qualification/`; the latest scored 13/14.
- **Scanner:**
  - dependency manifests, TLS configuration and PEM certificates and keys, all inventoried and never patched;
  - a binding-aware detection pass (tree-sitter for Go, Rust, TS/JS and Java; the stdlib `ast` for Python);
  - call context feeding the blast radius;
  - versioned, expiring suppressions and baselines;
  - SARIF 2.1.0 output with an opt-in Action upload (`upload-sarif: true`).
- **Measurements.** A labelled development corpus plus an independent held-out corpus, checked in CI
  (`docs/MEASUREMENTS.md`). Held-out, confirmed view: precision 0.94 and recall 0.82, against 0.89 and 0.38 in 0.9.
- **Attestation:**
  - bundle formats 1.1 (subject binding, inference leaves) and 1.2 (signed eligibility);
  - anchor format 3, which re-anchors customer artifacts under FIPS 204 and FIPS 205;
  - relying-party verifier policy flags (`--min-mutation-score`, `--min-mutants`, `--max-equivalent`,
    `--base-commit`);
  - DSSE / in-toto envelope export (`aegis export-dsse`, `aegis verify-dsse`);
  - known-good and known-bad example bundles in `examples/verify/`.
- **Release engineering.** A tag-triggered release workflow builds the package, tests the built wheel in a clean
  environment, writes a CycloneDX SBOM, signs the artifacts with Sigstore, publishes to PyPI by trusted publishing
  (with PEP 740 attestations) and creates the GitHub release.

### Changed
- tree-sitter and the Go, Rust, TypeScript, JavaScript and Java grammars are now base dependencies, so the Action
  and the Docker image run the scanner that is measured.
- Go `testdata/`, JS `__tests__/` and `*.spec.*` / `*.test.*` files count as test code.
- When a patch is rejected, the model now gets the expected and actual lines, the real location of the hunk and
  any missing context (finding C). A miscounted hunk header is retried with `git apply --recount`.
- An unsigned bundle names the real cause: a missing key, a missing `pqcrypto` or `boto3`, or a KMS failure
  (finding D).
- A patch reply that declines with an empty diff and a reason is recorded as a refusal, not as invalid output
  (finding E).
- Patches that change or remove any code finding outside their work item are rejected and retried.

## [0.9.0] - 2026-12-01

### Security (breaking)
- Bundle format 1.0: the ML-DSA-65 signature covers the whole canonical bundle
  (verdict, mutation gate, hashes, version, time), not only the Merkle root.
- Verifiers require a pinned signer fingerprint (`--trust` / `AEGIS_TRUSTED_KEYS`);
  embedded public keys are never trusted on their own.
- RFC 6962 Merkle tree (leaf/node domain separation, no odd-node duplication);
  a verifier check that could never fail was removed.
- Re-anchor records bind evidence hash, time and label into the signed payload;
  both FIPS 204 and FIPS 205 keys must be pinned.
- `aegis scan` attests an inventory only and can never say SHIP; unsigned bundles never say SHIP.
- Keys are created only by `aegis keygen`, atomically with mode 0600, under `$AEGIS_HOME`.
- Generated code: ML-DSA/ML-KEM keys persist alongside classical keys, strict
  hybrid signature length checks, separate ML-DSA seeds in Go/Rust, an
  X-Wing-ordered key-exchange combiner.
- AWS KMS: default algorithm `ML_DSA_SHAKE_256`, DER public keys parsed.
- GitHub Action: scans the caller's workspace, inputs passed via env, installed console script.

### Added
- `aegis keygen [--show]`, CI workflow, `pyproject.toml`, non-root Docker image,
  adversarial trust-model tests and community files.
- Licensing: the engine is source-available under BSL 1.1 (each version becomes Apache-2.0
  after four years); the verifier and attestation format spec are Apache-2.0.

### Removed
- Simulated mutation gate. Pre-1.0 sample bundles under `reports/` (they do not verify under format 1.0).

## [0.8.0]
- Standalone verifier `tools/aegis-verify.py`; Python AST scan pass; `aegis map`
  call graph with blast-radius ranking; pluggable signer with AWS KMS backend;
  Dockerfile and composite GitHub Action; `aegis bench`.

## [0.7.0]
- `aegis dashboard`: self-contained client dashboard plus CycloneDX CBOM with
  topology-ranked transition order.

## [0.6.0]
- FIPS 205 SLH-DSA for long-lived signatures; standards registry; `aegis reanchor`.

## [0.5.0]
- Trust-now-forge-later (TNFL) risk axis alongside harvest-now-decrypt-later (HNDL).

## [0.4.0]
- `PY-X25519-001` (hybrid ML-KEM-768) and `GO-ED25519-001` patterns; differential fuzz harness.

## [0.3.0]
- Rust scanner port; `RS-ED25519-001` pattern.

## [0.2.0]
- End-to-end slice: scan, refactor `PY-ED25519-001`, differential tests, real mutation gate, signed bundle.

## [0.1.0]
- Inventory scanner, migration planner, attestation bundle.

[0.9.0]: https://github.com/exocognosis/aegis-pqc/releases/tag/v0.9.0
