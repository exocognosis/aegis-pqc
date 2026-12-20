# ADR 0001: Split Aegis-PQC into a Deterministic Core and an Advisory Plane

- Status: **Accepted** 2026-12-19. Phase 1 (§8), Phase 2 (§9) and Phase 2b, IKEv2/IKEv1 (§10), are implemented. D1: Apache-2.0. D2: SLH-DSA is allowed under FIPS 205 and marked non-CNSA; LMS/XMSS is the CNSA path for firmware signing. D3: IKEv2 is deferred to Phase 2b. D4: incremental port. These were the implementer's defaults, and the owner confirmed the set on 2026-12-19. IPsec, which the mission names, is not delivered yet.
- Audit base: `origin/main` at `47daa85` (PR #113). An earlier draft audited a stale local `main`; §1 and §3 are corrected for #100–#114.
- Date: 2026-12-19
- Scope: Phases 1–4 of the "deterministically verifiable PQC transition toolchain" mission

## 1. Premises corrected by the repository audit

The mission brief makes some assumptions that the code does not support. This plan is built on what the code actually contains.

| Brief assumes | Repository reality | Consequence |
|---|---|---|
| BSL 1.1 components need isolating | The current tree is entirely Apache-2.0 (`LICENSE`, `NOTICE`, `pyproject.toml`). BSL 1.1 covered only earlier releases (`CHANGELOG.md`). | No BSL isolation is needed. **One real conflict:** `rust/aegis-migrate/Cargo.toml` declares `license = "LicenseRef-Proprietary"`, but `NOTICE` says the whole project is Apache-2.0. → Decision D1. |
| `system-gates-*` CI workflows | "System gates" are not CI workflows. They are `aegis/system_gates.py` (Layer 5, PR #113): signed attestation gates `taint_sinks_clean`, `state_equivalence_fuzz_runs` and `transport_boundary_check` in bundle format 1.5. The CI workflows are `ci.yml`, `container.yml` and `release.yml`. | Layer 5 is deterministic and Advisory-free (import graph, §3). Its verify path moves to the Core with `tools/aegis-verify.py`. The `state_equivalence_fuzz_runs` gate executes the target's test suite, so it stays outside the Core. |
| Mode equivalence is new | `aegis/mode_equivalence.py` (Layer 1, PR #112) already exists. It covers *mode semantics*: hedged versus deterministic ML-DSA, randomized ML-KEM, and key-exchange shape, with HOLD decisions in `.aegis/mode-equivalence.json`. `aegis/taint_sinks.py` (Layer 2) feeds it. | The brief's matrix (classical primitive → FIPS primitive, NIST level, CNSA, KEX vs auth) is a different axis. Phase 2 adds it as `core/policy/mode-matrix.toml` beside Layer 1 and does not replace Layer 1. |
| Negotiated-mode probing is new | `bench/pqc-netgate` is a NITL testbed: namespace-isolated, netem-shaped real wire. It measures per-packet signatures versus KEM bootstrap+MAC and has a SHIP/HOLD exit. It does not probe third-party endpoints. | Phase 2's `aegis-probe` reuses netgate's profiles for its fixture servers. Netgate stays a bench. |
| CBOM and SARIF exporters need building | `aegis/cbom.py` already writes CycloneDX **1.6** and `aegis/sarif.py` writes SARIF **2.1.0**. | Phase 4 ports both to the Core and adds offline schema validation; it does not rewrite them. |
| Choose Rust or Go | `rust/aegis-migrate` exists: a regex scanner, ~110 LOC, with serde/regex/walkdir/sha3. | **Rust.** We extend the existing crate. No Go. |
| "Zero-dependency binary" | AST parsing without crates is not credible. | Definition used here: **zero runtime dependencies**. That means a static `x86_64-unknown-linux-musl` binary built from vendored, hash-locked crates with `--locked --offline` and no network-capable crates in the default feature set. It does not mean "zero crates". |
| SLH-DSA maps to CNSA 2.0 | Our reading of NSA CNSA 2.0 is that it names ML-KEM-1024, ML-DSA-87 and LMS/XMSS (SP 800-208, for firmware and software signing), plus AES-256 and SHA-384/512. It does **not** name SLH-DSA. | The matrix keeps "NIST FIPS level" and "CNSA 2.0 approved" in separate columns. SLH-DSA is FIPS 205-approved and not CNSA. → Decision D2. |
| Tamarin/ProVerif proofs | Neither tool is installed on this machine (`which` finds neither). | Models are written and run in a pinned container. Until that container is built and run, no proof result is claimed. → §5 Phase 2. |
| FIPS 140-3 validated providers | `aegis/providers.py` already says that `pqcrypto` (PQClean) is not CMVP-validated and that Aegis "neither checks nor claims validation". | We keep that stance. The Core can verify that a provider is *configured*. Validation status must come from the target environment's CMVP certificate. |

## 2. Decision

Split the system into two planes and enforce the boundary mechanically.

**Deterministic Core** (`core/`, Rust workspace, Apache-2.0 or MIT, human-reviewed only):
discovery, AST and regex detection, the policy engine (exit 0/1), the mode-equivalence matrix, CBOM/SARIF export with schema validation, attestation *verification*, and negotiated-mode probes (opt-in egress). It makes no LLM calls. Its default features contain no networking crates. The same inputs always produce the same bytes out: sorted keys, no timestamps unless `--timestamp` is passed or `SOURCE_DATE_EPOCH` is set.

**Advisory Plane** (`aegis/` Python, unchanged language):
every module that transitively imports `aegis.inference`, `anthropic`, `openai_compat` or `mcp_server`. It writes only to a candidate directory or branch (`--out candidates/` or a `aegis/candidate/*` branch). It never edits a working tree in place and never pushes. The Core's policy check gates its output like any other change.

## 3. Boundary, as measured

These sets come from a transitive `ast` import-graph walk of `aegis/` on `origin/main` at `47daa85`, not from keyword grep. `tests/test_plane_boundary.py` re-runs this walk in CI.

**Advisory-tainted (29 modules):** `inference.*` (9), `mcp_server`, `remediate.{agent_loop,context,explore,orchestrator,rollout_record,test_outcome}`, `fleet.{cli,claim,executor,keys,ledger,manifest,planner,report}`, `qualify`, `supervisor`, `cli`, `__main__`.

`cli`/`__main__` and several `fleet.*` modules are tainted only because they *dispatch* to advisory code. Phase 1 breaks those edges with lazy, optional imports so that the deterministic fleet ledger and keys modules come back clean.

**Clean (deterministic candidates):** everything else. §4 assigns each one a destination.

## 4. File-level migration map

Legend: **C** = port to the Rust Core. **C-py** = stays as Python, deterministic, and becomes the reference oracle for differential tests until the port lands. **N** = network-optional: Core feature-gated, off by default. **A** = Advisory Plane. **R** = retire or merge.

| Current file(s) | Bucket | Destination / note | Phase |
|---|---|---|---|
| `aegis/rules.py`, `scanner.py`, `mapper.py`, `ast_scan.py` | C | `core/crates/aegis-detect` (rules table becomes `rules.toml`, embedded at build time) | 1 |
| `aegis/ts_detect.py` (1.5k LOC, tree-sitter) | C | `aegis-detect::ts`, using `tree-sitter` crate grammars pinned to the same versions as `pyproject.toml` | 1 |
| `aegis/deps.py` (1.4k LOC), `noncode.py`, `callgraph.py`, `context.py` | C | `aegis-detect::{deps,noncode,callgraph}` | 1 |
| `aegis/findings.py`, `suppress.py`, `holds.py`, `escalation.py` | C | `core/crates/aegis-policy` | 1 |
| `aegis/levels.py`, `standards.py`, `pqc_api.py`, `size_budget.py`, `tls_budget.py` | C | `aegis-policy::matrix` (mode-equivalence matrix) | 2 |
| `aegis/mode_equivalence.py` (L1), `taint_sinks.py` (L2), `kex_usage.py`, `system_gates.py` (L5, validation block) | C-py | Deterministic, Python-AST based. They stay the reference. The L5 validation block is ported with `aegis-verify` | 2/4 |
| `aegis/tls_config.py`, `fleet/config_edit.py` | C (detect) / A (edit) | Detection and diff in the Core; rewrites are emitted only as candidate patches | 2 |
| `aegis/cbom.py`, `sarif.py`, `dashboard.py` | C | `core/crates/aegis-export`; schemas vendored under `core/schemas/` | 4 |
| `tools/aegis-verify.py`, `dsse.py`, `attest.py` (verify path), `runrecord.py`, `reanchor.py` (verify) | C | `core/crates/aegis-verify` (already stdlib-only, a natural first port) | 1 |
| `aegis/signing.py`, `keystore.py`, `kms_signer.py`, `fleet/operator_key.py` | N | `aegis-sign` behind feature `hw-sign` (PKCS#11, TPM 2.0). KMS stays Python | 4 |
| `aegis/rekor.py`, `rfc3161.py`, `fleet/forge.py`, `fleet/discover.py` | N | Remain Python; invoked only with an explicit flag; never called by the Core by default | — |
| *(new)* negotiated-mode probes | N | `core/crates/aegis-probe`, a **separate binary** `aegis-probe` | 2 |
| `aegis/sig_templates.py`, `hybrid_template.py`, `kex_template.py`, `go_template.py`, `rs_template.py`, `providers.py`, `data/aegis_pqc_rollout.py` | C-py → registry | `AlgorithmRegistry` (versioned JSON in the Core, consumed by Python templates) | 3 |
| `aegis/refactor*.py`, `remediate/{patch,rule_first,rescan,eligibility,workitems,wire_contract,rollout_shape,mutants*}.py`, `mutate_run.py`, `fuzz.py` | C-py | Deterministic transforms. They stay Python, but output goes to candidates only and must carry a rollback and dual-verify block | 3 |
| `aegis/sandbox.py`, `sandbox_image.py`, `egress_proxy.py`, `provision.py` | A (infra) | Advisory execution sandbox | — |
| All 29 advisory-tainted modules (§3) | A | `aegis/` (Python). Writes to candidates only | 1 |
| `aegis/scanner_bench.py`, `tools/measure.py`, `bench/**` | C-py | Remains the oracle; CI also runs the Rust scanner against the same corpus | 1 |
| `rust/aegis-migrate` | R → C | Moves into `core/crates/aegis-detect`; the crate is renamed and relicensed (D1) | 1 |
| `planner.py` | R | Its static phase list is replaced by the transition state machine (§5 Phase 2) | 2 |

CI mapping:
- `ci.yml` gains these jobs: `core-build` (offline, `--locked`), `core-repro` (build twice, compare SHA-256), `core-boundary` (`cargo tree` deny-list plus a Python import-boundary test), `policy-gate` (`aegis-core check` exits 0/1 on the repo itself), and `differential` (Rust scanner vs Python oracle on `bench/scanner-corpus` and `bench/scanner-heldout`).
- `release.yml` attaches `aegis-core` musl binaries, `SHA256SUMS` and SLSA v1 provenance.
- `container.yml`: unchanged.

## 5. Phases

### Phase 1: Decoupling and reproducibility
- `core/` Cargo workspace with `rust-toolchain.toml` (pinned version plus `x86_64-unknown-linux-musl`), `Cargo.lock`, `.cargo/config.toml` (`[net] offline = true` and vendored-source replacement), and `core/vendor/`.
- `aegis-core scan|check|verify` CLI. `check` exit codes: `0` compliant, `1` policy violation, `2` usage or input error. That way 0 and 1 are never ambiguous.
- `scripts/verify-repro.sh` runs two clean builds in the pinned `rust:<ver>-alpine@sha256:…` image with `SOURCE_DATE_EPOCH`, `--remap-path-prefix` and `-C codegen-units=1`, then compares SHA-256. Tree-sitter grammars compile C through `cc`, so the C compiler is pinned by the same image digest.
- `scripts/core-airgap-build.sh` runs `docker run --network=none` against the vendored tree.
- Boundary enforcement:
  - `tests/test_plane_boundary.py` fails if a Core-designated Python module imports an advisory one.
  - `core/deny.toml` (cargo-deny) bans `reqwest`, `hyper`, `tokio`, `ureq` and `openssl-sys` from the default features.
  - `tests/test_advisory_writes.py` checks that advisory output lands only under candidate paths.
- Policy file: `policy/aegis-policy.toml`, versioned and hashed into every report.

**Proven:** identical binary hashes for two builds on one pinned linux-musl image; offline build; exit-code contract; scanner parity on the corpus.
**Not proven:** bit-identical output across host OSes or architectures (macOS builds are not claimed reproducible); full Python feature parity (the Python engine remains the oracle until parity tests pass).

### Phase 2: Mode equivalence and formal models
- `core/policy/mode-matrix.toml` lists each classical primitive with a `mode = "kex" | "auth"`, its target FIPS primitive and parameter set, its NIST category, `cnsa2 = true|false` and `hybrid_allowed`. For example: ECDH/X25519 → ML-KEM-768 (L3) / ML-KEM-1024 (L5, CNSA). RSA/ECDSA/Ed25519 sign → ML-DSA-65/87, with SLH-DSA as a non-CNSA alternative and LMS/XMSS for firmware only.
- Hard rule `KEX_NOT_AUTH`: if a target has a hybrid KEX finding resolved but its authentication findings (cert chain, code signing, JWT, artifact signatures) are still classical, it fails with "transport migrated, authentication not migrated". Tests construct exactly this case.
- `aegis-probe` (separate binary; every invocation requires an explicit `--target host:port`):
  - **TLS 1.3:** a hand-built ClientHello that offers only `X25519MLKEM768`, then only `MLKEM1024`, then only classical groups. The reply (ServerHello group / HelloRetryRequest / alert) is classified without completing the handshake, so no crypto library is needed. A server that answers a PQC-only offer by negotiating classical is a fallback violation. Certificate signature algorithms are encrypted in TLS 1.3, so the auth-mode probe delegates to a target-supplied `openssl s_client` (3.5+), and the report says so.
  - **SSH:** reads the server's plaintext KEXINIT and applies RFC 4253 algorithm selection against PQC-only client lists (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`).
  - **IKEv2:** deferred to Phase 2b (D3); delivered in §10.
  - Probe tests run against local fixture servers (OpenSSL 3.5 / OpenSSH 9.9 containers) and recorded transcripts. Unit tests replay captured bytes deterministically.
- `formal/` holds the Tamarin model `transition.spthy`, covering the classical → hybrid → PQC states with lemmas for downgrade resistance and the absence of deadlock between adjacent states, plus a ProVerif twin. `formal/run.sh` runs both in a pinned container (`docker run --network=none`). CI records the prover version and lemma results. **No proof claim is made until that job is green.**

**Not proven:** probes cover only endpoints you point them at. Formal models cover our abstract state machine, not any vendor's implementation.

### Phase 3: Backend and hardware hardening
- `core/registry/algorithms.v1.json` is a versioned `AlgorithmRegistry` (id, mode, params, sizes, provider bindings). Python templates resolve primitives only through it, so swapping a primitive means a registry bump plus regenerated golden files.
- Provider classes: `openssl-fips` (OpenSSL 3.x with the FIPS provider loaded), `pkcs11` (HSM), `tpm2` (TPM 2.0, library spec 1.83+ / PTP profile where PQC is available), and `software-unvalidated` (pqcrypto, liboqs). In `--profile production`, policy marks `software-unvalidated` as non-compliant (exit 1). The Core checks *configuration* only (for example `openssl list -providers` shows `fips`, or the PKCS#11 module path is set). CMVP certificate numbers have to be supplied by the operator, and reports print them as "operator-asserted".
- Every candidate migration must carry `rollback.sh` (byte-exact inverse patch, checked by apply → revert → tree hash equality) and a dual-verify test suite that verifies classical and PQC signatures over the same message during the transition window. The Core rejects candidates that lack either.

### Phase 4: Compliance and governance
- `aegis-export`: CycloneDX 1.6 CBOM and SARIF 2.1.0, validated against schemas vendored in `core/schemas/` (no network fetch). Golden-file tests assert byte-identical output.
- Signing hooks: `aegis-core sign --pkcs11-uri …` / `--tpm2-handle …` (feature `hw-sign`), wrapping existing DSSE attestations. Without hardware, it falls back to the existing ML-DSA file key with an explicit `software-key` label.
- `docs/audit/` contains `THREAT-MODEL.md` (STRIDE per plane), `DEPENDENCY-MANIFEST.md` (generated from `Cargo.lock` plus `uv.lock`), `AUDIT-CHECKLIST.md`, and `CODEOWNERS` entries that require human review for `core/**`. AI-authored commits carry a `Advisory-Generated: true` trailer, and the `core-boundary` CI job rejects such commits touching `core/**`.
- Licensing: `core/` carries its own `LICENSE` (Apache-2.0 OR MIT, per D1) and can be extracted by subtree split with no imports back into `aegis/`.

## 6. Consequences
- There are two engines during transition. Differential CI is the cost of keeping the Python oracle honest.
- The Core loses the LLM's ability to "fix" findings inline. That is intended.
- Probing is the only egress path, and it lives in a separate binary that air-gapped deployments can omit.

## 7. Open decisions (need owner input)
- **D1 – Rust license.** `rust/aegis-migrate` says `LicenseRef-Proprietary` but `NOTICE` says all Apache-2.0. Relicense the Core as Apache-2.0, or as Apache-2.0 OR MIT?
- **D2 – CNSA vs SLH-DSA.** Do you confirm that SLH-DSA is matrix-allowed as FIPS 205 but flagged `cnsa2 = false`, with LMS/XMSS as the CNSA firmware-signing path?
- **D3 – IPsec/IKEv2 probe.** Defer it to a Phase 2b, or include IKE_SA_INIT KE-payload probing (RFC 9370 additional key exchanges) in Phase 2?
- **D4 – Port depth.** Should Phase 1 port the full `ts_detect`/`deps` surface to Rust, or port the regex and verify paths first, with the Python AST engine kept as C-py behind the same policy engine until parity?

## 8. Phase 1 as delivered (2026-12-19)

Delivered:
- `core/` Cargo workspace (Apache-2.0): `aegis-detect` (line pass, rules embedded from `core/rules/rules.json`), `aegis-policy` (`aegis-policy/v1`, strict parsing, waivers with mandatory reasons, stale-waiver failure), and the `aegis-core` CLI (`scan`, `check`, `rules`, `version`; exit codes 0/1/2). `rust/aegis-migrate` was moved here and relicensed from `LicenseRef-Proprietary` to Apache-2.0 (D1).
- `scripts/core-vendor.sh`, `core-airgap-build.sh`, `verify-repro.sh`, `core-boundary.sh` and `core-env.sh` (image pinned by digest).
- `tests/test_core_parity.py` and `tests/test_plane_boundary.py`. The parity test covers two things: (1) the rule table stays in sync, and (2) **raw-line-tier parity** with `aegis.scanner._winning_rule(line, None)` on five corpora. That is not full-scanner parity. On `bench/scanner-corpus`, the full Python scanner reports 467 (file, line, rule) findings and the Core reports 284, with 0 found only by the Core (heldout: 393 vs 220, 0 Core-only). The Core is a strict subset. Until the binding, AST and non-code passes are ported, a Core `check` is a floor, not a full inventory. Waivers written from `aegis scan` output may not match there.
- Fail-closed gate: `check` exits 2 when any path is unreadable or no supported source file is found. Lines over 2000 characters, which neither engine matches, are violations unless the policy sets `allow_long_lines`.
- CI job `core`, and a release job `core` (SHA256SUMS plus `actions/attest-build-provenance` SLSA v1 provenance).

Deferred from the Phase 1 plan above:
- **`aegis-verify` port.** It needs ML-DSA verification inside the Core, which means choosing and vendoring a PQC crate. Moved to Phase 1b.
- **Breaking the dispatch-only taint edges** (`fleet.keys`, `fleet.ledger`, ...). The boundary test guards the current clean set, so nothing can regress meanwhile.
- **`tests/test_advisory_writes.py`.** Candidate-only output is enforced in Phase 3, together with the rollback and dual-verify requirement.
- **Policy gate on the repository itself.** This is a crypto tool, so its own sources match the rules by design. CI instead gates fixture trees with known verdicts.
- **Lexer tiers, tree-sitter binding pass, confidence, non-code files.** The Python engine stays the oracle (D4).

## 9. Phase 2 as delivered (2026-12-19)

- **Mode matrix** (`core/policy/mode-matrix.json`, embedded and hashed). It covers 16 classical primitives and 19 targets, each tagged `kex` or `auth` with a NIST category, CNSA 2.0 flag, hybrid flag, firmware-only flag, and TLS/SSH codepoints. It uses JSON instead of the TOML the plan named, so the Core needs no extra parser crate. There are two profiles, `fips` (category 3 or higher, hybrids allowed) and `cnsa2` (category 5, CNSA only, no hybrids). Hybrids are flagged non-CNSA, so operators must confirm hybrid acceptance per protocol.
- **`aegis-core equiv <claims>`**. A claim is invalid when a key-exchange target is claimed for authentication (`E_KEX_NOT_AUTH`) or the reverse (`E_AUTH_NOT_KEX`), when it falls below the required category, when its standard is non-NIST, non-CNSA or hybrid under `cnsa2`, or when a firmware-only scheme is used outside firmware. A test also requires every classical primitive to have a valid target in its own mode under both profiles.
- **`aegis-core assess <dir>`**. It fails `KEX_NOT_AUTH` when key establishment shows PQC use and any file with classical authentication findings has no PQC signature marker in **that same file**. A marker elsewhere in the tree does not count. LMS/HSS/XMSS markers are case-sensitive. This is static presence only, and the report says so (no lexer, so a marker in a comment in the same file counts).
- **`aegis-probe`**. A separate binary, and the only Core component with sockets. The plane boundary enforces both points: `aegis-core` does not link it, and no other crate uses `std::net`.
  - TLS 1.3: a ClientHello with an empty key_share forces a HelloRetryRequest that names the server's actual group. Four suites: `pqc_only`, `mixed_pqc_first`, `classical_only` (all 13 classical TLS 1.3 groups, including x448, P-521, ffdhe2048–8192 and brainpool), and `tls12_classical` (a TLS 1.2 ClientHello with every ECDHE/DHE/RSA suite; any ServerHello means a classical session). The negotiated PQC group must also pass `--profile fips|cnsa2`, using the same rules as `equiv`. Authentication is reported as `not_observed` (TLS 1.3 encrypts the certificate) and is never inferred.
  - SSH: the probe parses KEXINIT and runs RFC 4253 negotiation. Classical is anything the server lists that is neither a matrix PQC exchange nor a pseudo-algorithm, so legacy `diffie-hellman-group1/14-sha1` etc. are caught without an allowlist. The host-key algorithm gives the authentication mode, so `KEX_NOT_AUTH` is observable.
  - `scripts/probe-fixtures.sh` covers 16 cases against OpenSSL 3.5.10 `s_server` and OpenSSH 10.0p2 `sshd`, all matching. They include: classical fallback; TLS 1.2 still enabled behind PQC-only 1.3 groups; ffdhe2048 as the only classical group; server-preferred classical; PQC-only under `fips` (pass) and `cnsa2` (fail, hybrid); sntrup-only (not FIPS 203); legacy `diffie-hellman-group18`; KEX_NOT_AUTH; and an unreachable target (exit 2).
- **Transition model** (`aegis-core model-check`, `aegis_policy::transition`). This is an exhaustive enumeration, not formal verification. P2 encodes the detection rule (tampering is undetected only when the attacker is quantum and authentication is classical) and checks its consequences, so the independent evidence for downgrade resistance is the ProVerif result below. P3 (rollout deadlock) rests on this enumeration alone. An exhaustive check over 5 phases × 5 phases, 2 authentication kinds and 2 attacker kinds, with every offer-stripping, plus a breadth-first search over a 2-client, 2-server rollout.
  - P1, agreement: holds.
  - P2: a downgrade is reachable **only** when the attacker is quantum, authentication is classical, and both sides still accept classical. The only such pair is (H1, H1).
  - P3: under "accept before require", none of 127 reachable states deadlocks and all-PQC-required is reachable. Without that rule, 156 of 283 states deadlock, and the shortest counterexample is 3 states long.
- **ProVerif 2.05** (`formal/downgrade.pv`, pinned image, `--network=none`). With PQC authentication, transcript agreement holds and no downgrade occurs. With classical authentication against a quantum attacker (key leaked), agreement fails and the H1 downgrade is reachable, while the hybrid-required (H2) client is still never downgraded. Results are checked against `formal/expected.txt`. The models match the abstract negotiation, not any vendor's implementation. Tamarin was not used: one machine-checked prover plus the exhaustive model check cover the Phase 2 properties.

Not covered in Phase 2: IKEv2/IPsec probing (Phase 2b, D3; delivered in §10); a CI run (CI has not run either phase yet); TLS authentication mode (it needs a completed handshake through a target-supplied, CMVP-validated TLS stack); SSH KEXINIT negotiation is computed per RFC 4253 rather than completed; static `assess` does not apply Python's `kex_usage` reclassification.

## 10. Phase 2b as delivered (2026-12-19): IKEv2 / IKEv1

- **`aegis-probe ike --target host:port`** (UDP; `crates/aegis-probe/src/ike.rs`). No crypto library; every message is built from constants.
  - **Selection without key material.** The first IKE_SA_INIT names MODP-768 (never offered) in its KE payload, so a responder that accepts a proposal must answer INVALID_KE_PAYLOAD naming its selected Transform Type 4 group (RFC 7296 §1.2). This is the IKE analogue of the TLS HelloRetryRequest.
  - **RFC 9370 additional key exchanges.** When the proposals carrying that group also carry ADDKE1 (Transform Type 6), a second IKE_SA_INIT sends a public, structurally valid value for the group: the P-256/384/521 generator, X25519 u=9, X448 u=5, MODP g=2, or an all-zero ML-KEM encapsulation key. The responder's SA payload then lists the selected ADDKE.
  - The probe stops after IKE_SA_INIT: no IKE_INTERMEDIATE, no IKE_AUTH, no SA established, no secret derived. The responder keeps a half-open SA until its own timeout.
  - **Suites.**
    - `pqc_only`: pure ML-KEM in Type 4, plus hybrid proposals (encodable classical group in Type 4, ML-KEM in ADDKE1, no NONE).
    - `mixed_pqc_first`: the same proposals followed by classical ones.
    - `classical_only`: all 22 classical Type 4 groups (including MODP-768), no ADDKE. Its first KE payload names a private-use ID (1024) instead of MODP-768.
    - `ikev1_classical`: IKEv1 Main Mode message 1 over AES-128/192/256 and 3DES, SHA2-256/384/512, SHA1 and MD5, PSK, RSA and XAUTH (PSK, RSA), MODP-768 to 4096 and ECP-256/384/521. Every IKEv1 key exchange is classical, so an SA reply is classical fallback.
    - Every suite carries the same broad non-KE set, so a refusal is about key exchange and not ciphers. AEAD: AES-GCM-16/12/8 and AES-CCM-16/12/8 at 128/192/256, ChaCha20-Poly1305. Non-AEAD: AES-CBC and AES-CTR at 128/192/256, 3DES, with INTEG HMAC-SHA2/SHA1/MD5, AES-XCBC and AES-CMAC. PRF: HMAC-SHA2/SHA1/MD5, AES-XCBC, AES-CMAC. Legacy transforms are included on purpose, because a classical 3DES/MD5 proposal kept for old peers is exactly what the probe must catch.
  - **Fail closed.**
    - Only an explicit NO_PROPOSAL_CHOSEN is a refusal. Silence (3 sends, 2 s apart), ICMP errors, any other error notify, or an unparseable reply is exit 2.
    - If every IKEv2 suite is refused, the run is inconclusive (exit 2): the non-KE transforms never matched.
    - "Refused" always means refused for the offered transform set (listed above and in each suite's `offered`).
    - A COOKIE is echoed once per round, at most twice.
    - A selection that no offered proposal contains, including a hybrid proposal returned without its ADDKE, is SELECTED_UNOFFERED.
    - IKEv1 silence is a warning ("not observed"), never "refused".
  - **Profile.**
    - A selection that includes ML-KEM is PQC, and each ML-KEM must pass the matrix profile (`target_errors`, same rules as `equiv`).
    - Classical + ML-KEM is a hybrid, and `cnsa2` rejects it (E_HYBRID), consistent with TLS hybrids. This is this project's profile choice, not a citation of NSA guidance. An operator who needs RFC 9370 hybrids under CNSA 2.0 changes the profile explicitly.
  - **Authentication** is `not_observed`: IKEv2 authenticates inside the encrypted IKE_AUTH exchange. As for TLS, KEX_NOT_AUTH cannot be decided from the wire here.
  - **Matrix:** ML-KEM-512/768/1024 carry `ike_ke` 35/36/37. These were confirmed empirically: charon 6.0.7 decodes the probe's 35/36/37 as ML_KEM_512/768/1024 in its received-proposal log. Any Type 4 ID that is not a matrix ML-KEM is classical.
- **Real peers.** `scripts/probe-fixtures.sh` now runs 33 cases, all matching. The 17 IKE cases run against strongSwan 6.0.7 (openssl plugin, OpenSSL 3.5.9; `core/tests/probe-fixtures-ike`, Alpine 3.24 pinned by digest):
  - optional ADDKE (`ke1_none`): fallback under pqc-required, pass under transitional;
  - required ADDKE ML-KEM-768: pass;
  - auth not observed;
  - pure ML-KEM-1024 under `cnsa2`: pass;
  - classical-only: NO_PQC_KEX;
  - responder prefers classical: CLASSICAL_PREFERRED;
  - ecp384+ML-KEM-1024: pass under `fips`, E_HYBRID under `cnsa2`;
  - ML-KEM-512 only: E_CATEGORY;
  - Camellia-only responder (a cipher not offered): exit 2;
  - PQC IKEv2 with an IKEv1 connection also configured: IKEv1 fallback;
  - PQC proposal plus a legacy `3des-sha1-modp1024` proposal: CLASSICAL_FALLBACK_ENABLED;
  - PQC IKEv2 plus a legacy 3DES IKEv1 connection: IKEv1 fallback;
  - COOKIE demanded and echoed;
  - unreachable target: exit 2.
- **Message size.** IKEv1 offers are split into Main Mode messages of at most 64 transforms each (12 messages; the probe stops at the first acceptance or silence). After every run, `probe-fixtures.sh` checks that each fixture container is still running and fails otherwise, so a fixture that stopped early can never read as IKEv1 silence.
- **Build.** Two `--network=none` builds are identical (x86_64-unknown-linux-musl, under emulation on an arm64 host): `aegis-core` 63827fdc3969d2b01d290630363faeec74f8790cc8f4858d0e586e4990377374 (changed from §9 because the embedded matrix gained `ike_ke`), `aegis-probe` d6d03e760dffbd2aa6bb6cc13ff157a75771c6097111f520f45e04045bc05ce5. Boundary: 30 crates, sockets only in `aegis-probe`, which now also uses `std::net::UdpSocket`; no new dependency.
- **Formal mapping (an assumption, not a proof).** IKE_AUTH signs the IKE_SA_INIT messages (and, per RFC 9242, the IKE_INTERMEDIATE ones), so tampering with the offer is detected exactly when the attacker cannot forge that signature. That is the detection rule of the abstract model in §9. The ProVerif and enumeration results are therefore taken to cover IKEv2 negotiation at the same level of abstraction. No IKE-specific model was written.
- **Not covered.**
  - Brainpool, ECP-192/224 and MODP subgroup groups are offered only in `classical_only`, because no public value is encoded for them, so an RFC 9370 hybrid built on them is not offered.
  - Transforms outside the offered set (Camellia, DES, Blowfish, CAST, NULL, AES-GMAC, other PRFs) are not offered. A responder whose only classical proposal uses one of them is reported refused for the offered set, or inconclusive (exit 2) if nothing matches at all.
  - Hybrid and pure ML-KEM-1024 rounds produce IKE_SA_INIT messages larger than a typical MTU (the KE payload alone is 1,568 bytes), so they rely on IP fragmentation, as any RFC 9370 initiator without IKE_INTERMEDIATE does in IKE_SA_INIT. The classical offers stay in one datagram.
  - CHILD_SA (ESP) PFS groups are not probed.
  - NAT-T on port 4500 is not exercised.
  - Interoperability was checked against strongSwan only.
