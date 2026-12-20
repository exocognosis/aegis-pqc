# Threat model (STRIDE per plane)

Scope: ADR 0001 (`docs/adr/0001-deterministic-core.md`). Four planes. Each row says what an attacker could try, what
stops it, and where that is tested. "Not covered" rows are real gaps, not mitigated risks.

**Trust boundaries.** The Deterministic Core binaries trust only their arguments and the embedded rule table, mode
matrix and registry. They distrust everything else: scanned files, manifests, patches, provider evidence, and every
model output. Model output reaches the Core only as files in a candidate directory, never as instructions.

## 1. Deterministic Core (`aegis-core`; `core/crates/aegis-{detect,policy,export,core}`)

| STRIDE | Threat | Mitigation | Evidence |
|---|---|---|---|
| S | A forged policy/matrix/registry swapped in at run time | All three are embedded at build time (`include_str!`); their SHA-256 values appear in every report | `aegis-core version`, `registry` |
| T | A tampered binary | Bit-reproducible musl build from a pinned image with `--network=none`; anyone can rebuild and compare SHA-256 | `scripts/verify-repro.sh`; hashes in ADR §8–§12 |
| T | A tampered dependency | `core/vendor` verified against the `Cargo.lock` checksums; licence allowlist; boundary deny-list | `core-vendor.sh`, `core-isolation.sh`, `core-boundary.sh` |
| T | A candidate patch that fuzzes onto the wrong lines, or a rollback that misses a file | Strict applier (exact context, no fuzz); rollback must restore the whole base tree; fixed ignore list only | `aegis-core candidate`; `core/tests/fixtures/candidate` |
| R | A verdict that can't be reproduced later | Output is a pure function of the inputs: no clock, no randomness, no absolute paths; golden files | `cli.rs` byte-identity and golden tests |
| I | Leaking secrets from scanned code | Reports hold file:line and the matched line only; nothing leaves the process (no network) | boundary check |
| D | Huge or hostile inputs | Long lines skipped and listed; size limits on DSSE payloads; an error exits 2, never 0 | exit-code contract |
| E | The Core used to run code from a candidate | The Core never spawns a process: `rollback.sh` is compared, not run; dual-verify tests are not run | P3-a/b/c; `cli.rs` |
| — | **Not covered** | No CMVP certificate is checked against NIST. HSM/TPM modules are never loaded. Signatures are not verified in the Core (Phase 1b) | ADR §11, §12 |

## 2. Probe (`aegis-probe`, the only egress)

| STRIDE | Threat | Mitigation | Evidence |
|---|---|---|---|
| S | The peer lies about what it negotiates | Only what the peer selects counts; silence and an all-refused run exit 2 (inconclusive), never pass | `probe-fixtures.sh` (32 cases) |
| T | A downgrade during probing | PQC-only, mixed and classical-only offers are compared; classical acceptance under a PQC-required policy fails | §9–§10 cases |
| D | Probe traffic burdens a responder | Bounded offers per message, bounded retries, stop at the first acceptance; fixture containers checked after every run | ADR §10 "Message size" |
| E | Probe code ending up in the air-gapped Core | `aegis-core` does not link `aegis-probe`; the probe binary can be left out | `core-boundary.sh` |

## 3. Advisory plane (model-driven remediation; `aegis/remediate`, `aegis/inference`, `aegis/fleet`)

| STRIDE | Threat | Mitigation | Evidence |
|---|---|---|---|
| S | Injected instructions in repository content steer the model | Model output is data: patches go through the applier, the sandbox tests and mutation gates; the verdict is decided by code | `aegis/remediate/orchestrator.py` |
| T | The model writes outside its run | Writes are confined to `out_dir` and temp; the input repo's tree hash is unchanged | `tests/test_advisory_writes.py` (audit hook) |
| T | Advisory code lands in `core/**` | Fleet commits carry `Advisory-Generated: true`; CI rejects such commits that touch `core/**` | `scripts/advisory-trailer-check.sh`, `tests/test_governance.py` |
| R | A SHIP that can't be traced back | Signed run record (ML-DSA-65); the candidate binds the record's SHA-256 and the test-file hashes | `remediation-run.json`, `candidate.json` |
| E | Pushing to default branches or merging | Fleet branch names must match `aegis/<svc>/pqc-…`; no merge outside the fake forge (by code inspection) | `aegis/fleet/forge.py` |
| — | **Not covered** | The trailer is self-asserted: a commit can simply omit it. The control is required code-owner review on `core/**`, a repository setting the owner must enable. The fleet push path is not under the write-audit test | `docs/audit/CODEOWNERS.template` |

## 4. Evidence and signing

| STRIDE | Threat | Mitigation | Evidence |
|---|---|---|---|
| S | Signing with a substituted key | Every verification needs a pinned fingerprint | `aegis.signing`, `aegis.dsse.verify_detached` |
| T | Payload type or payload altered | DSSE PAE covers both the type and the payload | `tests/test_core_dsse_hook.py` |
| R | Misrepresenting a software key as hardware | The fallback keyid is `software-key/ml-dsa-65/<fp>`; HSM provenance is operator-asserted | `aegis sign-pae` |
| I | Signing-key exposure | Key file under `AEGIS_HOME`. A file key is not a CMVP-validated module; production keys belong in the operator's HSM | P4-a |
| — | **Not covered** | No HSM or TPM path is exercised in this repository; TPM 2.0 has no PQC signature binding in registry v1 | ADR §12 |
