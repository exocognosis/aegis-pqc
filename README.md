# Aegis-PQC

Autonomous Cryptographic Remediation and Formal Verification Engine.

Scanners find classical cryptography and dump a backlog. Aegis-PQC fixes it:
it inventories RSA, ECDSA, Ed25519, X25519/ECDH and friends, plans a hybrid
migration to NIST PQC (ML-KEM, FIPS 203; ML-DSA, FIPS 204; SLH-DSA, FIPS 205),
and refuses to ship anything that does not pass a mutation gate and produce a
Merkle-committed, ML-DSA-65 signed attestation bundle.

## v0.9: trust model (breaking)

    pip install -e .                       # or: pip install -r requirements.txt
    python -m aegis keygen                 # explicit; prints signer fingerprints, never overwrites
    python -m aegis migrate examples/py-token-service out/py
    python -m aegis verify-bundle out/py/aegis-run.json --trust <bundle-fingerprint>
    python tools/aegis-verify.py bundle out/py/aegis-run.json --trust <bundle-fingerprint>

- Bundle format 1.0: the ML-DSA-65 signature covers the whole canonical bundle
  (verdict, mutation gate, hashes, version, time), not just the Merkle root.
- Verifiers require a pinned signer fingerprint (`--trust` or
  `AEGIS_TRUSTED_KEYS`). A key embedded in a bundle proves nothing on its own.
- Merkle tree per RFC 6962 (leaf/node domain separation, no odd-node duplication).
- Re-anchor records bind the evidence hash, timestamp and label into the signed
  payload; both FIPS 204 and FIPS 205 keys must be pinned. The anchor time is
  the signer's own clock: pair it with an RFC 3161 timestamp for third-party time.
- `aegis scan` attests an inventory only and can never say SHIP; only a
  migration whose real mutation gate passed can.
- Keys live in `$AEGIS_HOME` (default `~/.aegis`), are created only by
  `aegis keygen`, atomically with mode 0600. Plaintext on disk: use
  `AEGIS_SIGNER=kms` (KMS key spec ML_DSA_65, algorithm ML_DSA_SHAKE_256) for production.
- Bundles under `reports/` predate format 1.0 and will not verify with the v0.9 verifiers.
- "FIPS 203/204/205" means the algorithms; `pqcrypto` is not a CMVP-validated module.

## Run v0.8

The Month 1 engine list is complete. Standalone verifier
(tools/aegis-verify.py, single file, needs only pqcrypto) checks any
bundle or anchor record: signatures, Merkle root recomputation,
inventory and plan hashes; tampered records fail with exit 1. The
scanner gained an AST pass for Python (alias-resolved API detection,
no comment or string false positives, deduped against the regex
pass), and `aegis map` builds a real call graph with crypto hotspots
ranked by transitive caller blast radius. Bundle signing is
backend-pluggable: local key file by default, AWS KMS when
AEGIS_SIGNER=kms (KMS-shaped transport, exercised in tests; bundles
record which backend actually signed). Packaging: Dockerfile,
composite GitHub Action (action.yml), self-scan workflow, and
`aegis bench` (reports/benchmarks.json: ML-KEM encaps 0.107 ms,
ML-DSA-65 sign 14.5 ms median on this VM, SLH-DSA sig 17,088 B,
hybrid Ed25519+ML-DSA signature 3,373 B vs 64 B classical).

## Run v0.7

The client-facing layer. `aegis dashboard <repo> --name "Client" --out page.html`
emits a self-contained dashboard plus a CycloneDX CBOM: risk cards (HNDL,
TNFL, P0, progress), the sunk vs remediable split from the PQC Topology
model, a topology-ranked transition order (TNFL long-lived re-anchors first
because that window closes permanently, then HNDL key exchange, then
signatures), the full CBOM table (what each asset changes to, under which
FIPS standard, and where it lives), and progress bars fed by real migration
run records with SHIP bundles. A generated demo lives in
reports/client-dashboard-demo.html.

## Run v0.6

All three NIST PQC standards are now load-bearing, each where it belongs:
FIPS 203 ML-KEM-768 for key establishment, FIPS 204 ML-DSA-65 for general
signatures and bundle signing, FIPS 205 SLH-DSA (hash-based, stateless) for
the longest-lived signatures: firmware, root/offline CA, code signing, and
re-anchors. The registry in aegis/standards.py is the single source of truth
the planner and reports draw from. New: `aegis reanchor <evidence-file>`
countersigns existing evidence under BOTH FIPS 204 and FIPS 205, and
`aegis reanchor verify <anchor.json> <file>` checks it.

## Run v0.5

Every finding now carries both risk axes. HNDL (harvest now, decrypt later)
covers confidentiality: key agreement and encrypted data recorded today,
decrypted after CRQC. TNFL (trust now, forge later) covers authenticity:
classical signatures trusted today become forgeable after CRQC, and for
long-lived signed evidence (certificates, checkpoints, audit logs, finalized
history) the forgery rewrites the past. The fixes differ: HNDL migrates key
exchange to hybrid ML-KEM; TNFL additionally RE-ANCHORS existing evidence by
countersigning it with ML-DSA-65 now, while the classical signature is still
unforgeable. Sample scan: 9 HNDL and 12 TNFL exposures, 2 long-lived.

## Run v0.4

    .venv/bin/python -m aegis migrate-kex examples/py-key-exchange reports/migrated-key-exchange
    .venv/bin/python -m aegis migrate-go examples/go-token-service reports/migrated-go-token-service
    .venv/bin/python -m aegis fuzz reports/migrated-token-service --cases 500

Four refactor pattern families now ship: PY-ED25519-001, RS-ED25519-001,
GO-ED25519-001 (signatures, hybrid ML-DSA-65) and PY-X25519-001 (key
agreement, hybrid ML-KEM-768, the harvest-now-decrypt-later fix). Every
family ends in differential tests, a real mutation gate at a 100% kill
requirement, and an ML-DSA-65 signed attestation bundle.

## Run v0.3

    .venv/bin/python -m aegis migrate-rs examples/rs-token-service reports/migrated-rs-token-service
    rust/aegis-migrate/target/release/aegis-migrate scan <repo>   # Rust scanner, parity with Python (16/16 on the sample)

Two refactor pattern families now ship: PY-ED25519-001 (Python) and
RS-ED25519-001 (Rust, real ML-DSA-65 via RustCrypto ml-dsa). Both end in a
real mutation gate and an ML-DSA-65 signed attestation bundle.

## Run v0.2 (reference engine, Python)

    .venv/bin/python -m aegis migrate examples/py-token-service reports/migrated-token-service
    .venv/bin/python -m aegis verify-bundle reports/sample-run-v2/attestation-bundle.json

The migrate pipeline: scan, dependency map, refactor to hybrid Ed25519 + ML-DSA-65,
differential tests, real mutation gate (downgrade / bit-flip / accept-all mutants
executed, 100% kill required), ML-DSA-65 signed attestation bundle.

## Run v0.1 scan (zero dependencies)

    python3 -m aegis scan <repo-path> --out reports/<name>

Outputs: `inventory.json`, `migration-plan.json`, `attestation-bundle.json`, `REPORT.md`.
Demo target included: `examples/vuln-sample` (16 findings, 9 harvest-now-decrypt-later).

## Production track

Rust CLI in `rust/aegis-migrate/`, Claude agent swarm workers per `docs/SPEC.md`.
Runs inside the customer VPC / CI runner as a binary. No custody, no PII, no
payments, no tokens: pure B2B DevSecOps software.

## Hard rules

- Patent gate: standard single-signer PQC only. No threshold ML-DSA, no
  Certification Towers internals, in code, docs, or pitches, until the
  Dytallix provisional files.
- Evidence decides what ships: no attestation bundle, no PR.
- GitHub shipping gates still bind: one open PR per org, minimal-fix
  discipline, Rick owns every send and PR open.
- Built nights and weekends only. Nothing on a TTEC device, account, or hour.
