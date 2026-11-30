# Aegis-PQC

Autonomous Cryptographic Remediation and Formal Verification Engine.

Scanners find classical cryptography and dump a backlog. Aegis-PQC fixes it:
it inventories RSA, ECDSA, Ed25519, X25519/ECDH and friends, plans a hybrid
migration to NIST PQC (ML-KEM, FIPS 203; ML-DSA, FIPS 204; SLH-DSA, FIPS 205),
and refuses to ship anything that does not pass a mutation gate and produce a
Merkle-committed, ML-DSA-65 signed attestation bundle.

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
