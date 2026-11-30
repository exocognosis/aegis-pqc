# 90 Days to Acquisition Readiness (nights and weekends)

## Month 1: Weaponize the existing stack (Dec 2026)

Status Nov 30: v0.4 DONE: three new families and the fuzz harness. PY-X25519-001 migrates X25519 key agreement to hybrid X25519 + ML-KEM-768 (classical exchange() removed, no fallback; gate 3/3 killed, SHIP). GO-ED25519-001 migrates a Go Ed25519 service to hybrid Ed25519 + ML-DSA-65 via CIRCL (go test gate 3/3 killed, SHIP); Go 1.23.4 toolchain at ~/tools/go on the VM. Fuzz harness: `aegis fuzz` (details below). v0.3 DONE: Rust scanner parity (16/16 findings, plan output matches Python), second refactor family RS-ED25519-001 (Rust Ed25519 service migrated to hybrid Ed25519 + ML-DSA-65 via the RustCrypto ml-dsa 0.1.2 crate, cargo differential tests 3/3, generalized mutation gate on cargo trees 3/3 killed, signed SHIP bundle). v0.2 end-to-end slice DONE: scan a Python Ed25519 service, migrate it to hybrid Ed25519 + ML-DSA-65, differential tests pass, real mutation gate 3/3 killed, ML-DSA-65 signed bundle, verdict SHIP (reports/migrated-token-service/).
- [x] v0.1 reference engine: scanner, planner, mutation gate, attestation bundle
- [x] Port scanner to Rust CLI (aegis-migrate 0.2.0, cargo test green, built on the Muse VM via rustup; planner parity and TLS rule still to port)
- [x] Wire ML-DSA-65 signing into the bundle (pqcrypto, real FIPS 204 sign/verify verified, tamper caught; AWS KMS signer still to add)
- [x] Orchestration v0.2: Mapper, Refactorer (pattern PY-ED25519-001), differential tests, real Gatekeeper, all wired in `aegis migrate`
- [x] Real mutation injection: downgrade, slice bit-flip and accept-all mutants executed against the migrated tree, 3/3 killed on the demo
- [x] Differential fuzz harness (seeded, reproducible): signer mode 500/500 cases (accept, tamper-reject, classical-reject, sanity), KEX mode 200/200 agreements with tamper always changing the secret; cross-language test vectors emitted for external verifiers

## Month 2: Trojan Horse PRs (Jan 2027)
- [ ] Pick 5 targets from docs/TARGETS.md (not 20 at once: one open PR per org, pace the ships)
- [ ] Each PR: hybrid migration, cross-language test vectors, benchmark, attestation bundle
- [ ] Public evidence report per PR on the Observatory / exocognosis.com
- Gate check before every open: full thread context read, no competing PR, Rick approves the open

## Month 3: Paid pilots and CorpDev (Feb 2027)
- [ ] 3 to 5 paid 4-week pilots, $25k to $50k, swarm runs inside the customer repo
- [ ] CorpDev conversations: see docs/ACQUIRERS.md (positioning: the autonomous
      remediation engine missing from their PQC suite, not a consulting shop)
- Success metric for an exit conversation: working engine + pilots + inbound
  from Month 2 PRs. The $23M to $35M range is a target, not a forecast.

## Risks named plainly
- Autonomous crypto refactoring can break production: that is why the
  mutation gate and differential verifier exist, and why pilots run hybrid first.
- Rust toolchain lives on Rick's Mac, not the Muse VM: Rust work happens in
  laptop sessions; the VM runs the Python reference engine and the docs.
- Time: TTEC is the day job through this window. Scope is nights/weekends sized.
