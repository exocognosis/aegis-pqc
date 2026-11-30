# Aegis-PQC Spec v0.1

## Pipeline
1. Ingest: repo walk, language detection (Rust, Go, Python, TS/JS, Java, C/C++).
2. Map: crypto dependency graph, call sites, data lifetime (long-lived data
   and key exchange flagged harvest-now-decrypt-later, P0).
3. Plan: per-algorithm replacement map (see aegis/rules.py), hybrid first.
4. Refactor (swarm): Claude workers rewrite the crypto layer per file,
   smallest blast radius first, existing code shapes, no new abstractions.
5. Verify: differential fuzzing against the classical implementation,
   property-based equivalence on non-crypto outputs, cross-language verifier.
6. Mutation gate: inject bit-flips, nonce-reuse and downgrade mutants.
   The generated test suite must kill 100%. Anything less holds the PR.
7. Attest: Merkle tree over findings, plan and test results; root signed
   with ML-DSA-65 (pqc-sidecar signer pattern, AWS KMS ML_DSA_65 supported).
8. Ship: one clean PR per repo with the bundle attached as the receipt.

## Attestation bundle (v0.1 fields)
bundle_version, merkle_root, leaf_count, inventory_hash, mutation_gate
(total/killed/kill_rate/required), signature {algorithm, status}, verdict.

## Non-goals
No new primitives, no L1, no custody, no compliance certification claims.
Aegis sells remediation and evidence, not audit opinions.
