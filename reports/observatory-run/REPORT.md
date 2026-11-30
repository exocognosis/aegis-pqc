# Aegis-PQC Migration Report

Repo: `/home/hatch/workspace/observatory`  |  Files scanned: 5  |  Lines: 424
**Findings: 1**  |  Harvest-now-decrypt-later exposures: **1**

NIST IR 8547 (final): quantum-vulnerable public-key crypto deprecated after 2030, disallowed after 2035.

## By algorithm
- DSA/DH: 1

## Migration plan
- [P0 - harvest-now-decrypt-later] DSA/DH x1 -> ML-DSA-65 / ML-KEM-1024

## Mutation gate: PASSED (2/2 mutants killed, 100% required)

## Attestation bundle
Merkle root: `5b47979e3efa7e7c7f975ecb80135fe37d42682e4748f4294ef3ec7508cf05e2`  |  Verdict: **SHIP**  |  Signature: UNSIGNED in v0.1 - plug in pqc-sidecar ML-DSA-65 signer / AWS KMS ML_DSA_65 key here
