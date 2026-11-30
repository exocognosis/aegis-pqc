# Aegis-PQC Migration Report

Repo: `/home/hatch/workspace/aegis-pqc/examples/vuln-sample`  |  Files scanned: 2  |  Lines: 23
**Findings: 16**  |  Harvest-now-decrypt-later exposures: **9**

NIST IR 8547 (final): quantum-vulnerable public-key crypto deprecated after 2030, disallowed after 2035.

## By algorithm
- ECDSA/ECDH: 4
- Ed25519: 2
- JWT RS256/ES256: 2
- RSA: 2
- SHA-1/MD5: 1
- TLS stack reference: 1
- X.509 / ASN.1: 2
- X25519/ECDH: 2

## Migration plan
- [P0 - harvest-now-decrypt-later] ECDSA/ECDH x4 -> ML-DSA-65 / ML-KEM-768 hybrid
- [P0 - harvest-now-decrypt-later] RSA x2 -> ML-DSA-65 (sign) / ML-KEM-768 (enc)
- [P0 - harvest-now-decrypt-later] X25519/ECDH x2 -> Hybrid X25519 + ML-KEM-768
- [P0 - harvest-now-decrypt-later] TLS stack reference x1 -> TLS 1.3 with hybrid ML-KEM key exchange
- [P1] Ed25519 x2 -> ML-DSA-65 (hybrid Ed25519+ML-DSA during transition)
- [P1] JWT RS256/ES256 x2 -> Hybrid ML-DSA JWT (alg migration plan required)
- [P1] X.509 / ASN.1 x2 -> PQC / hybrid X.509 (ML-DSA certs)
- [P1] SHA-1/MD5 x1 -> SHA-256/SHA3-256 (hashes are Grover-weakened, not Shor-broken)

## Mutation gate: PASSED (16/16 mutants killed, 100% required)

## Attestation bundle
Merkle root: `781b707c7804d6966ca050d5c5b6212e7e93faa0701922b9484e6527e6ff7a6c`  |  Verdict: **SHIP**  |  Signature: UNSIGNED in v0.1 - plug in pqc-sidecar ML-DSA-65 signer / AWS KMS ML_DSA_65 key here
