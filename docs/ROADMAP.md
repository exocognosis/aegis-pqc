# Roadmap

Aegis-PQC is alpha. This is the public plan, roughly in order.

## Now: trust model (v0.9) ✅
Whole-bundle signatures, pinned verifiers, RFC 6962 Merkle trees, bound
re-anchors, explicit key management, CI and packaging.

## Next: a scanner you can trust
- [x] stable finding IDs, evidence and confidence on every finding; confirmed vs. needs-review
- [x] context flags that keep findings out of remediation: tests, comments, string literals, wire identifiers, already-hybrid code
- [x] call context on confirmed findings, feeding blast radius
- [x] SARIF 2.1.0 output for GitHub code scanning
- [x] versioned, expiring suppressions and baselines
- [x] published precision/recall on a labelled corpus, checked in CI ([measurements](MEASUREMENTS.md))
- [x] binding-aware detection (tree-sitter) for Go, Rust, Java and JS/TS, plus Python via `ast`; held-out corpus for independent numbers
- [x] the same for C/C++ (OpenSSL, libsodium) and C# (.NET), and additional findings on lines that carry two rules
- [ ] held-out coverage for C, C++ and C#
- [x] dependency manifests, TLS configuration and PEM objects

## Then: general remediation
- [x] bring-your-own-model inference port (Anthropic API, Bedrock, Vertex, Foundry, OpenAI-compatible)
- [x] patches generated from detected call sites, not fixed templates
- [x] mutants generated per patch from the diff (Python AST; Go and Rust via tree-sitter)
- [x] sandboxed test execution (no network, resource limits), with a separate dependency-resolve phase
- [x] eligibility gate and versioned pilot scope, signed into every bundle (format 1.2; current format 1.3 adds the signed rollout record)
- [x] model qualification suite with scored fixtures (`aegis qualify`)
- [ ] first published qualification report on a frontier model
- [x] wire-compatibility: staged rollout with dual-accept windows (`AEGIS_PQC_SIGNATURE_MODE`, bundle format 1.3)
- [x] wire-compatibility: cross-service rollout sequencing (`aegis fleet`, [FLEET.md](FLEET.md))
- [ ] wire-compatibility: protocol negotiation
- [x] Python RSA and ECDSA signatures (pyca/cryptography) to ML-DSA-65 hybrids, staged rollout (`pilot-v6`); RSA encryption, ECDH and standard formats HOLD
- [ ] Go, Rust and TypeScript RSA and ECDSA
- [ ] RSA encryption and ECDH to ML-KEM
- [ ] live run on a real repository (needs a spend approval)
- [ ] qualification-v3 (fixtures for the v6 policies)

## Open attestation standard
- [x] subject binding: repository, base and head trees and commit, migration policy (format 1.1)
- [x] verifier policy flags: minimum mutation score, minimum judged mutants, maximum equivalents, base commit
- [x] known-good and known-bad example bundles for verifier implementers
- [x] Rust verifier ([aegis-attest](https://github.com/exocognosis/aegis-attest)) for formats 1.3 and 1.4 (aegis-attest#3, merged)
- [ ] branch-protection GitHub Action for the verifier
- [ ] verifier policy: require zero remaining classical primitives (needs a signed post-patch inventory)
- [ ] richer evidence leaves: before/after CBOM diff, fuzz corpus hash and divergence count, cross-language verifier run

## Crypto assurance
- [x] DSSE / in-toto attestation envelope (`aegis export-dsse`)
- [x] TNFL re-anchor of customer artifacts under FIPS 204 + FIPS 205 (anchor format 3)
- [ ] RFC 3161 or transparency-log timestamps for re-anchors
- [ ] IETF composite-signature and hybrid-KEM drafts as they stabilize
- [ ] validated-module backend option (AWS-LC / OpenSSL 3.5 FIPS provider)
- [ ] independent cryptographic review

## Release engineering
- [ ] PyPI package and signed releases (Sigstore)
- [ ] SBOM for Aegis itself, reproducible container builds

Ideas and priorities are open for discussion in
[GitHub Discussions](https://github.com/exocognosis/aegis-pqc/discussions).
