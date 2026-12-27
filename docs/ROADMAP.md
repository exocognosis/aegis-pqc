# Roadmap

Aegis-PQC is v1.0. This is the public plan, roughly in order.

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
- [x] Rust secp256k1 key exchange (ECDH) to an ML-KEM-768 hybrid, across the crates of a workspace (`pilot-v7`)
- [ ] Go, Rust and TypeScript RSA and ECDSA
- [ ] RSA encryption and other ECDH to ML-KEM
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
- [x] FIPS-capable backend option (`--crypto-backend`: Go standard library, pyca/cryptography, aws-lc-rs)
- [ ] independent cryptographic review

## Release engineering
- [ ] PyPI package and signed releases (Sigstore)
- [ ] SBOM for Aegis itself, reproducible container builds

## Open questions

### Cryptographic mode equivalence (definition adopted)
On constrained links a drop-in swap of each per-packet signature for a hybrid ML-DSA-65 signature
(3,373 bytes) breaks determinism. [`bench/pqc-netgate`](../bench/pqc-netgate) measures this from a pcap:
3 to 8 IP fragments per message, lost messages and queueing latency. The fix that ships is
architectural: a one-time hybrid X25519 + ML-KEM-768 handshake, signed once, then a 16-byte HMAC on
each message. It passes the determinism gate, but it is a different security contract, so Aegis now
states what "equivalent" means instead of inferring it from passing tests.

**Definition.** A new mode is equivalent to the mode it replaces, for one deployment, when every property
on the four axes below is either preserved, shown by the evidence named for it, or changed by an explicit,
signed decision. Silence is not equivalence: a property with no evidence and no decision holds the migration.

| Axis | Equivalent when | Evidence today |
|---|---|---|
| **Mode semantics**: what a verifier may conclude | Authenticity and integrity are kept. Code that relied on byte-identical artifacts (equality, hash, map key, cache or dedupe on a deterministic Ed25519/ECDSA signature or a KEM ciphertext) is rewritten, or has a decision recorded. Key exchange stays ephemeral and transcript-bound. | Layer 2 taint sinks; Layer 1 `HOLD - signing mode` and `HOLD - key exchange shape`, with decisions in `.aegis/mode-equivalence.json`; Layer 5 `taint_sinks_clean` (signed) |
| **Framing and payload budget** | Every artifact fits its carrier at its new size: one datagram per message under the path MTU (1472 B at MTU 1500), cookie 4096, header 8192, token 8192, and fixed-width fields and columns. | Layer 2 size sinks; Layer 5 `transport_boundary_check` (signed, caps from the pristine tree); netgate `MTU_FRAGMENTATION` from the pcap |
| **Lifecycle roles**: which operation authenticates what, and when | Replacing per-packet signatures with a signed session bootstrap plus a per-message symmetric MAC is equivalent only if four things hold. (1) The bootstrap is signed by the same identity keys that signed each packet before. (2) Every message is still authenticated, with a sequence number and a replay window. (3) The rekey interval is stated, and each rekey uses a fresh ML-KEM encapsulation. (4) Frames still in flight under the previous key are accepted, and nothing older. | Netgate `state` (auth failures, replays rejected, order preserved) and `unamortized.rekeys`; Layer 1 key-exchange shape |
| **Observable behavior under physical constraints** | Under the deployment's link profile (MTU, bandwidth, loss, latency, jitter, reordering), the new mode meets the same policy the old mode is held to: delivery ratio, p99 latency, jitter and frames per message, and authenticated in-order state. This covers the steady state and the un-amortized cases: a cold-start burst and frequent rekeys. | Netgate `determinism-verdict.json` per profile, with fixed thresholds in `profiles/links.json` and the `ashland-n500` steady-state baseline; un-amortized runs in [`results/ashland-unamortized`](../bench/pqc-netgate/results/ashland-unamortized/README.md) |

Layers 1 ([#112](https://github.com/exocognosis/aegis-pqc/pull/112)) and 2 are on `main`; Layer 5 is in
[#113](https://github.com/exocognosis/aegis-pqc/pull/113).

The thresholds are part of the definition. They are never tuned to turn a HOLD into a SHIP. A mode that
needs a looser budget is a different deployment decision, not an equivalent one. What the definition
already rules on:
- **Equality on hedged artifacts** (ML-DSA is hedged; ML-KEM encapsulation is randomized): never
  equivalent until it is rewritten or decided. Layers 1 and 2 HOLD on it.
- **Per-packet hybrid signatures on a sub-MTU link:** not equivalent (fragmentation). This is physics,
  not something to tune.
- **KEM bootstrap plus MAC on unicast:** equivalent on semantics and framing. On lifecycle, it is
  equivalent only with a stated rekey interval. On behavior, it is equivalent in the steady state, and on
  satcom with asynchronous rekeys. It is not equivalent on a 64 kbit LPWAN in short cold-start bursts, or with
  in-band rekeys every 25 messages on LPWAN or a 10 Mbit substation link. There, the ~4.6 KB signed hello
  blocks the datagrams queued behind it (physics, not tuning). The rekey interval in an equivalence claim
  must be one the link can carry.
- **Layer 5 caps and the netgate MTU must agree.** Aegis's default datagram cap (1472) assumes MTU 1500.
  `python -m pqc_netgate.caps --profile <link>` writes `.aegis/transport-caps.json` for the profile's MTU,
  so the signed `transport_boundary_check` and the netgate verdict judge a datagram by the same limit.

**Still open:**
- **Non-repudiation:** a pairwise MAC cannot replace a signature that third parties verify. This is
  never equivalent, so it needs a decision or kept signatures.
- **One-to-many traffic** such as IEC 61850 GOOSE: every key holder can forge. This needs per-receiver
  keys, TESLA-style delayed disclosure, or kept signatures.
- **Compromise recovery** across rekeys: neither stated nor attested.
- **Binding the netgate verdict into the bundle:** today `determinism-verdict.json` is a separate
  artifact. The next step is a signed leaf beside the Layer 5 gates, so one verifier checks all four
  axes.
- **Stateful differential or shadow-replay evidence** (old and new mode over the same recorded traffic):
  not built. Layer 5's `state_equivalence_fuzz_runs` re-runs the project's own tests under varied
  entropy; it is not a differential harness.

Ideas and priorities are open for discussion in
[GitHub Discussions](https://github.com/exocognosis/aegis-pqc/discussions).
