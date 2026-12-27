# Rust secp256k1 key exchange to hybrid ML-KEM-768: design

Status: direction and behaviour approved by the user, 2026-12-26. Points marked *(builder's call)* were decided while
building.

## Why

Real Rust code uses the secp256k1 curve for key exchange (ECDH), and the scanner's rule for that curve is called `ECDSA`.
Such items HOLD today as "language Rust not supported" by a signature policy, which is the wrong reason: a signature fix
would not help. Recorded key-exchange traffic can be decrypted later, so these are the urgent sites.

## Goals

- A policy for Rust code that computes ECDH with the `secp256k1` crate: keep the exchange, add ML-KEM-768 beside it, derive
  one key from both.
- The recipient's ML-KEM key and the ciphertext travel, and are signed, hashed or attested, together with the EC keys.
- One work item can cross crates of the same Cargo workspace, because the public keys usually do.
- HOLD before any model call when the other side of the exchange is outside the repository.
- Reports call these sites key exchange, not ECDSA.
- The usual gates are unchanged: existing tests, 100% of mutants killed, signed bundle.

## Non-goals

- Rust ECDSA signatures. They keep their HOLD.
- `k256`, `p256` and other ECDH crates; Go or TypeScript ECDH on these curves; staged rollout (both sides upgrade together).

## Approaches

1. **New model-written policy with a workspace reach (chosen).** Uses the existing gate. Cost: the patch may touch more
   files, so more of them need protecting.
2. **Fixed template without a model, like `tls-hybrid`.** More predictable, but every handshake carries its keys
   differently, so almost every repository would HOLD.
3. **Rust ECDSA + ML-DSA.** What was first asked for. It fixes none of the Rust items held so far.

## Design

- **Routing.** The policy `ECDH-SECP256K1 -> HYBRID-SECP256K1-MLKEM768 (Rust)` accepts rule `ECDSA` only with
  `usage: key-agreement`. Pattern `RS-ECDH-SECP256K1-001`: `ecdh::SharedSecret` imported from `secp256k1`, or
  `SharedSecret::new(`. Rule ids and finding ids do not change.
- **Grouping.** Items form around files with an anchor. In a repository that has one, key-agreement findings in files that
  compute no exchange (key types, message fields) are listed as unplanned with that reason, not held as separate items.
- **Reach.** The patch may change `.rs` files anywhere in the enclosing Cargo workspace, at most 16 files *(builder's
  call)*. Reach and limit are part of the signed policy definition.
- **Protection.** Every classical finding outside the item must survive, as today. The classical half stays, so a correct
  patch only adds. Because Rust unit tests live inside source files that the patch may edit, every existing `#[test]` and
  every assertion in it must also survive *(builder's call)*. One change is allowed inside an assertion: a call or struct
  gains a plain argument or field named after the ML-KEM value it carries, because signatures grow.
- **Additive rule** *(builder's call)*. The EC fields and any digest function with pinned output stay as they are. The patch
  adds ML-KEM fields and new functions with their own label beside them, and moves the callers. The names `ml_kem_pk`,
  `ml_kem_ct` and `ml_kem_ss` are prescribed, because the checks and mutants find the values by name.
- **Checks on the patched tree** (`aegis/remediate/kex_patch.py`), before any test runs. The patch is refused when a test or
  assertion is lost, when code in use hashes or signs an ephemeral EC key without an ML-KEM value, when code in use still
  derives a key from secp256k1 alone, when no hash or KDF takes the ML-KEM secret, or when code in use passes an empty or
  unrelated value where an ML-KEM value belongs.
- **Own prompt.** The general prompt forbids per-call PQC keys and sibling fields, which this policy needs.
- **Mutants.** Dropping a fixed label, or a public ML-KEM value hashed next to the ML-KEM secret, changes nothing a test can
  see from outside, so those are not generated. Dropping the secret, or a value from an attested binding, is.
- **`external_peer`.** Set when an exchange is reachable only through public functions that no non-test code in the
  repository calls. The other side is then someone else's software: the item HOLDs. Matching is by function name, so a
  common name can hide an external peer; the model's own refusal and the human review remain.
- **Combiner.** SHA3-256(ML-KEM secret || EC secret || ephemeral EC key || recipient EC key || label), the order the Python
  and Go templates use. A project that already has a KDF may use its own hash instead of SHA3-256. The ML-KEM ciphertext is not hashed again: ML-KEM binds it, and hashing it would hide a mutant that
  drops the ML-KEM secret.
- **Scope.** `pilot-v7` = v6 plus this policy, and becomes the default. v1 to v6 stay loadable with unchanged hashes.

## Anti-goals

- Changing an exchange whose other side is a wallet, a client or a chain.
- Weakening an existing test to make a patch pass.
- Moving the hash of any existing policy or scope file.

## Known limits

- Functions are matched by name, not by type.
- The rule for hashed or signed keys looks at each function that feeds them to a hash; it does not follow data through
  arbitrary helpers. Mutants and human review cover the rest.
- A `let mut` ML-KEM buffer that is never filled is not noticed by the checks; the tests must catch it.
- Cutover only: upgraded nodes refuse nodes that are not upgraded.
- `ml-kem` can be added to a workspace member only with per-crate dependency support in `aegis/deps.py`, which is separate
  work.
