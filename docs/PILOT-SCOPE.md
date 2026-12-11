# Pilot scope: what Aegis will and will not migrate

<!-- Generated from aegis/scope/pilot-v4.json by `python -m aegis.scope`. Do not edit by hand. -->

**Aegis-PQC design-partner pilot scope, version 4 (4-week pilot)**  
Scope `aegis-pilot` version `4`, scope hash (SHA3-256) `c078c8fa842a01b16129036b6a14551db92cba39dffe8dbbb332b8dac5b888a1`.

Aegis migrates only the exact code patterns listed here, only when every finding in a work item carries the listed evidence, and only through the full gate (existing tests, differential tests, 100% kill of patch-derived mutants, signed bundle). Everything else is inventoried and reported, never patched.

## Supported migrations and exact patterns

| Policy (hash) | Language | Pattern | Matches (regex on the finding's code text) | Allowed new dependencies |
|---|---|---|---|---|
| ED25519 -> HYBRID-ED25519-MLDSA65 (`be45f4554b5b9a67`) | Python | `PY-ED25519-001`: pyca/cryptography Ed25519: import of the ed25519 module or use of Ed25519PrivateKey / Ed25519PublicKey | `\bcryptography\.hazmat\.primitives\.asymmetric(?:\.ed25519\b\|\s+import\s+.*\bed25519\b)\|\b(?:ed25519\.)?Ed25519(?:PrivateKey\|PublicKey)\b` | `pqcrypto`, `cryptography` |
| ED25519 -> HYBRID-ED25519-MLDSA65 (`3d16a27522970333`) | Rust | `RS-ED25519-001`: ed25519-dalek crate use | `\bed25519_dalek\b` | `ml-dsa`, `ml-kem`, `sha2`, `sha3`, `aws-lc-rs` |

## Eligibility evidence

A work item reaches a model only if it passes all of these. Otherwise the item is `HOLD` with the reason, and no model is called.

- **ED25519 -> HYBRID-ED25519-MLDSA65**: every finding has rule `ED25519`, a language in Python, Rust and none of `test`, `comment`, `unlexed`, `already_hybrid`, `wire_identifier`; every non-companion finding has evidence `code`; at least one finding is an **anchor**: evidence `code` (at least one match lies in code, not in a comment, docstring or string literal), `import_resolved` (the file imports a module bound to this rule (aegis/rules.py RULE_IMPORTS)), confidence at least 0.8 (see docs/SCANNER-EVIDENCE.md) and matched code matching one of the patterns above.
- Companion findings (code with no matching pattern, or string literals flagged `string_literal`): allowed; they are migrated with the anchor and recorded with role `companion`. A string literal flagged `wire_identifier` is never a companion: the item is `HOLD` (precondition).
- Scope-wide evidence: `code`. At most 8 files per work item.
- Never targeted (inventoried only): `vendor/*`, `*/vendor/*`, `third_party/*`, `*/third_party/*`, `_vendor/*`, `*/_vendor/*`, `node_modules/*`, `*/node_modules/*`, `*_pb2.py`, `*_pb2_grpc.py`, `*/generated/*`, `generated/*`, `*/migrations/*`, `migrations/*`, `setup.py`, `conftest.py`, `*/conftest.py`.
- Findings flagged `test` (file is a test file), `comment` (every match lies in a comment or docstring: a mention, not a usage), `already_hybrid` (an Ed25519/X25519 finding whose enclosing function or, failing that, file also uses ML-KEM/ML-DSA (or names a hybrid construction such as mlkem768x25519): already hybrid) are listed in the run record as unplanned, with the reason.
- Each finding has a stable ID: SHA3-256 over (rule, path, enclosing symbol, normalised code text, ordinal). It survives line shifts and changes when the symbol or the code changes.
- A patch may not change or remove any other code finding (same stable ID before and after), even in the same directory; such a patch is rejected and retried.
- `--scope-override REASON` lets an out-of-scope item proceed (never a failed precondition). The reason is signed into the bundle, and the verifier rejects overridden bundles unless `--allow-scope-override`.

## Verification steps

1. Run `aegis remediate <repo> --out <dir>` with the partner's model: the run record lists every finding by stable ID, the scope hash, and per item either a HOLD reason or a signed SHIP bundle.
2. For each SHIP item, verify the run record shipped in the PR (`.aegis/attestations/<work_item>.json`) with `python3 tools/aegis-verify.py bundle <record> --trust <signer fingerprint> --require-scope <scope hash printed in this document>`: signature, signer pin, inventory/plan hashes, Merkle root, policy hash and scope hash must all match, the bundle must be format 1.2 under exactly this scope (`aegis-pilot@2`), and the scope must not be overridden.
3. Re-run the repository's own test suite on the PR branch; a human reviews and opens every PR.

## Out of scope for this pilot

- Any language other than Python and Rust, including Go Ed25519: not in this pilot version. Rust is in scope for ed25519-dalek (RS-ED25519-001) only, as a cutover; its tests run offline against crates vendored from crates.io (no git or alternate-registry dependencies).
- X25519 -> X25519+ML-KEM-768 key agreement: not in this pilot version.
- RSA, ECDSA, DSA/DH, JWT RS256/ES256, TLS configuration, X.509 certificates, SHA-1/MD5 and AES-ECB: inventoried and ranked only.
- Ed25519 used through any library or wrapper other than pyca/cryptography (PyNaCl, ed25519 package, home-grown wrappers): the item HOLDs on an unrecognised construct.
- A work item with no anchor (only string literals or code that matches no pattern), with a string literal that is a protocol or algorithm identifier (`wire_identifier`: SSH key types and KEX names, JOSE crv/alg values), or with a file that cannot be parsed: the item HOLDs before any model call.
- Test files, vendored (including `_vendor/`), generated and migration code, and code that is already hybrid (`already_hybrid`): inventoried, never targeted.
- Protocol or wire-format negotiation, key rotation and data re-encryption across deployed systems.
- Deploying, merging or opening PRs without human review.
