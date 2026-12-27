# Pilot scope: what Aegis will and will not migrate

<!-- Generated from aegis/scope/pilot-v7.json by `python -m aegis.scope`. Do not edit by hand. -->

**Aegis-PQC design-partner pilot scope, version 7 (4-week pilot)**  
Scope `aegis-pilot` version `7`, scope hash (SHA3-256) `4d0a4b7bf9f50c375143d525acaed47e3659bf2a8c2002916a26ae2618c370a5`.

Aegis migrates only the exact code patterns listed here, only when every finding in a work item carries the listed evidence, and only through the full gate (existing tests, differential tests, 100% kill of patch-derived mutants, signed bundle). Everything else is inventoried and reported, never patched.

## Supported migrations and exact patterns

| Policy (hash) | Language | Pattern | Matches (regex on the finding's code text) | Allowed new dependencies |
|---|---|---|---|---|
| ED25519 -> HYBRID-ED25519-MLDSA65 (`5a884fb98a9251c2`) | Python | `PY-ED25519-001`: pyca/cryptography Ed25519: import of the ed25519 module or use of Ed25519PrivateKey / Ed25519PublicKey | `\bcryptography\.hazmat\.primitives\.asymmetric(?:\.ed25519\b\|\s+import\s+.*\bed25519\b)\|\b(?:ed25519\.)?Ed25519(?:PrivateKey\|PublicKey)\b` | `pqcrypto`, `cryptography` |
| ED25519 -> HYBRID-ED25519-MLDSA65 (`d15251dc1aec1217`) | Go | `GO-ED25519-001`: Go standard library crypto/ed25519 import or ed25519.* API | `\"crypto/ed25519\"\|\bed25519\.(?:Sign\|Verify\|GenerateKey\|NewKeyFromSeed\|PrivateKey\|PublicKey\|SeedSize\|SignatureSize\|PublicKeySize\|PrivateKeySize)\b` | `github.com/cloudflare/circl` |
| ED25519 -> HYBRID-ED25519-MLDSA65 (`29bedb6503729088`) | Rust | `RS-ED25519-001`: ed25519-dalek crate use | `\bed25519_dalek\b` | `ml-dsa`, `ml-kem`, `sha2`, `sha3`, `aws-lc-rs` |
| RSA -> HYBRID-RSA-MLDSA65 (`d826ee78492e1e2d`) | Python | `PY-RSA-SIG-001`: pyca/cryptography RSA signatures: import of the rsa or padding module, use of RSAPrivateKey / RSAPublicKey, or padding.PSS / padding.PKCS1v15 | `\bcryptography\.hazmat\.primitives\.asymmetric(?:\.(?:rsa\|padding)\b\|\s+import\s+.*\b(?:rsa\|padding)\b)\|\b(?:rsa\.)?RSA(?:PrivateKey\|PublicKey)\b\|\bpadding\.(?:PSS\|PKCS1v15)\b` | `pqcrypto`, `cryptography` |
| ECDSA -> HYBRID-ECDSA-MLDSA65 (`0efa293be6ecb340`) | Python | `PY-ECDSA-001`: pyca/cryptography ECDSA: import of the ec module, ec.ECDSA(...), or use of EllipticCurvePrivateKey / EllipticCurvePublicKey | `\bcryptography\.hazmat\.primitives\.asymmetric(?:\.ec\b\|\s+import\s+.*\bec\b)\|\bec\.ECDSA\(\|\b(?:ec\.)?EllipticCurve(?:PrivateKey\|PublicKey)\b` | `pqcrypto`, `cryptography` |
| X25519 -> HYBRID-X25519-MLKEM768 (`27a7358d528d401c`) | Python | `PY-X25519-001`: pyca/cryptography X25519: import of the x25519 module or use of X25519PrivateKey / X25519PublicKey | `\bcryptography\.hazmat\.primitives\.asymmetric(?:\.x25519\b\|\s+import\s+.*\bx25519\b)\|\b(?:x25519\.)?X25519(?:PrivateKey\|PublicKey)\b` | `pqcrypto`, `cryptography` |
| ECDH-SECP256K1 -> HYBRID-SECP256K1-MLKEM768 (Rust) (`de6cf0ebb7a88b3e`) | Rust | `RS-ECDH-SECP256K1-001`: secp256k1 crate ECDH: import of ecdh / SharedSecret, or SharedSecret::new(...) | `\bsecp256k1::(?:\{.*)?\becdh\b\|\bSharedSecret::new\s*\(` | `ml-dsa`, `ml-kem`, `sha2`, `sha3`, `aws-lc-rs` |

## Eligibility evidence

A work item reaches a model only if it passes all of these. Otherwise the item is `HOLD` with the reason, and no model is called.

- **ED25519 -> HYBRID-ED25519-MLDSA65**: every finding has rule `ED25519`, a language in Go, Python, Rust and none of `test`, `comment`, `unlexed`, `already_hybrid`, `wire_identifier`; every non-companion finding has evidence `code`; at least one finding is an **anchor**: evidence `code` (at least one match lies in code, not in a comment, docstring or string literal), `import_resolved` (the file imports a module bound to this rule (aegis/rules.py RULE_IMPORTS)), confidence at least 0.8 (see docs/SCANNER-EVIDENCE.md) and matched code matching one of the patterns above.
- **RSA -> HYBRID-RSA-MLDSA65**: every finding has rule `RSA_KEYGEN`, a language in Python and none of `test`, `comment`, `unlexed`, `already_hybrid`, `wire_identifier`, `non_signature`, `external_format`, `prehashed`, `curve_secp256k1`, `mixed_signature`, `non_pyca`; every non-companion finding has evidence `code`; at least one finding is an **anchor**: evidence `code` (at least one match lies in code, not in a comment, docstring or string literal), `import_resolved` (the file imports a module bound to this rule (aegis/rules.py RULE_IMPORTS)), confidence at least 0.8 (see docs/SCANNER-EVIDENCE.md) and matched code matching one of the patterns above.
- **ECDSA -> HYBRID-ECDSA-MLDSA65**: every finding has rule `ECDSA`, a language in Python and none of `test`, `comment`, `unlexed`, `already_hybrid`, `wire_identifier`, `non_signature`, `external_format`, `prehashed`, `curve_secp256k1`, `mixed_signature`, `non_pyca`; every non-companion finding has evidence `code`; at least one finding is an **anchor**: evidence `code` (at least one match lies in code, not in a comment, docstring or string literal), `import_resolved` (the file imports a module bound to this rule (aegis/rules.py RULE_IMPORTS)), confidence at least 0.8 (see docs/SCANNER-EVIDENCE.md) and matched code matching one of the patterns above.
- **X25519 -> HYBRID-X25519-MLKEM768**: every finding has rule `ECDH_X25519`, a language in Python and none of `test`, `comment`, `unlexed`, `already_hybrid`, `wire_identifier`; every non-companion finding has evidence `code`; at least one finding is an **anchor**: evidence `code` (at least one match lies in code, not in a comment, docstring or string literal), `import_resolved` (the file imports a module bound to this rule (aegis/rules.py RULE_IMPORTS)), confidence at least 0.8 (see docs/SCANNER-EVIDENCE.md) and matched code matching one of the patterns above.
- **ECDH-SECP256K1 -> HYBRID-SECP256K1-MLKEM768 (Rust)**: every finding has rule `ECDSA`, a language in Rust and none of `test`, `comment`, `unlexed`, `already_hybrid`, `wire_identifier`, `external_peer`; every non-companion finding has evidence `code`; at least one finding is an **anchor**: evidence `code` (at least one match lies in code, not in a comment, docstring or string literal), `import_resolved` (the file imports a module bound to this rule (aegis/rules.py RULE_IMPORTS)), confidence at least 0.8 (see docs/SCANNER-EVIDENCE.md) and matched code matching one of the patterns above.
- Companion findings (code with no matching pattern, or string literals flagged `string_literal`): allowed; they are migrated with the anchor and recorded with role `companion`. A string literal flagged `wire_identifier` is never a companion: the item is `HOLD` (precondition).
- Scope-wide evidence: `code`. At most 8 files per work item.
- Never targeted (inventoried only): `vendor/*`, `*/vendor/*`, `third_party/*`, `*/third_party/*`, `_vendor/*`, `*/_vendor/*`, `node_modules/*`, `*/node_modules/*`, `*_pb2.py`, `*_pb2_grpc.py`, `*/generated/*`, `generated/*`, `*/migrations/*`, `migrations/*`, `setup.py`, `conftest.py`, `*/conftest.py`.
- Findings flagged `test` (file is a test file), `comment` (every match lies in a comment or docstring: a mention, not a usage), `already_hybrid` (an Ed25519/X25519 finding whose enclosing function or, failing that, file also uses ML-KEM/ML-DSA (or names a hybrid construction such as mlkem768x25519), or a rustls dependency with prefer-post-quantum enabled: already hybrid) are listed in the run record as unplanned, with the reason.
- Each finding has a stable ID: SHA3-256 over (rule, path, enclosing symbol, normalised code text, ordinal). It survives line shifts and changes when the symbol or the code changes.
- A patch may not change or remove any other code finding (same stable ID before and after), even in the same directory; such a patch is rejected and retried.
- `--scope-override REASON` lets an out-of-scope item proceed (never a failed precondition). The reason is signed into the bundle, and the verifier rejects overridden bundles unless `--allow-scope-override`.

## Verification steps

1. Run `aegis remediate <repo> --out <dir>` with the partner's model: the run record lists every finding by stable ID, the scope hash, and per item either a HOLD reason or a signed SHIP bundle.
2. For each SHIP item, verify the run record shipped in the PR (`.aegis/attestations/<work_item>.json`) with `python3 tools/aegis-verify.py bundle <record> --trust <signer fingerprint> --require-scope <scope hash printed in this document>`: signature, signer pin, inventory/plan hashes, Merkle root, policy hash and scope hash must all match, the bundle must be format 1.3 or later under exactly this scope (`aegis-pilot@7`), and the scope must not be overridden.
3. Re-run the repository's own test suite on the PR branch; a human reviews and opens every PR.

## Out of scope for this pilot

- Any language other than Python, Rust and Go. Rust is in scope for ed25519-dalek (RS-ED25519-001) and Go for crypto/ed25519 (GO-ED25519-001), both as a cutover; their tests run offline against crates vendored from crates.io or a read-only Go module cache filled from proxy.golang.org (no git, alternate-registry or local-path dependencies, no Go workspaces or committed vendor/ directories).
- X25519 key agreement is in scope for Python pyca/cryptography only (PY-X25519-001, cutover to X25519+ML-KEM-768); Go and Rust X25519 are not in this pilot version. The wire-contract and unscanned-site checks recognise signatures only: for key agreement and for Go they are recorded as not implemented, and the full gate (existing tests, differential tests, 100% mutant kill) is the protection.
- Python RSA and ECDSA signatures are in scope for pyca/cryptography only (PY-RSA-SIG-001, PY-ECDSA-001), staged rollout.
- DSA/DH, TLS configuration, X.509 certificates, SHA-1/MD5 and AES-ECB: inventoried and ranked only.
- RSA encryption (OAEP, PKCS#1 v1.5 encryption) and Python ECDH key agreement on the NIST and secp256k1 curves: not migrated; they map to ML-KEM, not ML-DSA, and the item HOLDs as `non_signature`.
- Rust ECDH is in scope for the secp256k1 crate only (RS-ECDH-SECP256K1-001, cutover: both sides must be deployed together). The patch may change up to 16 .rs files of the item's Cargo workspace. An exchange reached only through public functions that nothing in the repository calls HOLDs as `external_peer`, because its other side is someone else's software. k256, p256 and x25519-dalek key exchange are not in this pilot version.
- Signatures in a standard format that software outside the repository checks (JWT RS256/ES256/PS256, X.509, TLS, SSH, PGP, CMS): the item HOLDs as `external_format`.
- Prehashed signing (`utils.Prehashed`): the item HOLDs as `prehashed`, because ML-DSA signs the message, not a digest.
- Python ECDSA on the secp256k1 curve: the item HOLDs as `curve_secp256k1`.
- A Python file that signs with RSA or ECDSA and also with another signature scheme (Ed25519, RSA, ECDSA, DSA): the RSA/ECDSA item HOLDs as `mixed_signature`.
- Go, Rust and TypeScript RSA and ECDSA signatures are not in this pilot version.
- Ed25519 used through any library or wrapper other than pyca/cryptography (PyNaCl, ed25519 package, home-grown wrappers): the item HOLDs on an unrecognised construct.
- A work item with no anchor (only string literals or code that matches no pattern), with a string literal that is a protocol or algorithm identifier (`wire_identifier`: SSH key types and KEX names, JOSE crv/alg values), or with a file that cannot be parsed: the item HOLDs before any model call.
- Test files, vendored (including `_vendor/`), generated and migration code, and code that is already hybrid (`already_hybrid`): inventoried, never targeted.
- Protocol or wire-format negotiation, key rotation and data re-encryption across deployed systems.
- Deploying, merging or opening PRs without human review.
