# Python RSA and ECDSA signatures, staged: design

Status: draft for approval, 2026-12-11. Builds on pilot-v5 (`feat/pilot-v5`, PR #86) and the staged rollout
(`2026-12-04-wire-compat-rollout-design.md`).

## Why

Aegis is meant to run a PQC migration end to end with no human in the loop. Today it migrates Ed25519 (Python, Go,
Rust) and Python X25519. RSA and ECDSA are by far the most common classical signatures in real code, and pilot-v5
lists them as "inventoried and ranked only". So the engine finds the most common problem and cannot fix it.

The 2026-12-11 jwt-go run showed what goes wrong when a signature is swapped in one step: the repository's existing
tests check the classical signature format, so the hybrid fails them and the item HOLDs. The staged rollout already
answers this for Python Ed25519. In its default mode (`accept-both`) the code still produces the old signature, and
verifiers accept old or hybrid. Existing tests keep passing, and the operator switches modes later. This design
gives Python RSA and ECDSA signatures the same rollout.

## Goals

- Two new policies, Python only, pyca/cryptography only, rollout `staged`:
  - `RSA -> HYBRID-RSA-MLDSA65` (rule `RSA_KEYGEN`): RSA-PSS and RSA PKCS#1 v1.5 signing and verification;
  - `ECDSA -> HYBRID-ECDSA-MLDSA65` (rule `ECDSA`): ECDSA on P-256, P-384 and P-521.
- The hybrid is the classical signature plus ML-DSA-65 (FIPS 204). Both must verify in `hybrid-only`.
- Items that are not plain in-repo signatures HOLD before any model call, with a reason a human can act on.
- Same guarantees as every other policy: guarded applier, network-isolated sandbox, existing tests unchanged, 100%
  mutant kill, signed bundle with the rollout record (format 1.3 or later).
- Scope `pilot-v6` becomes the default; v1 to v5 stay loadable and their hashes stay frozen.

## Non-goals (this design)

- Go, Rust or TypeScript RSA/ECDSA. (Next slice, once this one has a live SHIP.)
- RSA encryption (OAEP, PKCS#1 v1.5 encryption) and ECDH key agreement. These map to ML-KEM, not ML-DSA.
- Splitting the scanner rules `RSA_KEYGEN` and `ECDSA`. Their ids, the CBOM and SARIF output keep their meaning.
- JWT (RS256/ES256/PS256), X.509 certificates, TLS, SSH, PGP, CMS, or any other format whose signature is checked
  by software outside the repository. They HOLD (section 3).
- Prehashed signing (`utils.Prehashed`). It HOLDs: ML-DSA signs the message, not a digest.
- A new qualification scope or re-qualifying models. Follow-up.
- A live API run. It needs a separate spend approval after this lands.

## Anti-goals (a failure even if it works)

- A patch that changes what an existing caller sees in the default mode. In `accept-both` the bytes a signer
  returns must be exactly the classical signature they were before.
- Treating an encryption or key-agreement site as a signature site, or migrating code whose signature leaves the
  repository in a standard format.
- Any change to Ed25519 behaviour or wire format, or to a frozen scope hash.
- Weakening the guarded applier, the sandbox, the test-file rules or the mutation gate.

## Approaches considered

1. **Staged, helper version 2 (chosen).** Extend the vendored rollout helper to accept classical signatures whose
   length varies, and to look up peer keys by a fingerprint. Most real RSA/ECDSA items can reach SHIP because
   the default mode keeps the classical bytes. Cost: helper v2 and its tests, per-policy rollout text.
2. **Cutover only, like Go and Rust.** Less to build, but every item whose tests check the signature format, or
   whose signatures are verified elsewhere, HOLDs. The jwt-go run suggests that is most of them.
3. **Split the scanner rules first** (`RSA_SIGN`, `RSA_ENC`, `ECDSA_SIGN`, `ECDH`). Cleaner inventory, but it
   changes rule ids that flow into CBOM, SARIF, fleet claims and published evidence. Rejected; the same separation
   is done at item level with a flag (section 2).

The user picked approach 1 on 2026-12-11.

## Design

### 1. Policies and patterns (`aegis/remediate/workitems.py`)

Two `Policy` entries, Python only, each with one pattern and one reference example:

| Policy | Rule | Pattern | Matches (any of) |
|---|---|---|---|
| `RSA -> HYBRID-RSA-MLDSA65` | `RSA_KEYGEN` | `PY-RSA-SIG-001` | import of `cryptography.hazmat.primitives.asymmetric.rsa`/`padding`; `RSAPrivateKey`, `RSAPublicKey`; `padding.PSS`, `padding.PKCS1v15` |
| `ECDSA -> HYBRID-ECDSA-MLDSA65` | `ECDSA` | `PY-ECDSA-001` | import of `cryptography.hazmat.primitives.asymmetric.ec`; `ec.ECDSA(`; `EllipticCurvePrivateKey`, `EllipticCurvePublicKey` |

Task text (the `task` field, hashed into the policy definition) for each says: sign with both the classical key and
ML-DSA-65 through the rollout helper, keep the classical padding, hash and curve exactly as they were, preserve the
public API, and persist the ML-DSA-65 key the same way the classical key is persisted.

Reference examples: `example/hybrid_rsa_signer.py` and `example/hybrid_ecdsa_signer.py`, written in the staged shape
(classical sign/verify and ML-DSA-65 sign/verify passed as callables to the helper). The Ed25519 example is the model.

Both policies add the flags from section 2 to their `forbidden_flags`. The Ed25519 and X25519 policies are unchanged
(their policy hashes must not move).

### 2. Detection and item-level flags (`aegis/ts_detect.py`, `aegis/findings.py`)

The Python pass in `aegis/ts_detect.py` (`PY_PREFIX`, `_scan_python`) already emits `RSA_KEYGEN` and `ECDSA`
findings for `padding.PSS/PKCS1v15/OAEP(...)`, `ec.ECDSA(...)`, curve calls and the rsa/padding/ec imports, plus
`X509` and `JWT_CLASSICAL` findings. Detection changes go there, not into `aegis/ast_scan.py` (builder's call
whether anything in `ast_scan.py` needs to follow). Flags are computed in `findings.annotate`, which rebuilds
`context_flags` from scratch, so that they land on whichever finding survives deduplication (regex, `ts_detect` or
AST). `external_format` is file-wide and reaches every finding in the file. New findings use `_id_late` so existing
stable ids do not shift. *(Corrected after the builder check: an earlier draft said this code produced no finding.)*

- **Signature sites.** A call `X.sign(a, P, H)` or `X.verify(s, a, P, H)` whose padding argument is
  `padding.PSS(...)` or `padding.PKCS1v15()` is a `RSA_KEYGEN` finding. A call `X.sign(a, ec.ECDSA(H))` or
  `X.verify(s, a, ec.ECDSA(H))` is an `ECDSA` finding. Key generation (`rsa.generate_private_key`,
  `ec.generate_private_key`) and key loading in the same function are findings of the same rule.
- **`non_signature` flag** on a finding of either rule that is: `X.encrypt(...)` or `X.decrypt(...)` with
  `padding.OAEP` or `padding.PKCS1v15`; `X.exchange(ec.ECDH(), ...)`; or `ec.derive_private_key` used only for
  exchange. The item HOLDs: "RSA encryption / ECDH is not in this policy".
- **`external_format` flag** on a finding in a file that imports any of: `jwt`, `jose`, `josepy`, `authlib`,
  `cryptography.x509`, `ssl`, `paramiko`, `asyncssh`, `OpenSSL`, `gnupg`, `pgpy`,
  `cryptography.hazmat.primitives.serialization.pkcs7`, or serialises a public key with `Encoding.OpenSSH`. The item
  HOLDs: "signature is part of a standard format verified outside this repository".
- **`prehashed` flag** on a signature finding whose algorithm argument is `utils.Prehashed(...)`. HOLD.
- **`curve_secp256k1`** on an ECDSA finding with `ec.SECP256K1()` (blockchain and wire protocols). HOLD.

A finding of either rule that is not one of the above and that a pattern does not match stays a companion, as
today. The existing regex rules stay; the new AST findings deduplicate against them by (file, line, rule).

### 3. Preconditions (deterministic, before any model call)

`aegis/remediate/eligibility.py` already HOLDs an item with a forbidden flag. Nothing new there beyond the flags.
Precondition HOLDs already map to escalation action `stop` in `aegis/holds.py` (a human decides; retrying cannot
help). There are no rule-first templates for these patterns (`aegis/remediate/rule_first.py`), so every eligible
item goes to the model.

### 4. Rollout helper version 2 (`aegis/data/aegis_pqc_rollout.py`)

Same file name, standard library only, `HELPER_VERSION = "2"`. It is a strict superset of version 1:

- Same `MODES`, `DEFAULT`, `SETTING`, `PEER_KEYS_SETTING`, `PREFIX` (`b"AEGIS-HYBRID-1"`) and layout
  `PREFIX + u16 len(classical) + classical + ml_sig`.
- `sign(mode, payload, sign_classical, sign_pqc)` unchanged.
- `verify(mode, payload, signature, verify_classical, verify_pqc, classical_len=64)`. The new keyword bounds the
  classical part of a hybrid blob: an `int` means exactly that length; a `(min, max)` tuple means a range. The
  default (64) is version 1's Ed25519 check, so existing Ed25519 call sites behave identically. For RSA the patch
  passes `(key.key_size + 7) // 8` (the modulus length in bytes, rounded up for moduli that are not a multiple
  of 8); for ECDSA `(8, 2 * ceil(curve.key_size / 8) + 9)` (DER bounds).
- `peer_pqc_key(classical_public_key: bytes)`: matches a file key equal to the hex of the bytes given (version 1),
  or to the hex SHA-256 of those bytes. For RSA and ECDSA the documented form is SHA-256 of the DER
  SubjectPublicKeyInfo; the patch passes the DER bytes.

All new staged runs install version 2, Ed25519 included, so two items in one directory never need different
helpers. Bundles made with version 1 keep verifying: the rollout record carries the helper's own version and hash.
The helper's own tests run every version-1 case unchanged against version 2, plus the new length and lookup cases.

### 5. What the patch does

As for Ed25519 staged (wire-compat design, section 3), with these differences:

- The classical callables keep the original padding, hash and curve objects. pyca `verify` raises
  `InvalidSignature`; the callable converts that to `False` (the helper already treats an exception as invalid).
- Verify sites pass `classical_len` as in section 4 (RSA: `(key.key_size + 7) // 8`, never `key_size // 8`).
- The ML-DSA-65 key is persisted next to the classical key in the same way (same storage, same encoding family).
  The reference examples keep the pair in one file (public key then secret key, fixed sizes), created by writing a
  temporary file and hard-linking it into place (`os.link` fails if it exists, and the loser loads the winner's
  pair), so a partial or mismatched pair can never exist on disk; a file of the wrong length is an error.
- ECDSA signatures are randomised: tests compare verification results, never signature bytes.

### 6. Checks that already apply

- `rollout_shape.py`: unchanged rules; it must recognise the RSA/ECDSA `.sign(`/`.verify(` shapes as classical
  calls, which it does by name today. Add tests for both.
- `wire_contract.py`: unchanged; classical `.sign(` with extra arguments is already a classical source. Add tests.
- `rescan.py`: `RSA_KEYGEN` and `ECDSA` are already signature rules. Findings with `non_signature` are not excluded: such
  items HOLD before any model call, and a patch that adds encryption or ECDH code must not hide leftover signature
  sites.

### 6a. Model prompts (`aegis/inference/port.py`, `aegis/mcp_server.py`)

`_STAGED_ROLLOUT_PARAGRAPH` is chosen by `req.rollout` alone and its wording is Ed25519-only
(`peer_pqc_key(ed25519_public_key)`, raw Ed25519 `public_key_bytes()`). *(Decided after the builder check.)* The
staged paragraph becomes per policy: the Ed25519 paragraph stays byte-identical (qualification-v2 and the published
runs measured it), and the RSA/ECDSA policies get their own paragraph covering `classical_len`, SPKI SHA-256 peer
keys, keeping padding/hash/curve, and randomised ECDSA signatures. `SYSTEM_PROMPTS_STAGED` in the MCP server serves
the paragraph for the item's policy.

### 7. Gate

Existing mutants cover the staged shape: `pin-mode`, `strip-pqc-verify`, `drop-pqc-sign`. No new operator.
*(Decided after the builder check.)* A mutant that widens `classical_len` would be equivalent with real pyca keys:
the blob carries its own length, RSA verify rejects non-modulus-sized signatures and OpenSSL rejects malformed DER.
The helper's own tests prove the bound. A verify site that omits `classical_len` falls back to 64, which rejects
every RSA/ECDSA hybrid, so the round-trip test that kills `drop-pqc-sign` already catches it.

### 7a. Already-hybrid detection (`aegis/findings.py`)

*(Decided after the builder check.)* `RSA_KEYGEN` and `ECDSA` join `HYBRID_RULES`, so a shipped directory is flagged
`already_hybrid` on the next scan and never re-planned. Side effect, accepted: RSA/ECDSA findings in any file that
already contains ML-DSA, in any language, become `already_hybrid` (inventoried, never targeted). Inventories of such
files change; published evidence is not regenerated.

### 8. Rollout record (bundle format 1.3)

Unchanged schema. `steps` and `risks` text becomes per policy (today it is Ed25519 wording). Sizes in `risks`:
RSA-2048 256 B to about 3.6 KB, RSA-4096 512 B to about 3.8 KB, ECDSA about 72 to 139 B to about 3.4 KB. Step 2
names SHA-256 of DER SubjectPublicKeyInfo as the peer-key file key for these policies.

### 9. Scope v6 (`aegis/scope/pilot-v6.json`)

v5 plus the two policies with `"rollout": "staged"`. `STAGED_POLICY` becomes `STAGED_POLICIES`, a set of the three
Python signature policies; `Scope.strategy` and the loader's "only staged policies may set a rollout" check use it.
Out-of-scope text: RSA and ECDSA leave the "inventoried only" line; new lines for RSA encryption and ECDH, for
standard formats (section 2), prehashed and secp256k1. `DEFAULT_SCOPE` moves to v6; `PILOT_V5` constant; v5 hash
`196b516d8c2414db1437502ec33136cc8252bf7f82d3006aa410b2a76e69678e` asserted frozen. `docs/PILOT-SCOPE.md`
regenerated with `python -m aegis.scope`.

### 10. Fixtures and zero-spend replays

Next to the existing `go_token` and `kex_channel` replay fixtures, five small Python services, each with existing
tests that check the classical signature:

| Fixture | Expected |
|---|---|
| `rsa_token`: RSA-PSS SHA-256 token signer/verifier, key in PEM file | SHIP (staged) |
| `ecdsa_receipt`: ECDSA P-256 receipt signer/verifier, key in PEM file | SHIP (staged) |
| `rsa_oaep_box`: RSA-OAEP encryption | HOLD `non_signature` |
| `jwt_rs256`: PyJWT RS256 | HOLD `external_format` |
| `rsa_prehashed`: `utils.Prehashed` signing | HOLD `prehashed` |

The two SHIP fixtures get recorded model answers (written by hand or by one recorded agent run inside the sandbox)
so the full pipeline replays with no model spend, as for v5.

## Changes to existing tests and evidence

- Scope tests: default becomes v6; v5 frozen via `PILOT_V5`; staged-policy tests use the set.
- Helper tests: version string, every version-1 case still passes, new cases for `classical_len` and SHA-256 lookup.
- Ed25519 staged replays: rollout record now says helper version 2 with the new hash. Published evidence is not
  regenerated; it stays valid under its recorded version 1.
- `aegis-verify` and aegis-attest: confirm neither pins helper version "1" (if one does, that is a change to raise
  before merging).

## Docs to update

`README.md` and `docs/INFERENCE.md` scope lines, `docs/PILOT-SCOPE.md` (generated), `docs/ROADMAP.md`, changelog
fragments in `changes/`.

## Left to the builder

- Exact regexes and AST matching, within section 2's list.
- How `classical_len` is validated inside the helper, within section 4's behaviour.
- File layout of the reference examples and fixtures, following the existing ones.
- Wording of HOLD reasons and rollout `steps`/`risks`, within sections 3 and 8.
