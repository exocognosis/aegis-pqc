# Python RSA/ECDSA staged signatures Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Aegis migrates Python pyca/cryptography RSA and ECDSA signatures to classical + ML-DSA-65 hybrids through the staged rollout, under a new default scope `pilot-v6`.

**Architecture:** Two new `Policy` entries on the existing `RSA_KEYGEN` and `ECDSA` rules; item-level flags computed in `findings.annotate` HOLD anything that is not a plain in-repo signature; rollout helper v2 (strict superset of v1) handles variable-length classical signatures and SPKI-fingerprint peer keys; the staged model prompt and rollout record become per policy.

**Tech Stack:** Python 3, pyca/cryptography, pqcrypto (`ml_dsa_65`), pytest.

**Spec:** `docs/superpowers/specs/2026-12-11-rsa-ecdsa-staged-design.md`

## Global Constraints

- Work in `/Users/rickglenn/Developer/aegis-pqc-sig` (branch `feat/rsa-ecdsa-staged`, based on `feat/pilot-v5`). Never touch `/Users/rickglenn/Developer/aegis-pqc`.
- Run Python as `python -m` from the worktree root. Test interpreter: `/private/tmp/claude-501/-Users-rickglenn-Developer-aegis-pqc/46c1c309-c7d3-4457-9f64-b38b547c0f65/scratchpad/devvenv/bin/python` (alias `PY` below). Never `python -c` from another checkout.
- Policy ids verbatim: `RSA -> HYBRID-RSA-MLDSA65` (rule `RSA_KEYGEN`, pattern `PY-RSA-SIG-001`), `ECDSA -> HYBRID-ECDSA-MLDSA65` (rule `ECDSA`, pattern `PY-ECDSA-001`). Python only.
- Flags verbatim: `non_signature`, `external_format`, `prehashed`, `curve_secp256k1`.
- Helper: `HELPER_VERSION = "2"`, `PREFIX = b"AEGIS-HYBRID-1"` unchanged, layout `PREFIX + u16 len + classical + ml_sig` unchanged, `verify(..., classical_len=64)` default.
- Frozen: scope v1–v5 files and hashes (v5 = `196b516d8c2414db1437502ec33136cc8252bf7f82d3006aa410b2a76e69678e`); Ed25519 and X25519 `policy_sha3` values; the Ed25519 staged prompt text (byte-identical).
- Never weaken the guarded applier, bypass the network-isolated sandbox, let the agent modify existing test assertions/CI files, or skip the 100% mutation gate. Never edit existing test assertions to make new code pass, except the stale-default assertions named in Task 4.
- No model calls, no network, no third-party repo code on the host. No push, no PR, no publish.
- Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Each task adds a changelog fragment in `changes/` (`<slug>.added.md` or `.fixed.md`).

## Review Focus

1. **A file that both signs with RSA-PSS and encrypts with RSA-OAEP.** The item must HOLD (`non_signature`) before any model call, not migrate the signing half. Test in Task 2 and fixture-level in Task 5.
2. **A verify-only class handed someone else's RSA/EC public key.** `peer_pqc_key(spki_der)` must find a file entry keyed by SHA-256 hex of the DER SPKI, and still find v1 entries keyed by raw hex. Test in Task 1.
3. **ECDSA P-521 DER signatures at the length bounds** (8 and 139 bytes) inside a hybrid blob must be accepted with `classical_len=(8, 139)`, and 140 rejected. Test in Task 1.
4. **Existing Ed25519 staged replays** (`staged_services`, `wrapper`, `token`) must still SHIP with helper v2 and an unchanged policy hash. Covered by the full suite in Tasks 1 and 6.
5. **Qualification replay picking up the new fixtures.** `tests/_qualify_helpers.py` stages by `QUALIFICATION_SCOPE` (qualification-v2), which lacks the new policies; the new fixtures must not break `test_qualify` (exclude them or pass a scope). Test in Task 5.

---

### Task 1: Rollout helper version 2

**Files:**
- Modify: `aegis/data/aegis_pqc_rollout.py`
- Modify: every fixture copy of `aegis_pqc_rollout.py` under `tests/fixtures/remediation/*/after*/` (keep byte-identical to the shipped helper if any test compares them; check with `grep -rn "aegis_pqc_rollout" tests/*.py`)
- Test: `tests/test_rollout_helper.py`
- Changelog: `changes/rollout-helper-v2.added.md`

**Interfaces:**
- Produces: `verify(mode, payload, signature, verify_classical, verify_pqc, classical_len: int | tuple[int, int] = 64) -> bool`; `peer_pqc_key(classical_public_key: bytes) -> bytes | None` (match raw hex, else `hashlib.sha256(key).hexdigest()`, case-insensitive); `HELPER_VERSION == "2"`. `rollout_helper.SHA3` changes automatically.

- [ ] **Step 1: Write failing tests** in `tests/test_rollout_helper.py`:
  - `test_helper_version_is_2`: `assert aegis_pqc_rollout.HELPER_VERSION == "2"`.
  - `test_classical_len_exact_int`: a hybrid blob with a 256-byte classical part verifies in `hybrid-only` with `classical_len=256` (stub callables return True) and returns False with the default (64).
  - `test_classical_len_range_p521_bounds`: classical parts of 8 and 139 bytes verify with `classical_len=(8, 139)`; 7 and 140 return False.
  - `test_peer_key_by_spki_sha256`: peer file `{sha256(b"spki-der").hexdigest(): "aa"}` → `peer_pqc_key(b"spki-der") == b"\xaa"`.
  - `test_peer_key_raw_hex_still_wins`: file holds both raw-hex key and a sha256 key with different values → raw-hex value returned.
  - All existing v1 test cases stay unchanged and must pass.
- [ ] **Step 2:** `PY -m pytest tests/test_rollout_helper.py -q` → new tests FAIL.
- [ ] **Step 3:** Implement in `aegis/data/aegis_pqc_rollout.py`. Standard library only (`hashlib` allowed). Replace the `n != _ED_SIG_LEN` check with the `classical_len` bound; a malformed `classical_len` (bool, negative, min > max) raises `ValueError` (a caller bug must be loud, not a silent reject). Update the module docstring (Ed25519 wording → "classical signature"; document `classical_len` and the SHA-256 peer-key form). Copy the result over the fixture copies if Step 1's grep shows they are compared.
- [ ] **Step 4:** `PY -m pytest tests/test_rollout_helper.py tests/test_rollout_install.py tests/test_rollout_record.py tests/test_rollout_shape.py tests/test_rollout_mutants.py -q` → PASS. Then the full suite: `PY -m pytest -q -x -p no:cacheprovider` → PASS (Ed25519 staged replays included).
- [ ] **Step 5: Commit** `feat(rollout): helper v2 accepts variable-length classical signatures`.

### Task 2: Detection and item-level flags

**Files:**
- Modify: `aegis/ts_detect.py` (Python pass: `PY_PREFIX`, `_scan_python`, `_py_call_rule`)
- Modify: `aegis/findings.py` (`annotate`, `HYBRID_RULES`)
- Test: `tests/test_rsa_ecdsa_detect.py` (new)
- Changelog: `changes/rsa-ecdsa-flags.added.md`

**Interfaces:**
- Produces: findings of rule `RSA_KEYGEN`/`ECDSA` on pyca `.sign(`/`.verify(` sites, with `context_flags` containing any of the four flags per design section 2; `HYBRID_RULES == ("ED25519", "ECDH_X25519", "RSA_KEYGEN", "ECDSA")`. New findings carry `_id_late` so existing stable ids do not shift.

- [ ] **Step 1: Write failing tests** (scan a tmp tree with `aegis.scanner` the way `tests/test_ts_detect.py` does):
  - `test_pem_loaded_rsa_pss_sign_is_found`: file with `key = serialization.load_pem_private_key(...)` and `key.sign(d, padding.PSS(...), hashes.SHA256())` → a `RSA_KEYGEN` finding on the sign line, no flags from the four.
  - `test_ecdsa_verify_is_found`: `pub.verify(s, d, ec.ECDSA(hashes.SHA256()))` → `ECDSA` finding on that line.
  - `test_oaep_encrypt_flagged_non_signature`: `pub.encrypt(m, padding.OAEP(...))` → every `RSA_KEYGEN` finding on that line has `non_signature`.
  - `test_ecdh_exchange_flagged_non_signature`: `k.exchange(ec.ECDH(), peer)` → `non_signature`.
  - `test_jwt_import_flags_whole_file_external_format`: file importing `jwt` and RSA-PSS signing → every finding in the file has `external_format`.
  - `test_prehashed_flagged`: `key.sign(digest, padding.PSS(...), utils.Prehashed(hashes.SHA256()))` → `prehashed`.
  - `test_secp256k1_flagged`: `ec.generate_private_key(ec.SECP256K1())` → `curve_secp256k1`.
  - `test_existing_ids_stable`: scan `tests/fixtures/remediation/token/before` before/after the change → the ids of pre-existing findings are identical (compare against ids recorded in the test, computed once on the base commit).
  - `test_rsa_in_mldsa_file_is_already_hybrid`: a file using `ml_dsa_65` and RSA-PSS signing → RSA finding has `already_hybrid`.
- [ ] **Step 2:** `PY -m pytest tests/test_rsa_ecdsa_detect.py -q` → FAIL.
- [ ] **Step 3:** Implement. Detection in `ts_detect.py`; flags computed inside `findings.annotate` (it rebuilds `context_flags`), so they survive deduplication whichever pass produced the surviving finding. `external_format` import list and other matches exactly as design section 2.
- [ ] **Step 4:** `PY -m pytest tests/test_rsa_ecdsa_detect.py tests/test_ts_detect.py tests/test_findings_c_d.py -q` → PASS; full suite → PASS. If inventory snapshot tests change only by added findings/flags on RSA/ECDSA lines, update those snapshots and list each in the report; any other diff is a bug.
- [ ] **Step 5: Commit** `feat(scan): pyca RSA/ECDSA signature sites and non-signature flags`.

### Task 3: Policies, reference examples, per-policy prompt and rollout record

**Files:**
- Create: `aegis/sig_templates.py` (constants `HYBRID_RSA`, `HYBRID_ECDSA`: reference examples in staged shape)
- Modify: `aegis/remediate/workitems.py` (`POLICIES`)
- Modify: `aegis/inference/port.py` (`_STAGED_ROLLOUT_PARAGRAPH` per policy, `SYSTEM_PROMPTS_STAGED`, `system_prompt`)
- Modify: `aegis/mcp_server.py:292-303` (serve the staged prompts for the item's policy)
- Modify: `aegis/remediate/rollout_record.py` (`record(strategy, helper_rel, policy_id=None)`; per-policy `steps`/`risks`)
- Modify: `aegis/remediate/orchestrator.py:631` (pass the policy id)
- Test: `tests/test_rsa_ecdsa_policy.py` (new)
- Changelog: `changes/rsa-ecdsa-policies.added.md`

**Interfaces:**
- Consumes: flags from Task 2.
- Produces: `policy_by_id("RSA -> HYBRID-RSA-MLDSA65")`, `policy_by_id("ECDSA -> HYBRID-ECDSA-MLDSA65")`, each `examples == {"Python": ("example/hybrid_rsa_signer.py" | "example/hybrid_ecdsa_signer.py", HYBRID_RSA | HYBRID_ECDSA)}`, `forbidden_flags` = default tuple + the four flags. `system_prompt(op, req)` returns the RSA/ECDSA staged paragraph when `req.rollout` and `req.policy` is one of the two; the Ed25519 staged text otherwise. `SYSTEM_PROMPTS_STAGED` keeps its current keys and values (Ed25519); new dict `SYSTEM_PROMPTS_STAGED_SIG` for the RSA/ECDSA variant.

- [ ] **Step 1: Write failing tests:**
  - `test_new_policies_registered`: both ids resolve; `accepted_rules` are `("RSA_KEYGEN",)` / `("ECDSA",)`; languages `("Python",)`; pattern ids `PY-RSA-SIG-001` / `PY-ECDSA-001`; the four flags are in `forbidden_flags`.
  - `test_existing_policy_hashes_frozen`: `policy_sha3` of Ed25519 (Python staged, Python cutover, Go, Rust) and X25519 (Python) equal the values computed on the base commit (record them as literals).
  - `test_ed25519_staged_prompt_byte_identical`: `sha3_256` of `SYSTEM_PROMPTS_STAGED["propose_patch"]` and `["propose_tests"]` equal literals recorded on the base commit.
  - `test_rsa_staged_prompt_mentions_classical_len_and_spki`: the RSA/ECDSA staged patch prompt contains `classical_len`, `SubjectPublicKeyInfo` and `peer_pqc_key`, and does not contain `ed25519_public_key`.
  - `test_reference_examples_run`: exec `HYBRID_RSA` and `HYBRID_ECDSA` in a temp module with the helper importable; for each mode, sign/verify round-trip and tamper rejection pass (uses real pyca keys and `pqcrypto`).
  - `test_rollout_record_rsa_text`: `record("staged", "x/aegis_pqc_rollout.py", "RSA -> HYBRID-RSA-MLDSA65")` has `helper.version == "2"`, a risk naming RSA sizes, and a step naming SHA-256 of DER SubjectPublicKeyInfo; `record("staged", ..., None)` equals today's Ed25519 record except the helper version and hash.
- [ ] **Step 2:** run → FAIL.
- [ ] **Step 3:** Implement per design sections 1, 5, 6a, 8.
- [ ] **Step 4:** `PY -m pytest tests/test_rsa_ecdsa_policy.py tests/test_rollout_record.py tests/test_rollout_install.py -q` → PASS; full suite → PASS.
- [ ] **Step 5: Commit** `feat(remediate): RSA and ECDSA staged signature policies`.

### Task 4: Scope v6

**Files:**
- Create: `aegis/scope/pilot-v6.json`
- Modify: `aegis/scope/__init__.py` (`STAGED_POLICIES`, `strategy`, loader rollout check, `DEFAULT_SCOPE`, `PILOT_V5`, docstrings)
- Modify: `docs/PILOT-SCOPE.md` (regenerate: `PY -m aegis.scope > docs/PILOT-SCOPE.md` the same way v5 did)
- Modify: `aegis/cli.py` (`--scope` help names pilot-v6.json), `aegis/remediate/orchestrator.py` docstring
- Test: `tests/test_scanner_p0.py`, `tests/test_rollout_strategy.py`, `tests/test_finding_scope.py`, `tests/test_cargo_vendor.py` (stale-default assertions only)
- Changelog: `changes/pilot-v6.added.md`

**Interfaces:**
- Produces: `STAGED_POLICIES = frozenset({"ED25519 -> HYBRID-ED25519-MLDSA65", "RSA -> HYBRID-RSA-MLDSA65", "ECDSA -> HYBRID-ECDSA-MLDSA65"})`; `STAGED_POLICY` kept as an alias of the Ed25519 id for existing importers; `Scope.strategy` returns staged-or-override only for Python + a policy in `STAGED_POLICIES`; `PILOT_V5` path constant.

- [ ] **Step 1: Write failing tests:**
  - `test_v6_is_default_with_rsa_ecdsa_staged`: default scope version `"6"`; both new policies present with rollout `staged`; `strategy(<rsa>, "Python")` is `"staged"`, `strategy(<rsa>, "Python", "cutover")` is `"cutover"`.
  - `test_v5_hash_frozen`: `load(PILOT_V5).sha3 == "196b516d8c2414db1437502ec33136cc8252bf7f82d3006aa410b2a76e69678e"`.
  - `test_v6_out_of_scope_text`: no line says RSA or ECDSA are "inventoried and ranked only"; lines exist for RSA encryption/ECDH, standard formats, prehashed and secp256k1.
- [ ] **Step 2:** run → FAIL.
- [ ] **Step 3:** Implement. v6 = v5 + the two policy entries + design section 9 out-of-scope edits; verification text names `aegis-pilot@6`, "format 1.3 or later". Update only assertions that pin "default is v5" to pin v5 via `PILOT_V5` and assert v6 default, as was done for v4→v5.
- [ ] **Step 4:** full suite → PASS. Record the v6 hash in `tests/test_scanner_p0.py`.
- [ ] **Step 5: Commit** `feat(scope): pilot-v6 adds staged Python RSA and ECDSA signatures`.

### Task 5: Fixtures and zero-spend replays

**Files:**
- Create: `tests/fixtures/remediation/{rsa_token,ecdsa_receipt,rsa_oaep_box,jwt_rs256,rsa_prehashed}/` following `staged_services` (`before/`, `after/` for the two SHIP ones, `expected.json`, `reference_tests.py`, `acceptance/test_acceptance.py`)
- Test: `tests/test_rsa_ecdsa_replay.py` (new)
- Modify: `tests/_qualify_helpers.py` only if needed to keep the new fixtures out of qualification-v2 replays (Review Focus 5)
- Changelog: none (tests only)

**Interfaces:**
- Consumes: everything above; replay helpers `run`, `good_script`/`reference_script` from `tests/test_remediate.py` and `tests/_qualify_helpers.py`.

- [ ] **Step 1: Write the fixtures.** Each `before/` has a small service plus existing tests that assert the classical signature (for RSA: a known-key PSS verify of a stored vector; for ECDSA: verify results only, never bytes). `after/` is the staged migration written by hand in the shape of `HYBRID_RSA`/`HYBRID_ECDSA`.
- [ ] **Step 2: Write tests:**
  - `test_rsa_token_ships_staged` and `test_ecdsa_receipt_ships_staged`: replay under `pilot-v6`, rollout staged → item `SHIP`, every mutant killed, bundle verifies with `aegis.signing.verify_bundle`, rollout record `helper.version == "2"` and policy id matches.
  - `test_rsa_oaep_box_holds_non_signature`, `test_jwt_rs256_holds_external_format`, `test_rsa_prehashed_holds_prehashed`: item HOLDs before any port call (`RecordedPort` saw zero requests), escalation action `stop`, reason names the flag.
  - `test_rollout_shape_and_wire_contract_see_rsa_ecdsa`: `rollout_shape.check` and `wire_contract` on the two SHIP fixtures report no problems; a variant of the `after` tree with the helper `verify` call removed reports "missing helper verify call".
  - `test_qualification_replay_unaffected`: `PY -m pytest tests/test_qualify.py -q` still passes (run as part of Step 3).
- [ ] **Step 3:** `PY -m pytest tests/test_rsa_ecdsa_replay.py tests/test_qualify.py -q` → PASS; full suite → PASS.
- [ ] **Step 4: Commit** `test(remediate): RSA/ECDSA staged replay fixtures`.

### Task 6: Docs and final verification

**Files:**
- Modify: `README.md` (~line 250 scope line), `docs/INFERENCE.md` (~line 282), `docs/ROADMAP.md` (RSA/ECDSA Python done; aegis-attest#3 merged), `aegis/scope/__init__.py` header comment (`# v6: ...`)
- Changelog: confirm fragments from Tasks 1–4 exist

- [ ] **Step 1:** Update the docs to name pilot-v6 and the two policies; ROADMAP marks Go/Rust RSA/ECDSA and encryption/ECDH as next.
- [ ] **Step 2:** `PY -m pytest -q -p no:cacheprovider` → all pass; report the count. Scrub: `grep -rn "info@\|/Users/" docs/superpowers/specs changes README.md docs/INFERENCE.md docs/ROADMAP.md` → no hits.
- [ ] **Step 3: Commit** `docs: pilot-v6 RSA/ECDSA staged signatures`.
