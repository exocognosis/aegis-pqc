# Aegis attestation format

<!-- SPDX-License-Identifier: Apache-2.0 -->
_This specification is licensed under the [Apache License 2.0](../LICENSE-APACHE-2.0)._

This document specifies the evidence format Aegis-PQC produces today, so that
anyone can write an independent verifier. The reference verifier is
[`tools/aegis-verify.py`](../tools/aegis-verify.py): a single file that needs only `pqcrypto`. The exact command, the
pinned-key flow and known-good / known-bad bundles are in [`examples/verify/`](../examples/verify/README.md).

Status: **bundle formats 1.0, 1.1, 1.2, 1.3, 1.4 and 1.5 (proposed)**, **anchor format 2**. Pre-1.0: the format may change between minor releases.

## Bundle (format 1.0)

A bundle is a JSON object. Every field except `signature` is the **body**.

| Field | Meaning |
|---|---|
| `bundle_version` | `"1.0"` |
| `tool`, `tool_version` | `"aegis-pqc"` and the engine version |
| `created_at_utc` | ISO 8601 time the bundle was produced (signer clock) |
| `merkle_tree` | `"RFC6962-SHA3-256"` |
| `merkle_root` | Hex root over the evidence leaves (see below) |
| `leaf_count` | Number of leaves |
| `inventory_hash`, `plan_hash` | SHA3-256 (hex) of the canonical inventory and plan |
| `standards_coverage` | Which FIPS standard is used for what |
| `mutation_gate` | Gate result object, or `null` for an inventory-only scan |
| `verdict` | `SHIP` only if the gate passed **and** the bundle is signed; otherwise `HOLD - ...` or `INVENTORY-ONLY - ...` |
| `signature` | Signature object (see below) |

A run record (`aegis-run.json`) wraps the bundle together with the full `inventory` and `plan`, so a verifier can recompute every hash.

The inventory's `root` field is `"."`: the inventory is hashed into `inventory_hash`, so it never records the local
directory the scan ran in. Its `suppressions.file` and `baseline.file` name a file relative to the scanned tree, or by
file name alone when the file is outside it. Bundles from earlier versions may carry an absolute local path in these
fields; they verify unchanged. This is not a format change: no bundle version was bumped, and a verifier must not
interpret `root` or these file names, only hash the inventory as it is.

### Canonical JSON

`canonical_json(x)` is UTF-8 JSON with keys sorted, separators `,` and `:`, and no ASCII escaping
(Python: `json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`).
This is close to, but not guaranteed identical to, RFC 8785 JCS for every floating-point value.
Moving to strict JCS is on the [roadmap](ROADMAP.md).

### Evidence leaves and Merkle tree

Leaves, in order: `canonical_json(finding)` for each inventory finding, then `canonical_json(step)` for each plan step.

The tree follows RFC 6962 with H = SHA3-256:

- empty tree: `H("")`
- leaf: `H(0x00 || leaf)`
- node: `H(0x01 || left || right)`, where the left subtree holds the largest power of two strictly less than n leaves

### Signature

```
message = "AEGIS-BUNDLE-v1\n" || hex(SHA3-256(canonical_json(body)))
```

The signature object holds `algorithm`, `status` (`SIGNED` or `UNSIGNED - <reason>`), `backend`
(`local-key-file`, `aws-kms` or `kms-simulated-transport`), `key_id`, `public_key_b64` (the raw 1,952-byte
ML-DSA-65 public key) and `signature_b64` (an ML-DSA-65 signature, FIPS 204). Bundles made under
`--policy cnsa-2.0` are signed with ML-DSA-87 instead (2,592-byte key). A verifier picks the algorithm from the length
of the pinned public key, never from the unsigned `algorithm` text. A verifier that knows only ML-DSA-65 fails such a
bundle; it does not misread it.

### Policy profile (additive, every format)

Bundles carry two more signed fields. They are additive: `bundle_version` is unchanged, and older bundles without them
verify as before.

| Field | Meaning |
|---|---|
| `policy_profile` | `"nist-default"` or `"cnsa-2.0"`: the profile the run used |
| `policy_parameters` | `used`: post-quantum parameter sets measured in the migrated files, sorted. `violations`: those the profile rejects. `hybrid`: whether the files also use a classical algorithm. Absent on a default inventory-only scan |

Under a profile other than `nist-default`, a bundle with an empty `used` or any violation is never `SHIP`. Signed
`remediation-run.json` records carry `policy_profile`, and `policy_parameters` per item.

### Verification

1. `status` must be `SIGNED`.
2. `fingerprint = hex(SHA3-256(raw_public_key))` must be in the verifier's **pinned** set. Never trust the embedded key on its own.
3. Verify the ML-DSA-65 signature over `message`, computed from the received body.
4. If the run record includes them, recompute `inventory_hash`, `plan_hash` and `merkle_root`; all must match.
5. Policy (the reference verifier's default): require `verdict` to start with `SHIP`.

The signer metadata fields (`backend`, `kms_key_id`) sit outside the signed body and are informational only.

## Bundle format 1.1 (remediation runs)

Format 1.1 is format 1.0 plus two body fields and one leaf type. It is produced by `aegis remediate`.

| Field | Meaning |
|---|---|
| `subject` | `{repo, work_item, policy, base: {git_commit, tree_sha3}, head: {tree_sha3}, dependencies?}`: what was changed, from which state to which, and against which resolved dependencies |
| `inference_leaf_count` | Number of inference records appended to the leaves |

- **`repo`** is the remote URL with any embedded credentials removed, or the directory name. `git_commit` is null unless the target is itself a git repository root.
- **`tree_sha3`** is SHA3-256 over the sorted `(path, SHA3-256(content))` pairs of the tree, excluding `.aegis/`, `.git/` and caches.
  - Only the repository's own files count: those present before Aegis ran any test, plus the files a SHIPped change wrote (patched files, new tests, the rollout helper). Files the repository's test suite creates during the run, such as logs or transcripts, are left out, so `base` recomputes from a clean checkout of `git_commit`, and `head` from that checkout with the change applied.
  - Bundles made before this rule may include such files in both hashes.
- **`dependencies`** is present only when the repository declared dependencies and they were resolved before the tests ran: `{mode, manifest_sha3, resolved_sha3, package_count}`. For Rust, `resolved_sha3` is the hash of the vendored crate tree the shipped tree's tests and mutants ran against (its own set when the patch added crates), and `manifest_sha3` covers every Cargo.toml in the workspace.
  - `resolved_sha3` is SHA3-256 of `canonical_json(packages)`, where `packages` is the sorted list of `{name, version, hash}` in the run record.
  - `mode` says how much that hash pins:
    - `locked-hashes`: every file was hash-pinned by the lock;
    - `pinned`: top-level `==` pins, with the transitive set resolved at run time;
    - `unpinned-resolved`: ranges resolved at run time.

**Leaves**, in order: findings, plan steps, then one `canonical_json(record)` per model call. Each record is:

```
{op, work_item, provider, model_requested, model_answered, schema_id, prompt_sha3, response_sha3, redactions
 [, endpoint_host]}
```

- `endpoint_host`: present only when the adapter called a network endpoint. It is the hostname alone (lower-case;
  no scheme, credentials, port, path or query), e.g. `api.anthropic.com`, a Bedrock/Vertex/Foundry regional host,
  or a partner proxy. Recorded and answer-book runs omit it, so their records are unchanged.
- A patch produced by a deterministic template (`aegis remediate` tries one first; see
  `aegis/remediate/rule_first.py`) is recorded in the same list with `provider: "rule:<pattern id>"`,
  `prompt_sha3: null` and `response_sha3` = SHA3-256 over the template candidate's sorted `path \0 content \0`
  pairs. The model still writes the differential tests, so those calls follow as normal records.

**Inference records are informative.** They are integrity-protected by the Merkle root and the signature, but a verifier must not derive a verdict from them.

**The run record** (`.aegis/attestations/<work_item>.json` in the patched tree) carries:
- the item's `inventory`, `plan` and `inference`;
- the `bundle`;
- `dependencies`, when resolved: the full package list, the index (credentials removed), the image digest and the cache key, so `resolved_sha3` can be recomputed.

**A verifier recomputing a 1.1 bundle must:**
- check that `len(inference) == inference_leaf_count`;
- include the inference records in the Merkle leaves.

The `mutation_gate` object of a remediation run lists:
- the mutant fingerprints;
- any `equivalent_mutants`, each with a human justification;
- the new test files.

## Bundle format 1.2 (eligibility; proposed)

Format 1.2 is format 1.1 plus one body field, `eligibility`. `aegis remediate` produces it for every attested work item.
Formats 1.0 and 1.1 are unchanged and still produced (`aegis scan` gives 1.0; a remediation bundle without eligibility
gives 1.1). The leaves are the same as in 1.1, but each finding now carries a stable `id` (see below).

```
eligibility = {
  findings: [{id, rule, pattern, role}],           # sorted by id: exactly the findings this work item migrates
  policy:   {id, language, sha3},                  # sha3 = SHA3-256(canonical_json(policy_definition))
  scope:    {id, version, sha3, override, override_reason}   # sha3 = SHA3-256(canonical_json(scope_document))
}
```

- **Finding ID.** `"F1-" + hex(SHA3-256(canonical_json(["aegis-finding-id/1", rule_id, path, symbol, text, ordinal])))[:32]`.
  - `path`: POSIX, relative to the repository.
  - `symbol`: the innermost enclosing function or class, dotted, or `<module>`.
  - `text`: the code part of the matched line, comments removed and whitespace collapsed.
  - `ordinal`: counts repeats of the same tuple in line order.
  - The ID survives line shifts. It changes when the symbol or the code changes.
- **Finding role.** `"anchor"`: code evidence, and `pattern` names the exact policy pattern it matched. `"companion"`:
  migrated together with an anchor (code no pattern matches, or a string literal flagged with a companion flag), with
  `pattern` null. Every item has at least one anchor. Companions appear only when the scope sets `companions: true`;
  a scope override never admits them.
- **Policy definition.** The policy's id, language, accepted rule ids, required evidence, forbidden context flags,
  companion flags, exact patterns (id, regex), task text, the example's path and hash, and the allowed new dependencies.
- **Scope document.** The pilot allow-list (`aegis/scope/pilot-v2.json` by default). Every key is meaningful, and
  the loader rejects unknown keys, so the scope cannot change without its hash changing. The one optional key,
  `companions` (boolean), is treated as false when absent. `aegis qualify` uses `aegis/scope/qualification-v2.json` (v1 plus `"rollout": "staged"` on the Ed25519 policy; v1 stays loadable).
- **Override.** `override` is true only when the item was outside the scope and the operator passed
  `--scope-override REASON`. The reason is signed. Policy preconditions can never be overridden.

**The run record** additionally carries `policy_definition` and `scope_document`.

**A verifier checking a 1.2 bundle must:**
- do everything required for 1.1;
- check that `eligibility.policy.id == subject.policy`, and that the finding ids are non-empty and unique;
- check that each eligibility finding exists in the run record's inventory with the same `rule`;
- recompute both hashes from `policy_definition` and `scope_document` when the run record includes them;
- by default, fail a bundle whose `scope.override` is true (reference verifier: `--allow-scope-override` accepts it);
- for pilot verification, accept only a 1.2 bundle whose `eligibility.scope.sha3` equals the published pilot scope
  hash (reference verifier: `--require-scope <sha3>`), so a 1.0/1.1 bundle cannot stand in for a scoped run;
- fail any `bundle_version` it does not know.

## Bundle format 1.3 (rollout record; proposed)

Format 1.3 is format 1.2 plus one signed body field, `rollout`. `aegis remediate` produces it for every attested work
item; inventory-only bundles keep their version. Additive: 1.0 to 1.2 bundles still verify.

```
rollout = {"strategy": "cutover"}                    # hard switch; always the record for Go and Rust items
rollout = {strategy: "staged", setting: "AEGIS_PQC_SIGNATURE_MODE",
           modes: ["classical","accept-both","sign-hybrid","hybrid-only"],
           default: "accept-both", protection_at_default: "none",
           helper: {file, version, sha3},            # vendored helper path in the tree, its version, SHA3-256 of its source
           steps: [...], risks: [...]}               # generated by Aegis, never by the model
```

- A staged SHIP at the default mode gives no PQC protection until signers move to `sign-hybrid`
  (`protection_at_default: "none"`).
- The verifier treats 1.3 like 1.2 (inference, eligibility and scope checks) and additionally signs over `rollout`.
- The Rust verifier (aegis-attest) rejects 1.3 until a follow-up adds it.

## Bundle format 1.4 (tolerated baseline failures; proposed)

Format 1.4 is format 1.3 plus one signed body field, `baseline_failures`. It is emitted only when the operator ran
`aegis remediate` (or `qualify`) with `--max-baseline-failures N` (N > 0) and the repository's tests already failed
before any change. Every other bundle keeps its version; with the default N = 0 a failing baseline HOLDs as before.

```
baseline_failures = {"count": k,                     # 0 < k <= N
                     "tests": [sorted pytest node ids],
                     "sha3": SHA3-256(canonical_json(tests))}
```

- Every tolerance decision reads pytest's own JUnit XML report (`--junitxml` to a per-run random file at the tree
  root, `junit_family=xunit1` so each test case carries its file and maps back to the exact node id, spaces
  included), never the console output a test can print into. The file is read and removed right after the run and is
  never part of a patch or a tree hash. The report is unparsable, and nothing is tolerated, when it is missing,
  invalid, has a DOCTYPE, has a test case whose id cannot be mapped, has a duplicate test case (pytest writes one
  when a test also errors in teardown), or when its failure, error and pass counts disagree with its own totals or
  with pytest's summary line.
- Tolerated only for pytest, only when the baseline exits 1 without timing out, at least one test passed and the
  report is parsable; the console output only words the HOLD reason.
- The listed tests are then ignored by every judgment in the run: the patched tree and the new tests may fail
  exactly those tests and no others (an unparsable run is not acceptable); the new tests must fail on the unpatched
  tree with at least one reported failure from the new test files themselves; a mutant is killed only when the
  report shows a failure outside the list (a mutant run exiting 1 with an unparsable report counts as surviving).
  Timeouts and other exit codes are judged as without tolerance.
- Only the ids are signed. Test output, and the run record's `baseline` entry, are never part of the bundle.
- The verifier treats 1.4 like 1.3, checks the field is well formed (`baseline_failures_well_formed`: version 1.4,
  sorted unique strings, `count == len(tests) > 0`, hash matches), and fails `policy_baseline_failures` when `count`
  exceeds `--max-baseline-failures` (default 0). A 1.4 bundle therefore verifies only when the relying party opts
  in. A `baseline_failures` field is judged whatever the version string says, and is malformed under any version
  other than 1.4; a bundle without one counts as 0.
- Every Aegis verifier path applies the same rule through one function (`aegis.attest.baseline_failures_rejection`):
  `aegis verify-bundle` and `aegis verify-dsse` take `--max-baseline-failures N`, the MCP `aegis_verify` tool takes
  `max_baseline_failures`, all defaulting to 0.
- The Rust verifier (aegis-attest) rejects 1.4 as an unknown version until a follow-up adds it.
- `aegis remediate` now emits format 1.5 (system gates), which carries `baseline_failures` the same way when
  failures were tolerated; the field is judged identically under 1.4 and 1.5.

## Bundle format 1.5 (system-level gates; proposed)

Format 1.5 is format 1.3 plus one signed body field, `system_gates` (`baseline_failures` stays optional, judged as
in 1.4). `aegis remediate` emits it for every item that passes the mutation gate; other callers of
`attest.bundle` keep their format unless they pass `system_gates`.

```
system_gates = {"schema": "aegis/system-gates/v1",
                "gates": {"taint_sinks_clean":           {...},
                          "state_equivalence_fuzz_runs": {...},
                          "transport_boundary_check":    {...}}}
```

Each gate has `status` `passed`, `failed` or `not_applicable` (then with a non-empty `reason`; used for items
Layer 2 and the entropy runner cannot read: non-Python). Every gate is checkable from its signed numbers alone:

| Gate | Signed fields | Consistent when |
|---|---|---|
| `taint_sinks_clean` | `files_scanned`, `files_unparsed`, `unresolved`, `counts` {equality, hash, map_key, size}, `findings_sha3` | `unresolved == sum(counts)`; `passed` iff `unresolved == 0` and `files_unparsed == 0` |
| `state_equivalence_fuzz_runs` | `runs` [{`regime` seeded (with `seed`) or unseeded, `passed`, `returncode`}], `total_runs`, `passed_runs` | totals match `runs`; `passed` iff every run passed and both regimes ran |
| `transport_boundary_check` | `caps`, `caps_sha3`, `objects` [{`sink`, `needed`, `cap`, ...}], `objects_checked`, `violations` | `caps_sha3 == SHA3-256(canonical_json(caps))`; counts match `objects`; `passed` iff every `needed <= cap` |

- **taint_sinks_clean**: Layer 2 (`aegis/taint_sinks.py`) over the item's non-test Python files (planned files and
  every file the patch wrote), without
  transport caps. The findings list is not signed; the run record carries it as
  `system_gates_evidence.taint_sinks_clean`, and `findings_sha3` is SHA3-256 of its canonical JSON.
- **state_equivalence_fuzz_runs**: the patched tree's own test command (which must carry the equivalence, tamper
  and classical-rejection tests) run again with `env PYTHONHASHSEED=<seed> AEGIS_ENTROPY_SEED=<seed>` (seeded, default
  seed 0) and `env -u AEGIS_ENTROPY_SEED PYTHONHASHSEED=random` (unseeded, default once). A seeded run fixes only
  str/bytes hash randomization and exports `AEGIS_ENTROPY_SEED` for suites that opt in to reading it; `random`,
  `os.urandom` and pqcrypto are never seeded, so ML-DSA and ML-KEM stay randomized in every run and `"seed": 0` does
  not mean a deterministic run. These are entropy re-runs of the suite, not a separate stateful differential
  harness.
- **transport_boundary_check**: cookies, headers, JWT/JWS tokens and UDP datagrams carrying a PQC artifact, sized
  against the caps. Caps come from the pristine tree's `.aegis/transport-caps.json` (a patch cannot loosen them),
  else `cookie` 4096, `header` 8192, `token` 8192, `datagram` 1472 (MTU 1500 minus IP/UDP headers). A malformed
  caps file fails the gate.
- Verdict: a failed mutation gate keeps `HOLD - mutation gate not passed`; otherwise any `failed` gate gives
  `HOLD - system gate: <names> not passed`. A SHIP needs every gate `passed` or `not_applicable`.
- Verification (every path, one function: `aegis.system_gates.system_gates_rejection`, copied verbatim into the
  standalone verifier): a 1.5 bundle must carry a sound `system_gates` field (`system_gates_present`,
  `system_gates_consistent`), and a SHIP over a `failed` gate fails (`system_gates_support_verdict`) even when
  validly signed. A `system_gates` field under any other version is malformed. A run record must carry
  `system_gates_evidence` whose hash matches (`system_gates_evidence_matches`). `--require-system-gates`
  (`aegis verify-bundle` and `tools/aegis-verify.py`) also rejects bundles older than 1.5 and `not_applicable` gates.

## Re-anchor record (format 2)

Countersigns existing evidence under both FIPS 204 and FIPS 205.

```
payload = "AEGIS-REANCHOR-1|" || hex(SHA3-256(evidence)) || "|" || anchored_at_utc || "|" || label
```

The record carries `payload`, `evidence_sha3_256`, `anchored_at_utc`, `label`, and two signature objects:
`ml_dsa_65` and `slh_dsa_sha2_128f`, each with `key_id`, `public_key_b64` and `signature_b64`.

To verify, recompute `payload` from the evidence bytes and the record's time and label, then require:

- it equals the stored `payload`,
- both signatures verify over it,
- both key fingerprints are pinned.

`anchored_at_utc` is the signer's own clock (`timestamp_source` says so). It is not a third-party timestamp.
For third-party time, add an RFC 3161 token (next section).

## RFC 3161 timestamp (anchor formats 2 and 3, optional)

`aegis reanchor <file> --tsa URL` and `aegis reanchor-artifact ... --tsa URL` also ask a Time-Stamping Authority for a
token over the record's payload, after the PQC signatures are made:

- `TimeStampReq` v1, message imprint `SHA-256(payload bytes)`, a random 64-bit nonce, `certReq` TRUE;
- sent with an HTTP POST (`application/timestamp-query`); only PKIStatus granted or grantedWithMods is accepted;
- the engine checks the returned token (imprint, nonce, CMS signature) before writing anything. If the TSA call or
  any check fails, nothing is written.

The payload bytes are exactly the bytes the PQC keys sign: for format 2 the UTF-8 of `payload`; for format 3
`"AEGIS-REANCHOR-ARTIFACT-3\n" || hex(SHA3-256(canonical_json(statement)))`. The token is stored as an additional,
**unsigned**, top-level record field (never inside the format 3 `statement`):

```
rfc3161 = {tsa_url, hash_alg: "sha256", nonce: "<decimal string>", token_b64: base64(DER TimeStampToken)}
```

The payload, the signatures and every existing field are unchanged, so **the anchor version is not bumped**: a
record with a token is still format 2 or 3, and a record without one is byte-for-byte what it was. `timestamp_source`
still describes `anchored_at_utc` (the signer's clock) and is left as is.

What the token proves: the payload existed no later than the TSA's `genTime`. It does **not** cover the PQC
signatures. Because the payload binds the evidence hash (and, in format 3, the classical signature), `genTime` is a
third-party upper bound on when that evidence was re-anchored, which is what `--anchored-not-after` needs.
`tsa_url` is informational and never trusted.

### Trust model

The TSA is pinned like every other key. The pin is `hex(SHA-256(DER of the TSA signing certificate))`, passed with
`--tsa-trust` (repeatable) or `AEGIS_TSA_TRUSTED_CERTS` (comma separated; colons and case are ignored). It is a
separate pin set: `--trust` and `--classical-trust` never satisfy it. No certificate chain or revocation check is
done; the pin replaces them. `aegis reanchor --tsa` prints the fingerprint to pin, which you should confirm out of
band with the TSA operator.

### Verification

Run only when the record has an `rfc3161` field. The verifier recomputes the payload itself and never uses the
record's `payload` string for the imprint. All of these must hold:

| check | meaning |
|---|---|
| `rfc3161_record_well_formed` | `hash_alg` is `sha256`, `token_b64` is a string, `nonce` (if any) is a decimal string |
| `rfc3161_token_well_formed` | strict DER; ContentInfo is `signedData`; SignedData v3; eContentType is `id-ct-TSTInfo`; TSTInfo v1; **exactly one** SignerInfo; signedAttrs present, with exactly one `contentType` (= `id-ct-TSTInfo`), one `messageDigest` and a `signingCertificate`/`signingCertificateV2`, no duplicated attribute; no critical TSTInfo extension; a well-formed `accuracy`; exactly one certificate in the token matches the SignerIdentifier |
| `rfc3161_imprint_matches` | imprint algorithm is SHA-256 and the imprint equals `SHA-256(recomputed payload)` |
| `rfc3161_nonce_matches` | (when a nonce is recorded) the token carries the same nonce |
| `rfc3161_tsa_pinned` | SHA-256 of the signer certificate DER is in the TSA pin set |
| `rfc3161_message_digest_matches` | `messageDigest` equals the hash of the encapsulated TSTInfo |
| `rfc3161_signing_cert_bound` | the ESS `certHash` names the signer certificate |
| `rfc3161_signature_valid` | the signature over the DER signed attributes verifies: RSA PKCS#1 v1.5, RSASSA-PSS (explicit SHA-2 parameters only) or ECDSA, with SHA-256/384/512; SHA-1 and MD5 are rejected |
| `rfc3161_tsa_cert_usage` | the certificate has a **critical** `timeStamping` extended key usage (RFC 3161 section 2.3) and `genTime` is inside its validity period |

`rfc3161_gen_time` (ISO 8601), `rfc3161_gen_time_latest` (`genTime` + the token's `accuracy`, or `genTime` when
the token states none) and `rfc3161_tsa_cert_sha256` are reported but are not checks. A token that is present
but unpinned or invalid fails the whole record. A malformed token fails; it never raises. A record without a token
gets no `rfc3161_*` checks and verifies exactly as before.

With `--anchored-not-after <ISO-8601>` (formats 2 and 3), the cutoff is checked against `genTime` + `accuracy`
(`rfc3161_gen_time_latest`, the latest time the token allows) when the token passes every check above, and against `anchored_at_utc` otherwise; `anchored_not_after_time_source` says which
(`rfc3161_gen_time` or `signer_clock`).

### Requiring a timestamp (`--require-tsa`)

The `rfc3161` field is unsigned, so anyone can delete it. A stripped record is a valid format 2 or 3 record, and
by default it verifies on the signer's own clock. This is deliberate, so that records made without `--tsa` keep
verifying.

A relying party that needs third-party time passes `--require-tsa`. It is accepted by `aegis reanchor verify`, and
by `aegis-verify.py` for `anchor` and `reanchor-artifact`. With it, the record fails with the check
`rfc3161_required: false` if:

- it has no token, or
- its token does not pass every `rfc3161_*` check under a pinned TSA.

`--anchored-not-after` combined with a pinned TSA **implies `--require-tsa`**. A pinned TSA is `--tsa-trust`, or
`AEGIS_TSA_TRUSTED_CERTS` (environment variable, engine and standalone verifier alike). The reasoning:

- A verifier that pins a TSA and sets a cutoff has said the cutoff rests on third-party time.
- Without the implication, an attacker who backdates `anchored_at_utc` could strip the token and pass on the
  self-asserted clock.

A cutoff with no TSA pinned keeps today's behaviour: it checks `anchored_at_utc`, and
`anchored_not_after_time_source` is `signer_clock`.

The DER parser and token verifier are written for this (no new dependency). They are copied verbatim into
`tools/aegis-verify.py`, and a test asserts the two copies are identical. Tests issue real tokens from an in-test
TSA and cross-check them with `openssl ts -verify` (and `openssl cms -verify` for RSASSA-PSS) when OpenSSL is
installed.

## Artifact re-anchor record (anchor format 3)

Anchor format 3 re-anchors a **customer artifact** that already carries a classical signature. It closes one
TNFL (trust-now-forge-later) edge in the topology trust graph: the edge from a classical signing key to an artifact
signed by that key. It is a separate record version. Bundle formats and anchor format 2 are unchanged. Produced by
`aegis reanchor-artifact`, verified by `aegis-verify.py reanchor-artifact`.

### Reference artifact type: Ed25519-signed CycloneDX SBOM

The v1 implementation supports one artifact type: a CycloneDX JSON SBOM with a **detached Ed25519 signature over the
exact file bytes** (raw 64 bytes or base64), and an Ed25519 public key (PEM SubjectPublicKeyInfo, raw 32 bytes, or base64).

Why this type:

- **Long-lived by mandate.** SBOMs are kept and re-verified for years, for audits, incident response and procurement.
  That is the TNFL case: a forger after a CRQC could rewrite what shipped.
- **Unambiguous message.** A detached signature over exact bytes needs no canonicalization. JSF-embedded and
  in-document signatures would add a canonicalization step to every verifier.
- **Ed25519 over ECDSA.** Ed25519 has one key encoding, deterministic signatures and strict verification in
  `cryptography`, which is already a dependency. The record's `classical.algorithm` field leaves room for ECDSA P-256
  later.

The record never touches the artifact or its signature file. The original signature is copied into the record as
history and stays verifiable.

### Pins (both sides, both schemes)

There are two independent pin sets:

- **PQC pins.** `--trust` / `AEGIS_TRUSTED_KEYS` list the ML-DSA-65 and SLH-DSA fingerprints, as for format 2.
- **Classical pins.** `--classical-trust` / `AEGIS_CLASSICAL_TRUSTED_KEYS` list the Ed25519 fingerprints.
  The fingerprint is `hex(SHA3-256(raw 32-byte public key))`.

A classical fingerprint passed only through `--trust` does **not** count as a classical pin. The signer refuses to
re-anchor without a classical pin. The verifier exits 2 without one.

### Record

```
statement = {
  anchor_version: "3",
  artifact:   {name, media_type, bytes, sha3_256, sha256},
  classical:  {algorithm: "Ed25519", signed_message: "exact artifact bytes",
               public_key_b64, key_fingerprint_sha3_256, signature_b64, signature_sha3_256},
  trust_root: {ml_dsa_65_key_id, slh_dsa_sha2_128f_key_id, from_utc, statement},
  estate:     {artifact_id | null, key_id | null},    # caller-supplied topology ids (--estate-artifact-id/--estate-key-id)
  anchored_at_utc, timestamp_source
}
payload = "AEGIS-REANCHOR-ARTIFACT-3\n" || hex(SHA3-256(canonical_json(statement)))
record  = {anchor_version: "3", statement, payload,
           ml_dsa_65:         {standard, key_id, public_key_b64, signature_b64},
           slh_dsa_sha2_128f: {standard, key_id, public_key_b64, signature_b64}}
```

The domain prefix `AEGIS-REANCHOR-ARTIFACT-3` differs from format 2's `AEGIS-REANCHOR-1`, so a signature for one format
never verifies as the other.

`trust_root.statement` is fixed text. A verifier rebuilds it from the other fields and requires an exact match:

> From `<from_utc>`, the ML-DSA-65 key `<ml id>` and the SLH-DSA-SHA2-128f key `<slh id>` are the trust root for
> this artifact. The Ed25519 signature by key `<classical fp>` verified under a pinned key at that time and is kept as
> history; after this time it must not be accepted on its own.

`trust_root.from_utc` must equal `anchored_at_utc`.

### Verification

Every check is recomputed. A missing field is a failure, never a skipped check.

1. `anchor_version` is `"3"` in the record and in the statement.
2. `payload` equals the value recomputed from `statement`.
3. `sha3_256`, `sha256` and `bytes` match the artifact the verifier holds.
4. For each of ML-DSA-65 and SLH-DSA-SHA2-128f:
   - the key fingerprint is in the PQC pin set;
   - it equals the matching `trust_root.*_key_id`;
   - the signature verifies over `payload`.
5. Classical:
   - the algorithm is Ed25519 and the message is the exact artifact bytes;
   - `fp(public_key)` equals `key_fingerprint_sha3_256` and is in the **classical** pin set;
   - `signature_sha3_256` matches the signature;
   - the Ed25519 signature **still verifies** over the artifact. The verifier checks this itself and never relies on
     the signer having checked it.
6. `trust_root.statement` and `from_utc` match as described above.
7. Optional policy, `--anchored-not-after <ISO-8601>`: `anchored_at_utc` must not be later than the cutoff. When the
   record carries a valid RFC 3161 token under a pinned TSA, the TSA `genTime` is used instead (see
   [RFC 3161 timestamp](#rfc-3161-timestamp-anchor-formats-2-and-3-optional)).
8. If the record has an `rfc3161` field, every `rfc3161_*` check must pass.

### Threat analysis

**Unpinned key: blocked.** An attacker signs the SBOM with their own Ed25519 key and asks for a re-anchor.

- `aegis reanchor-artifact` refuses because the key is not pinned.
- Suppose a rogue signer holding the real PQC keys skips that check. The verifier still fails on
  `classical_key_pinned`.
- If the classical check is skipped entirely and the record carries a garbage signature, the verifier fails on
  `classical_signature_still_valid`.

Tests cover all three cases.

**Forgery under a pinned key: not detectable, a residual risk.** Suppose the pinned classical key was stolen, or a CRQC
already exists when the re-anchor happens. A forged Ed25519 signature then verifies exactly like a real one, and the
re-anchor would launder it into a PQC trust root. No verifier can tell the two apart. The mitigations are procedural:

- **Re-anchor early.** Re-anchor before any credible CRQC date and before key retirement. Remove compromised keys from
  the classical pin set.
- **Set a cutoff.** Verifiers should pass `--anchored-not-after` set to the estate's declared cutoff (per key or per
  estate). A record anchored after that date is rejected.
- **Use third-party time.** `anchored_at_utc` is the signer's own clock, so the cutoff is only as honest as the signer.
  Pair each record with an RFC 3161 timestamp or a transparency-log entry. Neither is implemented yet.

**Signer trust.** The PQC anchor keys assert that a classical check happened. That assertion is only as good as the
anchor key custody. For production keys, use KMS (`AEGIS_SIGNER=kms`), as for bundles.

### TNFL edge-closed event (`aegis.tnfl.edge_closed`, version 1)

Next to the record, `aegis reanchor-artifact` writes `<record>.tnfl-event.json` for the topology scorer:

| Field | Meaning |
|---|---|
| `event_type`, `event_version` | `"aegis.tnfl.edge_closed"`, `"1"` |
| `edge.key_id` | Trust-graph key vertex: `estate.key_id` if supplied, else the classical key fingerprint |
| `edge.artifact_id` | Artifact vertex: `estate.artifact_id` if supplied, else the artifact SHA3-256 |
| `classical_key_fingerprint_sha3_256`, `artifact_sha3_256` | Cryptographic ids, always present, so a consumer can cross-check the estate ids |
| `state` | `"closed"` |
| `closed_at_utc` | `trust_root.from_utc` (self-asserted, like `anchored_at_utc`) |
| `new_signer` | `{ml_dsa_65_key_id, slh_dsa_sha2_128f_key_id}` |
| `record_sha3_256` | SHA3-256 of `canonical_json(record)` |
| `requires` | Reminder that the record must be verified first |

**The event is unsigned and is only a hint.** A consumer must check the following before it marks an edge closed:

- the record verifies under `aegis-verify.py reanchor-artifact` with the consumer's own PQC pins, classical pins and
  cutoff;
- `SHA3-256(canonical_json(record))` equals `record_sha3_256`;
- `edge` matches the record's `estate` ids, or its fingerprints when no ids were supplied.

**Proposed scorer semantics (topology milestones M2/M3, not implemented here).** The model's TNFL trust graph has
key vertices with trust parameters, artifacts with a `signer`, `C` and `A`, and issuer→subject edges. After a closed
event, the artifact's effective signer for verifiers that enforce format 3 is the PQC pair in `new_signer`. Its
classical forgery window is closed from `closed_at_utc`. Verifiers that still accept the bare Ed25519 signature keep the
original edge open. The scorer should therefore apply the event per verifier population, using the key's
`verifier_updatable` parameter. It should not apply the event globally.

## Relying-party policy (verifier flags)

A valid signature proves who attested what; a policy decides whether that is enough for you. The reference
verifier evaluates these over **signed** fields only, after the signature and pin checks, and reports each as a
`policy_*` check. All are optional; a bundle without a mutation gate fails any mutation policy.

| Flag | Check | Signed field |
|---|---|---|
| `--min-mutation-score F` | `killed / (total_mutants - len(equivalent_mutants)) >= F` (0..1) | `mutation_gate` |
| `--min-mutants N` | judged mutants (`total_mutants - len(equivalent_mutants)`) `>= N` | `mutation_gate` |
| `--max-equivalent N` | human-marked equivalent mutants `<= N` | `mutation_gate.equivalent_mutants` |
| `--base-commit SHA` | `subject.base.git_commit` starts with SHA (at least 7 hex characters) | `subject` (1.1+) |
| `--max-baseline-failures N` | `baseline_failures.count <= N`; default 0, always checked on 1.4; older bundles count as 0 | `baseline_failures` (1.4) |
| `--require-policy P` | `policy_profile` is P; every `policy_parameters.used` entry (at least one) and the signer's algorithm are in the verifier's own table for P; `policy_definition.security_level`, when the record has one, fits P | `policy_profile`, `policy_parameters` |
| `--require-system-gates` | bundle format 1.5, every system gate `passed` (no `not_applicable`) | `system_gates` (1.5) |

Flag values are validated before any record is read; a malformed value is a usage error (exit 2):
`--min-mutation-score` outside 0..1, a negative `--min-mutants`, `--max-equivalent` or `--max-baseline-failures`, a `--base-commit` that is not
7-64 hex characters, a `--require-scope` that is not 64 hex characters, or an `--anchored-not-after` without a
timezone. A malformed record (not JSON, or a field of the wrong type, such as a non-object `eligibility` or
`subject`) fails verification (exit 1) and never raises.
