# Live X25519 → X25519 + ML-KEM-768 run on a real repository: HOLD, escalation, engine fix, SHIP (2026-12-11)

**Target:** [FoundationAgents/foundation-protocol](https://github.com/FoundationAgents/foundation-protocol) @ `2ea04c25`, work item `wi-0a51666e`
(`X25519 -> HYBRID-X25519-MLKEM768`, `fp/core/cryptor.py`: an X25519 + HKDF-SHA256 + AES-GCM encryptor).
**Scope:** `aegis-pilot@5` (`196b516d…678e`), the first pilot scope with key agreement. **Agent:** Claude Opus 5.5 (`claude-opus-5-5`), unattended,
submitting through the Aegis MCP methods under the HOLD policy. 177,230 tokens, 34 tool calls, about 10 minutes.

## What happened

1. **Attempt 1: HOLD.** The patch applied and the 89 existing tests passed. The post-patch re-scan then held the item on
   `Ed25519SignerVerifier.sign` (`fp/core/cryptor.py:55`). That site is a signature in the same file and belongs to
   another work item, `wi-e305e9d5`, which this run did not request. No X25519 patch can clear it. Aegis's escalation
   said `retry`, but the agent saw that retrying could not help. It stopped, wrote `escalation-note.md` quoting the
   escalation, and named three decisions for a human (`decisions.md`). 3 of 4 attempts were left.
2. **Operator decision:** the engine was wrong (`operator-decision.md`). The fix is aegis-pqc commit `7c1e3d2`: the
   signature re-scan now judges signature work items only. It comes with a regression test, and signature items are
   unchanged.
3. **Attempt 2: SHIP.** The engine checkout moved to `7c1e3d2` and the operator resubmitted the agent's submission
   unchanged (`submission-1.sha256` matches both submissions). No model was called. All 8 patch-derived mutants were
   killed, and the gate took 26 s. The bundle is signed.

The patch feeds both shared secrets into one SHA3-256 combiner, which also binds the ephemeral and recipient X25519
keys, then HKDF, then AES-GCM. It rejects X25519-only keys, ML-KEM-only keys and old payloads. The PR summary says it
breaks the wire format and the key format, and that `pqcrypto` still has to be added to `pyproject.toml`/`uv.lock`.
The patch adds 28 new tests in one file.

## Verify it yourself

```bash
python3 -I tools/aegis-verify.py bundle docs/demo/foundation-protocol-x25519/attestation-wi-0a51666e.json \
  --trust $(cat docs/demo/foundation-protocol-x25519/signer-fingerprint.txt) \
  --require-scope 196b516d8c2414db1437502ec33136cc8252bf7f82d3006aa410b2a76e69678e \
  --require-rollout cutover --min-mutation-score 1.0 --max-equivalent 0 --min-mutants 8
```

The output should be `VERIFIED`. With any other `--trust` it is `FAILED`. The Rust verifier
([exocognosis/aegis-attest](https://github.com/exocognosis/aegis-attest), formats 1.3/1.4) gives the same verdict.
`aegis verify-run <record> --trust <fingerprint>` reports both signed run records in `runs/` as VALID: `-01` with the HOLD, `-02` with the SHIP.

## What this run does not show

- The engine changed between attempts: 92fd25b, then 7c1e3d2. Both commits are recorded (`aegis-commit*.txt`).
- The ML-KEM key travels in a new PEM block next to the X25519 one. Deployed peers need the new key format, so this is a cutover.
- The wire-contract check ran and was clean. The signature re-scan does not cover key agreement.

## Reproduce

Run `sh harness/setup.sh 92fd25b <run-dir> https://github.com/FoundationAgents/foundation-protocol 2ea04c25363a495fde13166779c90b6a7c3c3780 foundation-protocol`,
then give an agent `harness/agent-brief.md` with `{WORK_ITEM}` set to `wi-0a51666e`. `agent-brief.resolved.md` is the
brief as given, with local paths redacted. Not published: the signing key (`home/`), the agent's scratch copy and its
dependency cache.
