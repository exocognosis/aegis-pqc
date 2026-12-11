# Third unattended run on a real repository: airlock checkpoint signing, one-command setup, HOLD policy (2026-12-11)

An external coding agent drove Aegis over its MCP tools from preflight to attestation, with no manual patching. Setup
was one command (`aegis setup`). The agent submitted its own patches under Aegis's HOLD action policy (retry, change
or stop). It received a signed ML-DSA-65 SHIP bundle that passes the standalone verifier. The same signed run record
also carries a structured HOLD on another item, escalated with action `stop`.

| | |
|---|---|
| Target | https://github.com/sneg55/airlock @ `4663d54cbfa1fdd66305313e198e76b8de974d92` (MIT) |
| Work item | `wi-8844c294`: ED25519 -> HYBRID-ED25519-MLDSA65, approval signing in `src/checkpoint/signing.py`, staged rollout |
| Verdict | **SHIP** on attempt 1 of 4 |
| Gate states | CONTEXT_BUILT, PATCH_PROPOSED, PATCH_APPLIED, TESTS_PASS, PATCHED, MUTANTS_GENERATED, TESTS_PROPOSED, DIFF_TESTS_PASS, MUTANTS_KILLED, ATTESTED |
| Mutation gate | 14/14 killed (operators: accept-all 3, skip-length-check 1, strip-pqc-verify 1, pin-mode 8, drop-pqc-sign 1) |
| Tests | airlock's own suite (106 tests, all passing before the change) plus 44 new tests, 150 passing after |
| Gate wall time | 58 s |
| Other items in the run | `wi-ff5f53da` (`conftest.py`): **HOLD**, out of pilot scope, kind `scope`, action `stop`, escalated in `escalations.jsonl` with no model call. `wi-7ddbab25`: not requested (already migrated in the [earlier airlock demo](../airlock-unattended/)) |
| Agent | `claude-opus-5-5`, a Claude Code subagent with a fresh context: 198,616 tokens, 42 tool calls, 18.0 min (`agent-usage.json`) |
| Aegis | `a7dcbf768e32651a48f1e751057c8c0a3eb8e732` ([#84](https://github.com/exocognosis/aegis-pqc/pull/84): `aegis setup`, per-repository sandbox image). Aegis itself made no model calls (provider `mcp-agent`) |
| Signer (ML-DSA-65) | `aa575ea4535bcb54f5712e7564516c63c4c7e91c62731064478964fa2502b124` |
| Sandbox image | `aegis-sandbox-python3.13:local`, `sha256:c0fcf81a3c4cdef45146205717f9355d5020c05a07f68fbe4ec18bac4cbef14c`, built by `aegis setup` because airlock requires Python >=3.13. Network-isolated |
| Base tree_sha3 | `878a22e0785bcbeb0e3da11c44d49267f4c35a0c5c27fa98db0af27811ff66dc` (a clean checkout) |
| Head tree_sha3 | `02986646935ae4a6d8d0695a10c99b48408114b13fe77160c785e2710d8ba169` (clean checkout + rollout helper + diff + new tests) |
| Merkle root | `d717d1825da86af574a5e2d0b39bb84c20ca5aa2cc8906b7a09bc618dddb9a5e` |

## Verify it yourself

You need Python 3.11+, `pqcrypto`, and this repository's standalone verifier. Aegis itself is not required.

```sh
git clone https://github.com/exocognosis/aegis-pqc && cd aegis-pqc
python3 -m venv /tmp/v && /tmp/v/bin/pip install pqcrypto
/tmp/v/bin/python -I tools/aegis-verify.py bundle docs/demo/airlock-hold-policy/attestation-wi-8844c294.json \
  --trust aa575ea4535bcb54f5712e7564516c63c4c7e91c62731064478964fa2502b124 \
  --require-scope c078c8fa842a01b16129036b6a14551db92cba39dffe8dbbb332b8dac5b888a1 \
  --min-mutation-score 1.0 --max-equivalent 0 --min-mutants 14 \
  --base-commit 4663d54c --require-rollout staged
```

Expected last line: `VERIFIED`. With any other `--trust` fingerprint it prints `FAILED`.

- **Signed run record, including the HOLD.** From an Aegis checkout with `verify-run`:
  `python -m aegis verify-run docs/demo/airlock-hold-policy/remediation-run.json --trust aa575ea4…b124` prints
  `VALID` and lists `wi-ff5f53da HOLD - out of pilot scope…`, `wi-8844c294 SHIP`, `wi-7ddbab25 NOT REQUESTED`.
  The escalation entry's `run_record_sha3` ties it to that record.
- **Tie the bundle to source.** `retree.py` clones airlock at the base commit and builds the head tree. It adds the
  rollout helper as `src/checkpoint/aegis_pqc_rollout.py`, applies the diff from `submission-1.json`, and writes the
  test file. It prints both `tree_sha3` values above: `python docs/demo/airlock-hold-policy/retree.py /tmp/retree`
  (from an Aegis checkout at `a7dcbf76` with Aegis installed).

## What this run adds over the earlier two

- **One-command setup.** `harness/setup.sh` runs `aegis setup ws/airlock` in place of a manual keygen, sandbox build
  and `AEGIS_SANDBOX_IMAGE` export. Setup created the key and built the Python 3.13 image unprompted (`setup.txt`).
  The earlier airlock run first held on Python 3.12 and needed a human to build that image. Here, no
  `AEGIS_SANDBOX_IMAGE` was set: Aegis picked the image for the repository by itself.
- **The agent submits itself, under the HOLD policy.** In the earlier runs a driver submitted once. Here the agent
  called `submit.py` (the same `qualify_patch` that `aegis_qualify_patch` serves) within Aegis's 4-attempt budget.
  Its brief bound it to the HOLD action table: `retry` fixes the named failure, `change` changes the approach, and
  `stop` ends work with an escalation note for a human. It logged each decision in `decisions.md`.
- **Preflight first.** The zero-token preflight (`preflight-operator.json`, and the agent's own call in
  `tool-calls.jsonl`) reported two READY items and the scope HOLD before any model work.

## What this run does not show

- **The agent did not hit a HOLD on its own item.** It shipped on the first submission, so the `retry` and `change`
  paths were not exercised in this run. The HOLD in this run is the scope HOLD on `wi-ff5f53da`. It came through the
  same policy (`stop`, with an escalation record and no model call), but no agent had to recover from it. The action
  table is covered by tests from #75 and #78.
- **Same repository, different item.** The base tree is the one from the [earlier airlock demo](../airlock-unattended/),
  but the code (`src/checkpoint`) and the patch are new. The brief barred the agent from reading that earlier migration
  or Aegis's `docs/demo/`.
- **Remaining work, as the agent's PR summary states it.**
  - airlock's executor verifier (`src/executor/verify.py`, `wi-7ddbab25`) still verifies Ed25519 only upstream.
    Keep the rollout mode at `classical` or `accept-both` until that change lands.
  - `pqcrypto` is declared as a new dependency, but not added to `pyproject.toml` or `uv.lock`.
  - `conftest.py` is out of scope.
- Aegis was at the #84 branch head, not yet merged to `main`.

## Reproduce the run

Run `sh harness/setup.sh a7dcbf76 <run-dir>`, then give an agent `harness/agent-brief.md` with `{RUN}`, `{HARNESS}`
(`<run-dir>/harness`), `{TARGET}` (`airlock`), `{WORK_ITEM}` (`wi-8844c294`) and the operator paths filled in
(`agent-brief.resolved.md` is the brief as given, with local paths redacted). Then run
`MIN_MUTANTS=14 sh harness/verify.sh <run-dir> <run-dir>/ws/.aegis/mcp/runs/wi-8844c294-01/tree/.aegis/attestations/wi-8844c294.json`.
You need Docker, Python 3.11+ and git.

Files: `submission-1.json` (exact submission; `submission-1.sha256`), `result-1.json` (Aegis's answer), `decisions.md`,
`tool-calls.jsonl`, `remediation-run.json` and `escalations.jsonl` (signed run record and its escalation),
`attestation-wi-8844c294.json`, `setup.txt`, `pip-freeze.txt`, `sandbox-image-*.txt`, `signer-fingerprint.txt`,
`agent-started-utc.txt` / `agent-finished-utc.txt`. Not published: the signing key (`home/`), the agent's scratch
copy and its dependency cache.
