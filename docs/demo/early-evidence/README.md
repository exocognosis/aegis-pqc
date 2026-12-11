# AEGIS-PQC: early public evidence of the remediation loop on real repositories

**Status: alpha.** This document collects transparent run records showing what the system does today on two small third-party repositories. It is early, limited evidence of a technical process: an agent proposes a post-quantum patch, and deterministic gates (sandboxed tests, a mutation gate, a signed attestation) decide whether it ships. It is not evidence of production readiness, of broad migration coverage, or of model-independent autonomy.

What the records show, specifically:
- Three work items reached SHIP, each passing every gate. Each SHIP migrates one Ed25519 work item to a staged hybrid Ed25519 + ML-DSA-65 path.
- Several items correctly HOLD, on out-of-scope policies, a fixed wire format and an environment mismatch.
- Every SHIP bundle is signed with ML-DSA-65 and checks with a standalone verifier that third parties can run.
- A negative control: a correct hybrid patch paired with weak tests is refused. The gate HOLDs with 3 of 10 mutants surviving, one of them `strip-pqc-verify` (the ML-DSA-65 check deleted), and no bundle is signed ([`negative-control/`](negative-control/)).

What they do not show:
- runs with any model family other than Claude Opus 5.5
- more than one migrated item per successful run (most findings stayed unplanned)
- quantum protection at the default rollout setting
- independent review or an upstream merge

**Check the SHIP claims yourself.** The signed bundles, signer fingerprints and the standalone verifier (`tools/aegis-verify.py`, which needs only `pip install pqcrypto`) are published in this repository. [`verify/`](verify/) has the exact commands and their output (re-run 2026-12-10), plus two tamper checks showing the verifier fails on an edited bundle and on a wrong signer. Abridged output (full output in [`verify/`](verify/)):

```
$ python3 tools/aegis-verify.py bundle docs/demo/airlock-unattended/attestation-wi-7ddbab25.json \
    --trust 2215a5b9ac7d82f43668b2b25aba7f0d34bdb62072e16bf87225f6d622a0338b
  "signer_pinned": true,
  "ml_dsa_65_signature_over_bundle": true,
  "merkle_root_recomputed_matches": true,
  "verdict": "SHIP",
VERIFIED
$ python3 tools/aegis-verify.py bundle <copy with gate "killed" edited 9 -> 8> --trust 2215a5b9...338b
  "ml_dsa_65_signature_over_bundle": false,
FAILED
```

All artifacts are under `docs/demo/`. Raw local evidence for the agent-link runs is kept outside the repository (`evidence/`, git-excluded).

## Run 1: Riccardo8888/agent-link (unattended, 2026-12-06)

One Ed25519 work item reached SHIP with no human step between setup and SHIP. The second item correctly HOLD as out of scope, and 21 findings were left unplanned.

| | |
|---|---|
| Artifacts | `docs/demo/agent-link-unattended/` (README, `remediation-run.json`, `attestation-wi-7d4a5d2e.json`, `tool-calls.jsonl`, `submission.json`) · raw: `evidence/unattended-2026-12-06/` |
| Target | https://github.com/Riccardo8888/agent-link @ `1a5f69cd` |
| Model / harness | Claude Opus 5.5 as a fresh Claude Code subagent, driving Aegis through the MCP tool layer |
| Cost | 213,123 subagent tokens, 59 tool calls, 19.4 min agent time (14:06:56Z–14:26:59Z) |
| Items | 2 planned. `wi-7d4a5d2e` (Ed25519 → hybrid ML-DSA-65): **SHIP**, attempt 1. `wi-d48f73f8` (X25519): HOLD, out of scope. 21 findings unplanned. |
| Patch | +133 / −7 lines in `link/crypto.py`, `link/identity.py`; 18 findings in the item. New test: `tests/test_crypto_pqc_rollout.py` |
| Gate | Baseline 510 tests passing. Mutation **12/12 killed** (pin-mode 8, accept-all 1, skip-length-check 1, drop-pqc-sign 1, strip-pqc-verify 1). Standalone verifier VERIFIED. |
| Dependencies | `unpinned-resolved` (the repo has no lockfile, so the resolved set depends on when you resolve) |
| Rollout | Staged. Default mode `accept-both`, **`protection_at_default: none`** |
| Known defect | The signed `inventory.root` holds an absolute local path. It was published as-is; fixing it is a separate follow-up. |

## Run 1b: agent-link, one-command agent loop (2026-12-07, 3 runs)

Three runs of the agent loop from a single command. Two HOLD with a refusal; the third reached SHIP only after a human-declared suppression narrowed the item.

| | |
|---|---|
| Artifacts | `docs/demo/agent-link-one-command/` (`run1-hold/`, `run2-hold/`, `run3-ship/`) · raw: `evidence/agentloop-2026-12-07{,b,c}/` |
| Command | `aegis remediate --agent-loop --tool-mode json --provider openai-compat --sandbox docker` |
| Model | Claude Opus 5.5, answering through a loopback file relay (`relay_shim.py`) to the desktop session. Not an independent API process. |
| Runs 1–2 | **HOLD - refusal.** The model declined because the item included the relay join proof, which an external relay verifies as raw Ed25519 (a fixed wire format). |
| Run 3 | **SHIP on the 2nd patch attempt**, but only after a human added operator commit `02d2c331`: a signed `.aegis/suppressions.json` that keeps 2 relay-join findings out of the item. 16 findings migrated. Mutation 13/13. VERIFIED. |
| Time | 80 min wall clock. Model calls 353 s; the rest was sandboxed test and mutant runs. |

## Run 2: sneg55/airlock (unattended, 2026-12-09)

One Ed25519 work item reached SHIP: one file, 37 added lines. The first attempt HOLD on a Python version mismatch, one item HOLD on scope, one was never run, and 51 findings were left unplanned.

| | |
|---|---|
| Artifacts | `docs/demo/airlock-unattended/` (README, `remediation-run.json`, `attestation-wi-7ddbab25.json`, `escalations.jsonl`, `hold-on-python-3.12/`) |
| Target | https://github.com/sneg55/airlock @ `4663d54c` |
| Model / harness | Claude Opus 5.5 subagent, fresh context, MCP tool layer |
| Cost | 194,686 subagent tokens, 60 tool calls, 15.9 min agent time (12:49:23Z–13:05:32Z) |
| First attempt | Every item HOLD: airlock needs Python ≥3.13 and the default sandbox is 3.12 (`hold-on-python-3.12/`). Rerun on a pinned Python 3.13 image (fix in PR #75). |
| Items | 3 planned. `wi-7ddbab25`: **SHIP**, attempt 1. `wi-ff5f53da`: HOLD, scope (touches `conftest.py`, which is excluded). `wi-8844c294`: NOT REQUESTED (READY in preflight; never run, needs spend approval). **51 findings unplanned.** |
| Patch | +37 / −5 lines in one file, `src/executor/verify.py`; 7 findings. New test: `tests/test_executor_hybrid_verify.py` |
| Gate | Baseline 106 tests passing. Mutation **9/9 killed** (pin-mode 4, accept-all 3, skip-length-check 1, strip-pqc-verify 1). VERIFIED. |
| Dependencies | `locked-hashes` |
| Rollout | Staged. Default `accept-both`, **`protection_at_default: none`** |

## Supporting evidence added for this document

- **[`verify/`](verify/): re-verification.** The three SHIP bundles above were re-checked with the standalone verifier on 2026-12-10 (pqcrypto 1.0.0), and all three returned VERIFIED (exit 0). Two tamper checks both returned FAILED (exit 1): a copy of the airlock bundle with one signed field edited (`ml_dsa_65_signature_over_bundle: false`), and the untouched airlock bundle checked against the wrong signer (`signer_pinned: false`).
- **[`mutation-split.md`](mutation-split.md): what the mutants attack.** The SHIP totals are split into verification-logic mutants (4, 5 and 5) and staged-rollout `pin-mode` mutants (8, 8 and 4). `pin-mode` mutants check that each rollout mode, including the `classical` downgrade, is told apart, but they test the rollout switch rather than the cryptography.
- **[`negative-control/`](negative-control/): the gate refusing a weak result.** The real orchestrator, run in the Docker sandbox on a test fixture with a scripted model (no model called): the correct hybrid patch paired with weak tests. **HOLD** after 3 test attempts with 3 of 10 mutants surviving, including `strip-pqc-verify` (the ML-DSA-65 verification removed), and no bundle signed. The same patch with strong tests reaches SHIP with 10/10 killed. Re-run it with `python docs/demo/early-evidence/negative-control/run.py <out-dir>`.

## Known gaps

These are open, and later documents will report on them.

| Gap | Effect | Status |
|---|---|---|
| Single model family | Every SHIP used Claude Opus 5.5, as a Claude Code subagent or through a relay to the desktop session; no independent API-key run (the CLI key was out of credit) | Not yet run with another family |
| No upstream merge | No maintainer of either target has reviewed or merged these patches | Not yet offered upstream |
| `protection_at_default: none` | The staged default (`accept-both`) gives no quantum protection, and classical-only signatures stay accepted (a downgrade window) until operators switch to `sign-hybrid` and then `hybrid-only` | By design for safe rollout; the operator steps are listed in each run record |
| Absolute local path in signed `inventory.root` (agent-link 2026-12-06) | Leaks an operator path and hurts reproducibility | Disclosed. The published bundle is not re-signed, so it still matches what was published. |
| No per-mutant kill evidence | The records list each mutant and the totals, but not which test killed which mutant or each mutant run's output | Needs an engine change and re-runs |
| Narrow coverage | One item per successful run; 21 and 51 findings unplanned; X25519 out of scope | Expected at this stage |
| Environment brittleness | airlock first HOLD on Python version; Rust tests ran unsandboxed before PR #81 | Python fixed in PR #75; Rust fixed in PR #81 (merged) |
| No independent review | No outside cryptographer has reviewed the hybrid construction or the mutation operators | Not yet |

## Patterns across the runs

Limitations are in the table above. Three things the table does not cover:

1. **The hard cases HOLD rather than ship.** Fixed wire formats (the relay join proof, which an external relay verifies as raw Ed25519) and X25519 key exchange HOLD; the refusal is correct behaviour. The only one-command SHIP needed a human-declared suppression first.
2. **The gate does its job, within its limits.** 100% mutant kill on every SHIP (12, 13 and 9 mutants), every bundle verifies with the standalone tool, and the negative control shows the gate refusing weak tests. But `pin-mode` mutants make up 8/12, 8/13 and 4/9 of those totals, so much of each gate exercises the rollout-mode switch rather than the crypto checks (see [`mutation-split.md`](mutation-split.md)).
3. **Cost.** About 195–215k tokens and 16–20 min of agent time per single-item SHIP, plus 80 min wall clock for the one-command run (dominated by mutant test runs).

## What this adds up to

On two small repositories, the loop took specific Ed25519 work items to a staged hybrid patch that passed the existing tests, new differential tests and a 100% mutation gate, and produced bundles anyone can verify. On the cases it could not handle safely, it stopped. That is the extent of the claim. Wider coverage, other model families, upstream review and independent assessment are the next things to show, and the gaps above are the list we will report against.
