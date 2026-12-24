# 🛡️ Aegis-PQC

**Post-quantum cryptography (PQC) governance, CBOM and compliance evidence, decided by deterministic code.**

[NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) deprecates quantum-vulnerable public-key cryptography after **2030** and disallows it after **2035**; [OMB M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf) calls on US federal agencies to automate their cryptographic inventory and populate a central CBOM, and CNSA 2.0 sets the algorithms for national security systems.
Aegis-PQC inventories that cryptography across your repositories, ranks it by quantum risk, and exports it as a CycloneDX CBOM and SARIF code-scanning alerts without changing a line of your source.
When you choose to remediate, a change ships only after your tests and a 100% mutation gate pass, and every decision is recorded in ML-DSA-65-signed evidence that others can verify offline.

> **Core security invariant: the model proposes; deterministic code decides.** Discovery, the CBOM and SARIF use no model at all.

<div align="center">

[![CI](https://github.com/exocognosis/aegis-pqc/actions/workflows/ci.yml/badge.svg)](https://github.com/exocognosis/aegis-pqc/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB.svg?logo=python&logoColor=white)](pyproject.toml)
[![NIST FIPS 203 · 204 · 205](https://img.shields.io/badge/NIST-FIPS%20203%20%C2%B7%20204%20%C2%B7%20205-6f42c1.svg)](#which-standard-goes-where)
[![Status: v1.0](https://img.shields.io/badge/status-v1.0-brightgreen.svg)](#project-status)

[Quickstart](#quickstart) · [GitHub Action](#github-action) · [Architecture & Assurance](#architecture--assurance) · [Verify a demo](#verify-a-demo) · [How it works](#how-it-works) · [Verifying evidence](#verifying-evidence) · [Remediation](#assisted-remediation-the-model-is-untrusted) · [Runbook](docs/PILOT-RUNBOOK.md) · [Roadmap](docs/ROADMAP.md) · [Contributing](CONTRIBUTING.md)

</div>

---

## Why I built Aegis-PQC

I believe the move to post-quantum cryptography is the largest technical challenge in history. Public-key cryptography is
built into almost everything that computes, and the kinds in wide use today, such as RSA and elliptic curves, have to be
found and replaced before a large quantum computer can break them.

- **Trillions of lines of code.** COBOL alone is estimated at [775 to 850 billion lines in daily use](https://www.itwire.com/business-software/cobol-is-still-going-strong-survey.html), and it is one language among many.
- **Billions of devices.** There were about [21 billion active IoT connections in 2025](https://iot-analytics.com/number-connected-iot-devices/), before counting phones, PCs and servers.
- **A fixed deadline.** NIST deprecates the vulnerable algorithms after 2030 and [disallows them after 2035](https://csrc.nist.gov/pubs/ir/8547/final).
- **Too few people.** In a 2023 survey of 1,426 IT practitioners, the biggest challenges were [not enough time, money and expertise](https://digicert.com/news/digicert-global-study-preparing-for-a-safe-post-quantum-computing-future).

There are simply not enough human engineers to do this by hand in the time required. That is why I made Aegis-PQC: machines do
the searching and propose the changes, deterministic checks decide what is safe to ship, and people review the evidence.

<a id="fig-1"></a>

<div align="center">

![Block diagram of the Aegis-PQC pipeline in three panels: discovery (scan, rank, plan), optional remediation (propose, apply, test, mutation gate, attest or hold), and assurance (verify, re-anchor)](docs/assets/pipeline.svg)

</div>

**Fig. 1.** The Aegis-PQC pipeline. (a) Discovery inventories cryptography and never edits the scanned code. (b) Remediation, shown for
`aegis remediate`, is optional; the dashed block is untrusted, and the heavy block is the gate, where the tests must catch every
non-equivalent mutant. (c) Anyone can verify a signed bundle offline, and existing signed records can be re-anchored under
post-quantum signatures. HNDL: harvest now, decrypt later. TNFL: trust now, forge later.

## Quickstart

Start with discovery. It needs no model, no API key and no signing key, and it never edits the code it scans: it only
writes reports to the output path you choose.

```bash
pip install "git+https://github.com/exocognosis/aegis-pqc"   # Python 3.11+

aegis scan path/to/your/repo --out aegis-report         # inventory, migration plan, REPORT.md, SARIF 2.1.0
aegis dashboard path/to/your/repo --out dashboard.html  # self-contained HTML + CycloneDX 1.6 CBOM (dashboard-cbom.json)
aegis cbom path/to/your/repo --out cbom.json            # the CBOM alone; --for dependency-track to upload it there
```

| Output | For |
|---|---|
| `aegis-report/REPORT.md`, `dashboard.html` | Security leadership: exposure and a ranked migration plan |
| `cbom.json`, `dashboard-cbom.json` | CBOM or asset-inventory tooling (CycloneDX 1.6) |
| `aegis-report/aegis.sarif` | GitHub code scanning or any SARIF 2.1.0 consumer |
| `aegis-report/inventory.json`, `attestation-bundle.json` | Audit: the hashed inventory (signed if you have run `aegis keygen`) |

To cover a fleet, scan each checkout, or add the [GitHub Action](#github-action) to each repository:

```bash
for repo in checkouts/*/; do aegis scan "$repo" --out "aegis-reports/$(basename "$repo")"; done
```

Or with Docker:

```bash
# from a clone of this repository
docker build -t aegis-pqc .
# from the repository to scan; its source is mounted read-only
mkdir -p aegis-report && docker run --rm --user "$(id -u)" -v "$PWD:/src:ro" -v "$PWD/aegis-report:/out" aegis-pqc scan /src --out /out
```

<details>
<summary><b>Example output</b> (from <code>examples/vuln-sample</code>, excerpt)</summary>

```text
Findings: 17  |  Harvest-now-decrypt-later exposures: 10  |  Trust-now-forge-later exposures: 13 (long-lived: 2)

## Migration plan
- [P0 - TNFL-long-lived] X.509 / ASN.1 x2 -> Hybrid X.509: ML-DSA-65 end-entity (FIPS 204), SLH-DSA root/offline CA (FIPS 205)
- [P0 - HNDL + TNFL] ECDSA/ECDH x4 -> ML-DSA-65 / ML-KEM-768 hybrid
- [P0 - HNDL + TNFL] RSA x3 -> ML-DSA-65 (sign) / ML-KEM-768 (enc)
- [P0 - HNDL] X25519/ECDH x2 -> Hybrid X25519 + ML-KEM-768
```

Published samples from an earlier version, so counts differ: [report](docs/demo/scan-report.md),
[dashboard](docs/demo/dashboard.html) (download and open it locally).

</details>

### GitHub Action

```yaml
permissions:
  contents: read
  security-events: write   # only needed for upload-sarif
steps:
  - uses: actions/checkout@v7
  - uses: exocognosis/aegis-pqc@66e913a0c1480ce4b346389daff1e8a6b79fbc02   # main, 2026-12-19
    with:
      path: .
      name: My Service
      upload-sarif: true
```

Uploads `aegis-report/`, `aegis-dashboard.html` and a CycloneDX CBOM as a build artifact. With `upload-sarif: true`,
findings also appear as code-scanning alerts, with stable finding IDs as fingerprints. Leave it out (the default is
`false`) to get the artifact only. Known findings can be baselined or suppressed: [docs/SUPPRESSIONS.md](docs/SUPPRESSIONS.md).

## Architecture & Assurance

The system is split into a deterministic plane and an advisory (model-driven) plane, and CI tests the boundary
([ADR 0001](docs/adr/0001-deterministic-core.md)). Each artifact below can be inspected or re-run.

| Artifact | What it gives you | What it does not claim |
|---|---|---|
| [`core/`](core/) | Rust policy engine. The `aegis-core` binary has no LLM and no network crates; the opt-in prober, `aegis-probe`, is a separate binary. Policy checks fail closed (exit 0 compliant, 1 violation, 2 error); algorithm matrix with FIPS and CNSA 2.0 flags; byte-stable CBOM and SARIF. | It runs the line-rule scan only. The Python engine behind `aegis scan` is the fuller scanner, and the mutation gate also lives in Python. |
| [`formal/`](formal/) | A ProVerif model of hybrid key-exchange negotiation, re-run in CI against [expected results](formal/expected.txt). Against a quantum attacker who can forge classical signatures, a client that *requires* hybrid is not downgraded; one that only *prefers* it can be. | It models the protocol shape, not the Aegis code or your deployment. |
| [`docs/MEASUREMENTS.md`](docs/MEASUREMENTS.md) | Published scanner accuracy. Confirmed findings on the held-out corpus: **precision 0.94, recall 0.83** in the last independent measurement. The current scanner scores 0.96 / 0.82, but that corpus is no longer unseen. CI fails if the numbers drift. | A recall of 0.82 means some usage is missed. Treat the inventory as a strong start, not proof of absence. |
| [`docs/OSS-PQC-BENCHMARK.md`](docs/OSS-PQC-BENCHMARK.md) | A scan of 46 pinned open source projects, with a sample of findings labelled real or false by an AI model (not reviewed by a person). | Not a ranking of project security. In the sample of 160 ranked findings, 32% are clearly quantum-vulnerable cryptography, 46% depend on run-time TLS, certificate or key choices, and **22% are false positives**. |
| [`docs/ATTESTATION-FORMAT.md`](docs/ATTESTATION-FORMAT.md) | An open evidence spec: findings and plan steps committed in an RFC 6962 Merkle tree (SHA3-256), signed with ML-DSA-65, checked by a [single-file verifier](tools/aegis-verify.py). | A valid signature shows which key signed, not who holds it. Pin fingerprints out of band. |
| [`aegis/dsse.py`](aegis/dsse.py) | [in-toto Statement v1 in a DSSE envelope](#verifying-evidence), for supply-chain policy tooling. | Envelopes are signed with a local key file; the KMS backend does not sign them. |
| [AWS KMS signing](docs/PILOT-RUNBOOK.md) | Evidence bundles signed by an `ML_DSA_65` key that stays in KMS ([setup](#verifying-evidence)). | Covers bundles, not DSSE envelopes. |
| [`docs/audit/`](docs/audit/) | [Threat model](docs/audit/THREAT-MODEL.md), [audit checklist](docs/audit/AUDIT-CHECKLIST.md) with a command per claim, and a [dependency manifest generator](scripts/gen-dependency-manifest.py). | No third-party certification. |

**Compliance scope.** Aegis produces evidence for a compliance program; it does not certify compliance, and its default
crypto library is not CMVP-validated. Default migrations use hybrid ML-KEM-768 and ML-DSA-65, which are **not** CNSA 2.0
parameter sets. `aegis remediate --security-level L5` selects ML-KEM-1024 and ML-DSA-87, but a hybrid with X25519 or
Ed25519 is still not itself CNSA 2.0 compliant. CNSA 2.0 also does not name SLH-DSA (it uses LMS/XMSS for firmware and
software signing), and Aegis signs its own evidence with ML-DSA-65. M-26-15 does not apply to national security systems.

## Verify a demo

You can check a signed SHIP decision offline, without trusting or installing Aegis. This one covers a real open-source
repository, [Riccardo8888/agent-link](https://github.com/Riccardo8888/agent-link) @ `1a5f69cd`, moved from Ed25519 to
hybrid Ed25519 + ML-DSA-65. An external coding agent proposed the patch; Aegis gated it and signed the result:
[`attestation-wi-7d4a5d2e.json`](docs/demo/agent-link-unattended/attestation-wi-7d4a5d2e.json). Verify it from a clean
checkout. You need Python 3.11+ and `git`; Aegis itself is not installed.

```sh
git clone https://github.com/exocognosis/aegis-pqc && cd aegis-pqc
python3 -m venv /tmp/aegis-verify && /tmp/aegis-verify/bin/pip install -q 'pqcrypto==1.0.0'
/tmp/aegis-verify/bin/python -I tools/aegis-verify.py bundle docs/demo/agent-link-unattended/attestation-wi-7d4a5d2e.json \
  --trust 3ef25ff308eda85725c86093460a608f16a9ef1fbdde594598e1f6db603f883d \
  --require-scope 08812d8e652db613909b29ba088d4300209b1e742138ab5b6e833ae909a1c4cd \
  --min-mutation-score 1.0 --max-equivalent 0 --min-mutants 10 \
  --base-commit 1a5f69cd --require-rollout staged
```

Success: the last line is `VERIFIED` and the exit code is 0. The JSON above it shows `"verdict": "SHIP"`, every check
`true`, and `"scope_override": false`. Any failed check prints `FAILED` with exit code 1. Try `--trust` with any other
fingerprint, or edit a signed value in the bundle (for example `"killed": 12` to `11`): both print `FAILED`.

What `VERIFIED` proves (it checks signed records; it does not re-run the tests or fetch agent-link):

| Output key | Meaning |
|---|---|
| `signer_pinned`, `ml_dsa_65_signature_over_bundle` | An ML-DSA-65 (FIPS 204) signature by the key you pinned covers the entire canonical bundle: verdict, gate results, hashes, tool version, time. A key embedded in the bundle is never trusted on its own. |
| `inventory_hash_matches`, `plan_hash_matches`, `merkle_root_recomputed_matches` | The findings and plan steps hash to the signed values and recompute to the signed RFC 6962 Merkle root. |
| `verdict`, `policy_mutation_score`, `policy_max_equivalent`, `policy_min_mutants` | The signed verdict is SHIP and the signed gate result meets your thresholds: 12 of 12 mutants killed, none equivalent. Each mutant removes or bypasses part of the post-quantum path, so the gate recorded that the tests catch that. |
| `required_scope_matches`, `policy_base_commit`, `policy_rollout` | The signed scope hash, base commit (`1a5f69cd`) and rollout mode (`staged`) match your pins. |

What it does not prove: the pinned fingerprint is published in this repository, so the check shows the bundle is intact
and was produced by that key, not who holds the key. It does not by itself tie the bundle to source code; each demo's
`retree.py` rebuilds the signed base and head tree hashes (that step needs Aegis installed).

More signed runs, each with the same one-command check at the top of its README:

| Demo | Target | Migration | Gate | Verify |
|---|---|---|---|---|
| [agent-link, unattended](docs/demo/agent-link-unattended/) | agent-link @ `1a5f69cd` | Ed25519 → Ed25519 + ML-DSA-65 | 12/12 | the command above |
| [airlock, HOLD policy](docs/demo/airlock-hold-policy/) | [sneg55/airlock](https://github.com/sneg55/airlock) @ `4663d54c` | Ed25519 → Ed25519 + ML-DSA-65, plus a signed HOLD | 14/14 | [command](docs/demo/airlock-hold-policy/#verify-in-one-minute) |
| [foundation-protocol, X25519](docs/demo/foundation-protocol-x25519/) | [FoundationAgents/foundation-protocol](https://github.com/FoundationAgents/foundation-protocol) @ `2ea04c25` | X25519 → X25519 + ML-KEM-768 (FIPS 203) | 8/8 | [command](docs/demo/foundation-protocol-x25519/#verify-in-one-minute) |

Also signed and verifiable: [airlock, first unattended run](docs/demo/airlock-unattended/) and
[agent-link, one command](docs/demo/agent-link-one-command/). Runs that stopped for a human instead of shipping are
published too, for example [cristalhq/jwt](docs/demo/jwt-go-escalation/).

## What it does

Discovery stands on its own. Fixing and proving are there when you want to go past a backlog:

1. 🔍 **Find.** Inventory RSA, ECDSA, Ed25519, X25519/ECDH, DH, weak hashes and TLS usage across Python, Go, Rust, JS/TS, Java and C/C++, ranked by two quantum risk axes.
2. 🔧 **Fix.** Rewrite supported code to **hybrid** classical + PQC (ML-KEM-768, ML-DSA-65) behind the same public API, with differential tests against the original.
3. ✅ **Prove.** Ship only when a **mutation gate** shows the tests catch the fix being removed. Every run produces an ML-DSA-65-signed attestation bundle that anyone can verify against a pinned key.

**Open source, given away on purpose.** Aegis-PQC is free software under the Apache License 2.0. Use it, fork it, embed it, host it, sell products built on it, and contribute back if you want to. No commercial license, no contributor license agreement, and no permission needed. The transition to post-quantum cryptography is public infrastructure work, and this tool is public infrastructure.

## How it works

[Fig. 1](#fig-1) shows the full pipeline. The tables below cover what it ranks, which standards it maps to and which
migrations it supports.

### Two risk axes

| Axis | Threat | What breaks | Fix |
|---|---|---|---|
| **HNDL**: harvest now, decrypt later | Recorded traffic is decrypted once a quantum computer exists | Confidentiality: key exchange, encrypted data | Hybrid X25519 + ML-KEM-768 |
| **TNFL**: trust now, forge later | Classical signatures become forgeable | Authenticity: certificates, audit logs, releases, ledgers | Hybrid signatures now, and **re-anchor** long-lived evidence while the classical signature still holds |

### Which standard goes where

| Use | Algorithm | Standard |
|---|---|---|
| Key establishment | ML-KEM-768 | FIPS 203 |
| General signatures and bundle signing | ML-DSA-65 | FIPS 204 |
| Long-lived signatures (root CA, firmware, code signing, re-anchors) | SLH-DSA-SHA2-128f | FIPS 205 |

### Supported migration patterns

| Pattern | Language | From → To | Gate |
|---|---|---|---|
| `PY-ED25519-001` | Python | Ed25519 → Ed25519 + ML-DSA-65 | pytest + 3 mutants |
| `PY-X25519-001` | Python | X25519 → X25519 + ML-KEM-768 | pytest + 3 mutants |
| `GO-ED25519-001` | Go | Ed25519 → Ed25519 + ML-DSA-65 | `go test` + 3 mutants |
| `GO-X25519-001` | Go | X25519 → X25519 + ML-KEM-768 | `go test` + 3 mutants |
| `RS-ED25519-001` | Rust | Ed25519 → Ed25519 + ML-DSA-65 | `cargo test` + 3 mutants |

`--crypto-backend` picks the library the emitted code calls:

| Language | Default | Alternative |
|---|---|---|
| Python | `pqcrypto` | `pyca` (pyca/cryptography ≥ 48), or `auto`: `pyca` when it is installed (`migrate` only) |
| Go | `stdlib` (`crypto/mldsa` on Go 1.27+, `crypto/mlkem`) | `circl` (ML-DSA only) |
| Rust | `rustcrypto` | `aws-lc-rs` |

```bash
aegis migrate    examples/py-token-service out/py  --crypto-backend pyca
aegis migrate-go examples/go-token-service out/go            # Go 1.27 standard library
aegis migrate-go examples/go-key-exchange  out/kex
aegis migrate-rs examples/rs-token-service out/rs  --crypto-backend aws-lc-rs
```

## Verifying evidence

Bundles are signed with ML-DSA-65 over the **entire** canonical bundle: verdict, mutation-gate result, inventory and plan hashes, tool version and time. Findings and plan steps are committed in an RFC 6962 Merkle tree. A verifier only accepts a signer whose fingerprint you pinned; a key embedded in a bundle proves nothing on its own. The format is specified in [docs/ATTESTATION-FORMAT.md](docs/ATTESTATION-FORMAT.md), so you can write your own verifier.

To check a published bundle with no Aegis install, see [Verify a demo](#verify-a-demo). For your own runs:

```bash
aegis keygen --show                                      # fingerprints to publish
python -I tools/aegis-verify.py bundle out/run/tree/.aegis/attestations/<bundle>.json --trust <fingerprint>   # standalone, needs only pqcrypto
# pinned-key flow and known-good / known-bad bundles: examples/verify/README.md
aegis reanchor evidence.log                              # countersign under FIPS 204 + FIPS 205 (add --tsa URL for an RFC 3161 token)
aegis reanchor verify evidence.log.anchor.json evidence.log --trust <ml-dsa-fp> --trust <slh-dsa-fp> [--tsa-trust <tsa-cert-sha256>]
aegis reanchor-artifact sbom.cdx.json --sig sbom.cdx.json.sig --classical-key vendor.pub.pem --classical-trust <ed25519-fp>  # re-anchor a signed customer artifact (docs/REANCHOR-ARTIFACT-DEMO.md)
```

**Guides:** [Staged rollout](docs/STAGED-ROLLOUT-GUIDE.md) (three phases, framing, column sizes) and [Enterprise integrations](docs/ENTERPRISE-INTEGRATIONS.md) (Dependency-Track, Sigstore/in-toto in GitHub Actions, AWS KMS).

To hand evidence to in-toto/DSSE tooling, wrap a run record: `aegis export-dsse out/run.json` writes a DSSE envelope (in-toto Statement v1, predicate = the signed Aegis bundle, envelope signed with ML-DSA-65 by the same pinned key); `aegis verify-dsse out/run.dsse.json --trust <fingerprint>` checks both signatures.

For production signing, keep the key in AWS KMS: `AEGIS_SIGNER=kms`, `AEGIS_KMS_KEY_ID=...`, key spec `ML_DSA_65`. Install it with `pip install "aegis-pqc[kms] @ git+https://github.com/exocognosis/aegis-pqc"`; `aegis kms-check` reports whether the setup is ready ([runbook](docs/PILOT-RUNBOOK.md)). DSSE envelopes need a local key file.

There is no tagged or PyPI release yet, so install from the repository. The release workflow is set up to build and Sigstore-sign PyPI releases, with a CycloneDX SBOM attached; see [docs/RELEASING.md](docs/RELEASING.md#verifying-a-release-users) to verify one once published.

Evaluating Aegis on your own codebase, or contributing to it? Start with the runbook, [docs/PILOT-RUNBOOK.md](docs/PILOT-RUNBOOK.md): install, keys, model providers, scan, remediate, verify, and HOLD reasons. `tools/pilot-dryrun.sh` runs the whole flow offline, with a recorded model run, so you can see a full run before touching real code.

Container images (`ghcr.io/exocognosis/aegis-pqc`, `ghcr.io/exocognosis/aegis-sandbox-python`; linux/amd64 + arm64) are built by the container workflow, which cosign-signs them with SBOM and provenance attestations. For networks that block package downloads, `tools/make-offline-bundle.sh` builds a checksummed bundle (wheelhouse + optional images) that installs with no network: see [docs/OFFLINE-INSTALL.md](docs/OFFLINE-INSTALL.md).

## Assisted remediation: the model is untrusted

Remediation is optional and separate from discovery. When no template fits, `aegis remediate` can ask a language model
to propose a patch and tests. Aegis treats that output as untrusted input: the model cannot approve its own work, sign
evidence or change a verdict.

| Control | What it enforces |
|---|---|
| Read-only tools | With `--agent-loop`, the model can only read the repository. The tools refuse `.git`, `.aegis`, symlinks and well-known secret files. Without it, the model gets no tools. |
| Secret redaction | Known secret patterns are redacted before a prompt is sent. This is pattern-based, so it can miss unusual formats. |
| Guarded applier | Allowed paths only; no edits to existing tests or CI. The model never writes to the tree directly. |
| Network-isolated sandbox | Tests run in a container with `--network none`. Dependencies are fetched beforehand, through an allowlisting proxy. |
| Mandatory 100% mutation gate | Every non-equivalent mutant that weakens the post-quantum path must be caught by the tests. No flag turns this off. |
| Signed provenance | Each model call is hashed into the signed bundle. Anything short of a pass is HOLD, with a reason. |

If you drive Aegis from your own agent over MCP, that agent's file access and prompts are under your control, not
Aegis's. The applier, sandbox, mutation gate and signing still apply to what it submits.

Expect HOLDs: the latest recorded model qualification (Claude Opus 5.5, scope v2, 2026-12-12) matched **6 of 15** expected
outcomes (single-shot, indicative; [measurements](docs/MEASUREMENTS.md)). A person should review every patch, including those marked SHIP.

**One setup line, then one command. A signed SHIP or a precise HOLD.** There are two ways to drive it. Nothing is installed on the repository's servers, and the
model is yours. The sandbox, the 100% mutation gate and the signed attestation are always on; no flag turns them off.

```bash
pip install "aegis-pqc[agents,mcp] @ git+https://github.com/exocognosis/aegis-pqc"
aegis setup path/to/your/repo   # once: signing key if none, matching sandbox
```

`aegis setup` creates the bundle signing key only if you have none and prints its fingerprint (verifiers pin it). It
builds the sandbox image whose Python matches the repository (or the Rust image), and runs pick that image per
repository, so nothing needs exporting. Then pick a driver:

```bash
# Your model, Aegis drives the loop (any provider, hosted or local: docs/INFERENCE.md)
aegis remediate path/to/your/repo --out out/run --agent-loop --provider anthropic

# Your coding agent drives (Claude Code shown; any MCP client works: docs/MCP.md)
claude mcp add aegis-pqc -- aegis mcp --workspace /abs/path/to/your/repo
```

`aegis remediate` runs the zero-token preflight first: if no item can ship (no signing key, a Python mismatch,
failing baseline tests), it prints the HOLDs, writes them to `out/run/preflight/preflight.json` and calls no model.
Otherwise it runs only the READY items, and every one ends as SHIP (a signed bundle in
`out/run/tree/.aegis/attestations/`, checked with `aegis verify-bundle <bundle> --trust <fingerprint>`) or HOLD with
a machine-readable reason. That run's `out/run/remediation-run.json` is signed either way (`aegis verify-run`), and
each of its HOLDs goes to `out/run/escalations.jsonl` with what an agent may do next (`retry`, `change` or `stop`). Over MCP, the agent calls
`aegis_preflight`, then `aegis_context` and `aegis_qualify_patch` per item, and gets the same verdicts. Across many
repositories it pulls work with `aegis_fleet_claim`. For the full relying-party checks (scope, mutation score, base
commit, rollout), use the standalone verifier `tools/aegis-verify.py`; see [Verifying evidence](#verifying-evidence).
Published runs on real repositories, with the command to verify each: [Verify a demo](#verify-a-demo).

### Model providers and options

```bash
aegis remediate path/to/your/repo --out out/run --provider anthropic   # or bedrock, vertex, foundry, openai, gemini, ollama, openai-compat
```

- **Your model, your account.** Claude API, Amazon Bedrock, Google Vertex AI, Microsoft Foundry, or any
  OpenAI-compatible endpoint (vLLM, Ollama, a gateway). Credentials stay in the provider's own SDK.
- **Guarded by code.** Every patch goes through the guarded applier (allowed paths only, no
  edits to existing tests or CI, no lost findings), your own tests and the model's new tests in a network-less
  sandbox, and a mutation gate derived from the patch. Anything short of that is HOLD, with a reason.
- **Agent loop (optional).** `--agent-loop` lets your model explore the repository with read-only tools before it
  submits; `--tool-mode json` covers models without native tool calling (for example a local model via Ollama). The
  gates are unchanged, and the model never writes to the tree directly: its submissions go through the same guarded
  applier. Each turn of an item that SHIPs is a signed `agent_turn` leaf (hashes, not raw text); an item that HOLDs
  keeps its turns in the run record. The tools refuse `.git`, `.aegis`, symlinks and well-known secret files. See [docs/INFERENCE.md](docs/INFERENCE.md#agent-loop-bring-your-own-model).
- **Deterministic first.** When a template fits, it is tried before the model.
- **Large files** are sent as excerpts around each finding instead of HOLDing.
- **Signed provenance.** Each model call is a leaf in the signed bundle: provider, model requested and answered,
  prompt and response hashes, redaction count and endpoint host. Secrets are redacted before anything is sent.
- **No API? Replay.** `--answers DIR` replays a recorded answer book with no network, for audits and air-gapped
  evaluation. `aegis qualify` scores a model on fixtures with known answers before you trust it.
- **Bring your own agent.** `aegis mcp` lets Claude Code, Cursor or any MCP client write the patch, while Aegis
  runs the same gate and signs the result ([docs/MCP.md](docs/MCP.md)).
- **Fleet rollout.** `aegis fleet` orders the staged rollout across many repositories and tracks it in a signed
  ledger ([docs/FLEET.md](docs/FLEET.md)). `aegis remediate` and every other command never push or open a pull
  request; the one exception is `aegis fleet next --execute` (or `aegis mcp --fleet-execute`), which does so only with
  your own `gh` login.

Details, data handling and limits: [docs/INFERENCE.md](docs/INFERENCE.md).

### Use it from your coding agent (MCP)

`pip install "aegis-pqc[mcp] @ git+https://github.com/exocognosis/aegis-pqc" && aegis setup <repo>`, then `claude mcp add aegis-pqc -- aegis mcp --workspace <repos>`:
Claude Code, Cursor or any MCP client can scan, plan, submit a patch and tests, and get a signed SHIP only when the
sandboxed mutation gate passes. See [docs/MCP.md](docs/MCP.md).

Worked example: an unattended agent run on a real open-source repository, with a signed SHIP bundle you can verify and
the steps to reproduce it, is in [docs/demo/agent-link-unattended/](docs/demo/agent-link-unattended/README.md). The
verify command is in [Verify a demo](#verify-a-demo).

### Run a full migration, end to end (no model)

Template migrations are fully deterministic. `migrate` runs the target's own tests outside the sandbox, so use it only on
code you trust.

```bash
git clone https://github.com/exocognosis/aegis-pqc && cd aegis-pqc
pip install -e .

aegis keygen                                            # creates your signing keys and prints their fingerprints
aegis migrate examples/py-token-service out/py          # refactor -> tests -> mutation gate -> signed bundle
aegis verify-bundle out/py/aegis-run.json --trust <fingerprint>
```

```text
Baseline tests pass: True
  mutant downgrade-strip-ml-dsa-verify: KILLED
  mutant bitflip-signature-slice: KILLED
  mutant accept-all-verify: KILLED
Mutation gate: PASSED (3/3)
Bundle: verdict SHIP | signature SIGNED
```

## Benchmarks

Measured with `aegis bench` on an arm64 macOS laptop ([raw](docs/demo/benchmarks.json)):

| Operation | Size | Median |
|---|---|---|
| ML-KEM-768 encapsulate | 1,184 B public key | 0.03 ms |
| ML-DSA-65 sign / verify | 3,309 B signature | 4.1 / 4.2 ms |
| SLH-DSA-SHA2-128f sign | 17,088 B signature | 7.0 ms |
| Hybrid Ed25519 + ML-DSA-65 | 3,373 B signature (vs. 64 B Ed25519) | n/a |

## Project status

Aegis-PQC is **v1.0**. Be clear about what it does and doesn't do today:

- The scanner combines line rules with a binding pass: Python `ast`, and tree-sitter for Go, Rust, TypeScript, JavaScript, Java, C, C++ and C#. Expect some false positives on TLS and curve-name mentions; measured precision and recall are in [docs/MEASUREMENTS.md](docs/MEASUREMENTS.md).
- `migrate` covers the five template patterns above, on services shaped like those in `examples/`. `remediate` handles other code with a model ([docs/INFERENCE.md](docs/INFERENCE.md)); its built-in scope (`pilot-v6`) is Ed25519 in Python, Rust (ed25519-dalek) and Go (crypto/ed25519), Python X25519 key agreement (to X25519+ML-KEM-768), and Python pyca/cryptography RSA and ECDSA signatures (staged, hybrid with ML-DSA-65; RSA encryption, ECDH and standard formats such as JWT or X.509 are held for a person), and a person reviews every patch. Rust tests run in the Rust sandbox image (`aegis sandbox build --rust`, picked automatically for a Cargo repo) with `--network none`, against crates that `cargo vendor` fetched beforehand through the allowlisting proxy (crates.io only); Go tests run the same way in the Go image (`aegis sandbox build --go`) against a read-only module cache filled from proxy.golang.org.
- **Crypto libraries.** Aegis uses `pqcrypto` itself (bundle signing, the standalone verifier), and it is the default for Python output. It implements the FIPS 203/204/205 algorithms but is **not** CMVP-validated: treat it as a library for standalone verification and prototyping. For production, emit one of the native, FIPS-**capable** targets:

  | Target | Validated module it can run on | What your build must do |
  |---|---|---|
  | Go 1.27 stdlib | Go Cryptographic Module v1.26.0, CMVP [#5581](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581) | Go 1.27.5+, build with `GOFIPS140=v1.26.0` |
  | `pyca/cryptography` ≥ 48 | An OpenSSL FIPS provider that covers ML-DSA and ML-KEM | Build `cryptography` against that OpenSSL; the PyPI wheels contain no FIPS module |
  | `aws-lc-rs` 1.20 | AWS-LC 4, CMVP [#5595](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5595) and [#5596](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5596) | Build with `--features fips` (needs CMake and Go); the default build is not the FIPS module |

  FIPS-capable is not FIPS-validated: a certificate covers one module version on listed platforms, and Aegis does not check yours. The templates also derive the ML-DSA key from the existing service seed; if your policy needs module-generated keys, pass your own seeds to the hybrid signer. X25519 is not an approved algorithm, and Go refuses it under `GODEBUG=fips140=only`. Aegis makes no compliance-certification claims.
- `migrate` runs the target tree's own test suite. Only run it on code you trust, or inside a sandbox.
- `remediate` and `qualify` run the target's tests in a Docker sandbox in two phases:
  1. **Resolve** (network on): the repository's declared Python dependencies are installed into a cache.
     - Sources: `uv.lock`, `poetry.lock`, `requirements*.txt`, static `pyproject.toml` dependencies.
     - Only the generated requirements file is mounted. Repository code never runs, and only wheels are installed.
     - Packages come from the index set by `--index-url` (default PyPI). The repository cannot choose an index.
     - The container sits on an isolated network. Its only way out is an allowlisting proxy to the index hosts (default `pypi.org`, `files.pythonhosted.org`; add more with `--egress-host`).
     - A resolve over `--deps-max-resolve-gib` (default 2) HOLDs. The cache is LRU-evicted above `--deps-cache-max-gib` (default 20), and entries in use are never evicted.
     - A dependency with no wheel (sdist-only) HOLDs, and the reason names it.
     - `--require-hashes` is used when the lock has hashes.
  2. **Test** (`--network none`): runs against the cache, mounted read-only.

  The resolved set and its SHA3-256 are bound into the signed bundle. A repository whose dependencies cannot be resolved safely is HOLD, with the reason. Related options: `--deps-cache`, `--require-locked-deps`, `--no-resolve-deps`.
- Re-anchor timestamps come from the signer's own clock. `--tsa URL` adds an RFC 3161 token over the signed payload; verifiers pin the TSA certificate (`--tsa-trust <sha256>`) and `--anchored-not-after` then uses the TSA genTime. The token is optional and unsigned; pass `--require-tsa` (implied by `--anchored-not-after` with a pinned TSA) so a stripped token fails instead of falling back to the signer's clock. There is no transparency-log option yet, and no TSA chain or revocation check: the pin is the trust root.

## Repository layout

```text
aegis/                 engine: scanner, planner, refactorers, mutation gate, attestation, CLI
aegis/inference/       model port and adapters (Claude platforms, OpenAI-compatible, answer book), redaction
aegis/remediate/       remediation orchestrator: work items, context, guarded patching, mutants, rule-first
formal/                ProVerif downgrade model and expected results
tools/aegis-verify.py  standalone single-file verifier
tools/pilot-dryrun.sh  offline end-to-end dry run (docs/PILOT-RUNBOOK.md)
tools/oss_benchmark.py scan of pinned open source repositories (docs/OSS-PQC-BENCHMARK.md)
tools/measure.py       published scanner precision/recall and remediation numbers (docs/MEASUREMENTS.md)
docs/FLEET.md          fleet planner: manifest, operator key, unlock rules, ledger
core/                  Deterministic Core (Rust): scan, policy check, exit codes (ADR 0001)
examples/              reference services used by the migration patterns
docs/                  spec, roadmap, demo output
tests/                 unit + adversarial trust-model tests
```

## Contributing

New detection rules, migration patterns and real-world false-positive reports are all welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). No contributor license agreement is required: by contributing, you license your contribution under Apache-2.0. Questions and ideas belong in [GitHub Discussions](https://github.com/exocognosis/aegis-pqc/discussions), bugs and false positives in [Issues](https://github.com/exocognosis/aegis-pqc/issues), and code in pull requests. Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License

Aegis-PQC is **open source** under the [Apache License 2.0](LICENSE).

- Free to use, copy, modify and distribute, including in production and for commercial purposes.
- Free to fork, embed and host, including offering products and services built on it to third parties.
- The license includes an explicit patent grant from contributors, which matters for cryptography software.
- No commercial license and no contributor license agreement are required.
- The whole project is covered, including the engine, the standalone verifier ([`tools/aegis-verify.py`](tools/aegis-verify.py)) and the [attestation format spec](docs/ATTESTATION-FORMAT.md), so anyone can check Aegis evidence and build their own tooling on it.

Earlier versions were published under the Business Source License 1.1. From this change forward, Aegis-PQC is Apache-2.0. That earlier license still governs copies of those earlier versions as originally published, and it does not restrict this or later Apache-2.0 releases.
