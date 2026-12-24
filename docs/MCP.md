# Aegis-PQC as an MCP server

`aegis mcp` exposes Aegis to an external coding agent (Claude Code, Cursor, Codex, any MCP client) over the Model
Context Protocol, stdio transport. The agent is the reasoning and editing layer: it writes the hybrid post-quantum patch
and the differential tests for one work item. Aegis is the verifier and signer, exactly as when it drives a model
itself: the guarded patch applier, the repository's tests and the agent's tests in the `--network none` sandbox, the
patch-derived mutation gate, and an ML-DSA-65-signed bundle that says SHIP only when the gate passes.

## Install and connect

```bash
pip install "aegis-pqc[mcp] @ git+https://github.com/exocognosis/aegis-pqc"
aegis setup /path/to/a/repo        # once: signing key if none (or AEGIS_SIGNER=kms), the repo's sandbox image
```

Claude Code:

```bash
claude mcp add aegis-pqc -- aegis mcp --workspace /path/to/repos
```

Cursor and other clients (`mcp.json`):

```json
{"mcpServers": {"aegis-pqc": {"command": "aegis", "args": ["mcp", "--workspace", "/path/to/repos"]}}}
```

Remediation runs tests in the Docker sandbox, so Docker must be available. The sandbox image is `--image`, else
`AEGIS_SANDBOX_IMAGE`, else, per repository, the local image `aegis setup` built for that repository's Python (the
Rust image for a Cargo workspace), else the published image. On start the server logs one
readiness line to stderr: the signer fingerprint (or that `aegis setup` is needed) and the image it will use.

## Tools

| Tool | What it does |
|---|---|
| `aegis_scan(path, limit)` | Inventory: counts, ranked findings (stable IDs, confidence, HNDL/TNFL), paths to `inventory.json` and SARIF under `.aegis/mcp/scan/` |
| `aegis_plan(path)` | Work items and their eligibility under the pilot scope, attempts used, and why other findings are not planned |
| `aegis_preflight(path)` | Before any patch is written, and without using an attempt: the bundle signer, eligibility, uncommitted changes, dependency resolution (including the sandbox Python version) and the baseline tests. Each item is `READY` or a HOLD with `hold_kind`, `explanation`, `action` and `next_step`. Writes `.aegis/mcp/preflight/preflight.json`. Dependency resolution can take minutes the first time; the cache it fills is reused by `aegis_qualify_patch` |
| `aegis_context(path, work_item)` | The task, files, allowed paths and dependencies, a seed example, the patch and tests JSON schemas, and the requirements the gate enforces |
| `aegis_qualify_patch(path, work_item, diff, test_files, rationale, ...)` | Applies the agent's unified diff with the guarded applier, runs the existing and new tests in the sandbox and the mutation gate, and signs. Returns SHIP with the attestation path, or HOLD with deterministic feedback to revise |
| `aegis_verify(record, trusted, max_baseline_failures=0)` | Verifies a signed record or bundle against pinned signer fingerprints (required): the signature and pin, plus the inventory, plan and Merkle hashes recomputed from a run record. A format 1.4 bundle (tests that already failed before the patch, tolerated and signed) fails unless `max_baseline_failures` is at least their count; the default 0 rejects it. Eligibility and other policy flags: the standalone `tools/aegis-verify.py` |
| `aegis_explain_hold(verdict)` | What a HOLD verdict means and what to do: `kind`, `explanation`, and the `action` an agent may take (`retry`, `change` or `stop`) with its `next_step` |

A typical loop: `aegis_scan` → `aegis_plan` → `aegis_preflight` (work only on `READY` items: anything else would HOLD
every submission, after the agent had already spent its tokens) → `aegis_context` → write the diff and tests → `aegis_qualify_patch` → on
HOLD, follow `escalation.action`: `retry` means read `feedback`, fix what it names and resubmit (within the attempt
budget); `change` means change approach first (`escalation.next_step` says how); `stop` means stop work on this item,
because only a human can clear it (the run's `escalations.jsonl` holds the record) → on SHIP, apply the same diff to
the repository (or open a PR with the run's `tree/`), and give relying parties the attestation and the signer
fingerprint for `aegis_verify` or the standalone `tools/aegis-verify.py`. Every `aegis_qualify_patch` result also
carries `run_record_signature`: the run record is signed whatever the verdict.

## Rollout

The rollout strategy for Python Ed25519 signature items (every other item is cutover) is server configuration: `aegis mcp --rollout {staged,cutover}` (default: from
the scope, staged in pilot-v3 and v4). For staged items `aegis_context` also returns `rollout` (`strategy`, `helper_path`,
`import_line`) and `instructions` (the staged patch and test prompts), so the agent knows where the provided helper
goes, how to import it, and the per-mode test requirements (all four signature modes). Cutover items are unchanged.
No tool argument can select cutover: `rollout` is not an argument of any tool, and staged patches go through the same
helper-integrity and rollout-shape checks as any other.

## Guardrails

- **The agent cannot weaken verification.** No tool argument skips the mutation gate, enables network in the sandbox,
  swaps or overrides the scope, marks mutants equivalent, or verifies without a pinned key. `--sandbox none` exists
  only as an operator flag on the server command line (`--allow-unsandboxed` required), never as a tool argument.
- **The baseline is the committed tree.** The agent can edit the workspace, so in a git repository
  `aegis_qualify_patch` HOLDs while there are uncommitted changes (outside `.aegis/`), without using an attempt:
  edited or weakened existing tests can never become the baseline. Outside git, the directory is used as it is.
- **Workspace confinement.** Every path argument is resolved (symlinks included) and must stay inside `--workspace`
  (default: the current directory). Run artifacts go to `<workspace>/.aegis/mcp/`, which is never copied into a run,
  scanned or test-discovered.
- **Budget.** Patch attempts are counted per work item across calls (`--max-attempts`, default 4) in
  `$AEGIS_HOME/mcp-budgets.json`, outside the workspace. An ineligible item, a dirty tree, or a HOLD before the patch
  phase (failing baseline tests, dependency or sandbox errors) does not use an attempt. An operator resets with
  `aegis mcp --reset-budgets`.
- **Provenance.** The submitted patch, tests and PR text are recorded as signed inference leaves (bundle 1.1+) with
  provider `mcp-agent` and the agent name the client reports (self-reported, so treat it as a label, not identity).
- **The signing key stays where it is** (key file or KMS). The agent never sees it; a HOLD is signed as a HOLD.
- **stdout carries only MCP framing.** All logging goes to stderr.

The agent writes the differential tests, as a model does under `aegis remediate`. The gate keeps them honest: they
must pass on the migrated code, fail on the original and kill every patch-derived mutant.

## Fleet

With a fleet manifest (`aegis-fleet.toml`, see the fleet planner design) the server also exposes the planner to the agent.
The manifest and the ledger directory are server configuration, resolved inside `--workspace`:
`aegis mcp --manifest aegis-fleet.toml --fleet-dir .aegis-fleet` (these defaults).

| Tool | What it does |
|---|---|
| `aegis_fleet_status()` | Per-service mode, code PR, holds, blockers, violations, open config PRs whose step is now blocked (`blocked_pull_requests`), the manifest graph state (`graph`) and unconfirmed suggested edges (same document as `aegis fleet status --json`); refreshes pull request states |
| `aegis_fleet_plan()` | The planner's next actions, allowed or blocked with reasons, and `blocked_pull_requests` (same as `aegis fleet plan --json`) |
| `aegis_fleet_discover()` | Looks for undeclared signer-verifier relationships; records `edge_suggested` entries only, never accepts one |
| `aegis_fleet_next()` | Next fleet step. **A dry run** (no pushes, no model calls) unless the server was started with `--fleet-execute` |
| `aegis_fleet_claim()` | Claim the next Python service for *you* to migrate (local mode: no pushes, no pull requests, no Aegis model calls; does not need `--fleet-execute`). Returns the checkout `path`, its `READY` items and `not_ready` items, or `claim: null` with `skipped` and `blocked` when nothing is left |

None of these tools takes an argument. In particular nothing the agent passes can turn on execution:
`--fleet-execute` is a server command-line flag set by the operator. With it, `aegis_fleet_next` behaves like
`aegis fleet next --execute`, using the server's `--sandbox`, `--image`, `--allow-unsandboxed` and the model options
`--provider`, `--model`, `--base-url`, `--region`, `--project` (else the manifest's defaults). Lists in results (plan
actions, suggestions, results, pull requests) are capped at 100 entries with `truncated: true`.

**Fleet model budget.** Every code action that reaches the model under `--fleet-execute` uses one unit of a
cumulative, persisted budget per repository and service (`--max-attempts`, default 4, in
`$AEGIS_HOME/mcp-budgets.json`, the same file as the patch-attempt budget). Dry runs, blocked actions, holds skipped
because the repository did not change, and recovered pull requests use nothing. Once a service's budget is used up,
its code action returns `{"error": "MCP fleet budget: ...", "error_kind": "budget"}` without a model call, so an
agent calling `aegis_fleet_next` in a loop cannot spend without bound. An operator resets with
`aegis mcp --reset-budgets`.

**Fleet claims (local mode).** `aegis_fleet_claim` lets the agent that just finished an item pull the next one:
`aegis_fleet_claim` → for each item `aegis_context` → `aegis_qualify_patch` on the returned path (revise on feedback)
→ `aegis_fleet_claim` again until it returns no claim. Aegis picks the service (the planner's order, skipping services
held at the same head and services whose zero-token preflight has no `READY` item, without writing anything for
those). It checks the repository out under `<fleet-dir>/claims/<service>` and writes a signed `claim` entry that expires
after `--claim-ttl` seconds (default 14400). The agent must not edit the checkout; it submits diffs.

There is no tool to record a result. `aegis_qualify_patch` on a claimed checkout records final results itself, signed
with the server's writer key: a SHIP (the attestation and the diff are copied to
`<fleet-dir>/bundles/<service>/<head[:12]>/`), a HOLD whose action is `stop`, or the last allowed attempt. Retries
with attempts left and checks that used no attempt are not recorded. Its result gains
`fleet: {recorded, claim_id, remaining_items, claim_ended}`, or `recorded: false` with a reason (claim expired or
ended, item not in the claim, not a final result). When the last item is final, Aegis writes `code_shipped` (every
item shipped) or `hold` (with one reason per held item); the planner then moves on. Attempt budgets for claimed items
are keyed on the claim, so a new claim starts with fresh attempts. One server per workspace holds claims; a second
gets `error_kind: "claim"`. `aegis_fleet_status` lists open claims with their results.

Every tool verifies the ledger first. A broken ledger or an invalid manifest returns `{"error", "error_kind"}`
(`ledger`, `manifest` or `fleet`), not a stack trace.

**There are no operator tools, on purpose.** Confirming a mode, accepting or rejecting a trust edge, adding a signer key,
overriding a hold and updating the trust anchor are signed with the operator key, which needs its passphrase at an
interactive terminal (`aegis fleet confirm|edge|key add|override|trust update|ack-graph|repin`). The MCP server signs only with the writer
key (ledger actor `<user>/mcp`) and only writes writer kinds (`edge_suggested`, `pr_opened`, `pr_merged`, `pr_closed`,
`hold`); the ledger refuses anything else without the passphrase prompt, which the server never has.
