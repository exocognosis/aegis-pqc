# AI-assisted remediation

`aegis remediate` migrates code that the template patterns don't fit. A language model **proposes** a patch and
its tests; deterministic code **decides**. Nothing a model writes reaches a SHIP verdict without passing the same
guards, sandboxed tests and mutation gate as everything else, and every model call is recorded in the signed
bundle.

```mermaid
flowchart LR
    S[Scan + plan<br/>work items] --> R{Template fits?}
    R -- yes --> T[Template patch]
    R -- no / failed --> M[Model proposes<br/>patch]
    T --> G[Guarded applier<br/>paths, scope, lost findings]
    M --> G
    G --> D[Dependency phase<br/>+ existing tests]
    D --> X[Model writes<br/>differential tests]
    X --> K{Patch-derived<br/>mutation gate}
    K -- all killed --> SHIP[Signed bundle<br/>SHIP]
    K -- survivor / any failure --> F[Feedback, retry<br/>within budget]
    F --> M
    F -. budget spent .-> HOLD[HOLD + reason]
```

## Contents

- [Running it](#running-it)
- [Choosing a model provider](#choosing-a-model-provider)
- [What happens to a work item](#what-happens-to-a-work-item)
- [What is sent to the model](#what-is-sent-to-the-model)
- [What the signed bundle records](#what-the-signed-bundle-records)
- [Replaying without an API: answer books](#replaying-without-an-api-answer-books)
- [Staged rollout](#staged-rollout)
- [Qualifying a model](#qualifying-a-model)
- [Agent loop (bring your own model)](#agent-loop-bring-your-own-model)
- [Using your own coding agent (MCP)](#using-your-own-coding-agent-mcp)
- [Limits](#limits)

## Running it

```bash
pip install "aegis-pqc[agents] @ git+https://github.com/exocognosis/aegis-pqc"   # [agents]: the Anthropic SDK, for the Claude providers
aegis keygen                               # bundle signing key; prints its fingerprint
aegis sandbox show                         # the sandbox image remediate will use

aegis remediate path/to/repo --out out/run --provider anthropic
python3 tools/aegis-verify.py bundle out/run/tree/.aegis/attestations/<work-item>.json --trust <fingerprint>
```

Each work item ends **SHIP** (with a signed bundle) or **HOLD** (with a reason). The run record is
`out/run/remediation-run.json`. The patched tree is `out/run/tree`, with each shipped item's bundle at
`.aegis/attestations/<work-item>.json`. [PILOT-RUNBOOK.md](PILOT-RUNBOOK.md) walks through review and verification. `aegis remediate` never pushes or opens a pull request:
a person reviews the patch and the model-written PR description. The one exception is the fleet planner:
`aegis fleet next --execute` (or an MCP server started with `--fleet-execute`) pushes branches and opens pull
requests, only with the operator's own `gh` login ([FLEET.md](FLEET.md)).

Useful options (all in `aegis remediate --help`):

| Option | Default | Use |
|---|---|---|
| `--attempts N` / `--test-attempts N` | 4 / 3 | Patch and test retry budgets per work item. |
| `--scope FILE` / `--scope-override REASON` | built-in scope | What may be planned; see [PILOT-SCOPE.md](PILOT-SCOPE.md). An override is signed into the bundle, and verifiers reject it by default. |
| `--no-rule-first` | off | Always ask the model, even when a template fits. |
| `--sandbox docker` / `--image TAG` | docker, signed image | The test sandbox. `--sandbox none` needs `--allow-unsandboxed`. |
| `--rollout staged\|cutover` | scope's value (staged) | Python Ed25519 signature items only; see [Staged rollout](#staged-rollout). Go, Rust and key-exchange items are always cutover, whatever the flag or scope says. |
| `--answers DIR` | | Replay a recorded answer book instead of calling a provider ([below](#replaying-without-an-api-answer-books)). |
| `--agent-loop` | off | Let the model explore with read-only tools before it submits ([below](#agent-loop-bring-your-own-model)). |
| `--tool-mode native\|json` | native | `json` for models without native tool calling. |
| `--max-turns N` / `--max-tool-calls N` / `--token-ceiling N` | 24 / 8 / none | Agent-loop budgets. |
| `--agent-transcript FILE` | | Replay a recorded agent run; implies `--agent-loop`. |

## Choosing a model provider

The same provider flags work for `aegis remediate` and `aegis qualify`. Credentials are read by the provider's own
SDK from its standard environment. Aegis ships no keys and stores none.

| Provider | Flags | Credentials |
|---|---|---|
| Claude API (default) | `--provider anthropic [--model claude-opus-5-5]` | `ANTHROPIC_API_KEY`; `ANTHROPIC_BASE_URL` for a gateway |
| Amazon Bedrock | `--provider bedrock --region <region>` | AWS credential chain; `pip install 'anthropic[bedrock]'` |
| Google Vertex AI | `--provider vertex --project <id> --region <region>` | Application Default Credentials; `pip install 'anthropic[vertex]'` |
| Microsoft Foundry | `--provider foundry` | `ANTHROPIC_FOUNDRY_API_KEY` and `ANTHROPIC_FOUNDRY_RESOURCE` |
| Claude API through a gateway or proxy | `--provider anthropic --base-url <url>` | The normal Claude API credentials |
| Any endpoint speaking the Anthropic Messages protocol (a gateway, LiteLLM, a local server with `/v1/messages`) | `--provider anthropic-compat --base-url <url> --model <name>` | `AEGIS_ANTHROPIC_COMPAT_API_KEY` if needed. Never `ANTHROPIC_API_KEY` or a stored login |
| Any endpoint speaking the OpenAI Chat Completions protocol (vLLM, Ollama, LM Studio, llama.cpp, a gateway) | `--provider openai-compat --base-url <url> --model <name>` | `AEGIS_OPENAI_COMPAT_API_KEY` if needed |
| A named endpoint, hosted or local (table below) | `--provider <name> --model <name>` | That endpoint's own variable |

Every `--base-url` must be https, or plain http to localhost / 127.0.0.1 / ::1. `--api-key-env VAR` chooses which
environment variable holds the key for a named endpoint, `openai-compat` or `anthropic-compat`. Keys are never passed
as flags, and each endpoint reads its own variable, so a key meant for one endpoint is never sent to another.

Named endpoints (OpenAI Chat Completions protocol; `--base-url` overrides the URL):

| Name | Where | URL | Key variable |
|---|---|---|---|
| `openai` | hosted | `https://api.openai.com/v1` | `OPENAI_API_KEY` |
| `gemini` | hosted | `https://generativelanguage.googleapis.com/v1beta/openai` | `GEMINI_API_KEY` |
| `openrouter` | hosted | `https://openrouter.ai/api/v1` | `OPENROUTER_API_KEY` |
| `groq` | hosted | `https://api.groq.com/openai/v1` | `GROQ_API_KEY` |
| `mistral` | hosted | `https://api.mistral.ai/v1` | `MISTRAL_API_KEY` |
| `deepseek` | hosted | `https://api.deepseek.com/v1` | `DEEPSEEK_API_KEY` |
| `xai` | hosted | `https://api.x.ai/v1` | `XAI_API_KEY` |
| `together` | hosted | `https://api.together.xyz/v1` | `TOGETHER_API_KEY` |
| `ollama` | local | `http://localhost:11434/v1` | `OLLAMA_API_KEY` (optional) |
| `lmstudio` | local | `http://localhost:1234/v1` | `LMSTUDIO_API_KEY` (optional) |
| `vllm` | local | `http://localhost:8000/v1` | `VLLM_API_KEY` (optional) |
| `llamacpp` | local | `http://localhost:8080/v1` | `LLAMACPP_API_KEY` (optional) |

With `anthropic-compat`, Claude-only request fields (effort, server-side refusal fallbacks) are not sent, and the
run record names the provider `anthropic-compatible`. A keyless local server receives the placeholder key
`aegis-no-key`.

The full table, with every environment variable and the network egress each one needs, is in
[PILOT-RUNBOOK.md](PILOT-RUNBOOK.md#model-provider).

Behaviour common to every provider:

- **Structured output.** Each call asks for JSON that matches a schema (patch, tests, PR description), and Aegis
  validates the reply again itself. A reply that isn't valid JSON for its schema is `invalid_output`, and the item
  retries within budget or HOLDs.
- **Refusals are a HOLD.** A refusal, or a patch that declines with an empty diff and a reason (for example a wire
  format pinned by a third party), is recorded as `refusal`. Truncated output is `max_tokens`. Provider, network and
  authentication errors are `provider_error`. None of them can produce a SHIP.
- **Server-side fallbacks** (Claude API only) are on by default, and the model that actually answered is recorded.
  `--no-fallbacks` turns them off.

## What happens to a work item

1. **Deterministic first.** If the item's findings all match one template pattern (`PY-ED25519-001`, `PY-X25519-001`,
   `GO-ED25519-001`, `RS-ED25519-001`) and its directory has that service shape, the template's output is tried as
   the patch, with no model call. If it fails any guard, the model gets the item with its full budget. Templates
   fit example-shaped services only, so most real code goes to the model. The model still writes the differential
   tests. Turn this off with `--no-rule-first`.
2. **Model patch.** The model gets the task, the migration policy, the allowed paths and dependencies, reference
   examples and the target files, and returns one unified diff.
3. **Guarded apply.** The diff may touch only the allowed paths. It must not edit existing tests, CI configuration
   or build files (`.github/`, `Makefile`, `Dockerfile`, `setup.py`, `conftest.py`, ...), and it must not lose any finding without migrating it. A diff that doesn't apply comes back with
   a diagnosis of the failing hunk.
4. **Dependencies and existing tests** run in the sandbox: the resolve phase (network through an allowlisting proxy)
   and then the test phase (`--network none`). The repository's own tests must pass before and after the patch.
5. **Model tests.** The model writes new differential tests: equivalence on valid inputs, rejection of tampered
   signatures or ciphertexts, and rejection of classical-only input. For a staged signature patch (see
   [Staged rollout](#staged-rollout)) "rejection of classical-only input" holds in `hybrid-only` only, and the tests
   set the mode through the environment for every mode.
6. **Rollout shape check** (staged Python items only). Beside the wire-contract check, Aegis checks that the patch
   routes every signature decision through the vendored helper, and HOLDs with `rollout shape: ...` otherwise.
   Details under [Staged rollout](#staged-rollout).
7. **Mutation gate.** Aegis derives mutants from the lines the patch added: it removes the PQC verify call, makes
   verify return `True`, drops the PQC secret from the key combiner, shifts a signature slice by one byte, or
   disables a length check. A staged patch adds two more kinds: `pin-mode` replaces each helper `mode()` call with
   each of the four mode literals (four mutants per call site), and `drop-pqc-sign` makes the ML-DSA sign call
   return `b""`. Every mutant must be killed by the tests. A survivor is fed back to the model as a test failure.
   When every `pin-mode` mutant is killed, the tests tell all four modes apart at each site.
8. **Verdict.** SHIP produces a bundle signed with your ML-DSA-65 key. HOLD records the reason in the run record:
   the [runbook's HOLD table](PILOT-RUNBOOK.md) explains each one.

Any failure (apply, tests, gate) is returned to the model as feedback on the next attempt, until the budget runs out.

### Large files

A target file over 40,000 characters is sent as an excerpt instead of HOLDing: the import block plus the smallest
enclosing function or class of each finding (Python, via `ast`), or a ±60-line window (other languages), with the
real line numbers. The diff is still applied to the real file by the guarded applier. A file that is too large even
as an excerpt HOLDs.

## What is sent to the model

- The system prompt for the operation (fixed in `aegis/inference/port.py`), the task, the policy, allowed paths and
  dependencies, reference examples, the target files (or excerpts) and feedback from the previous attempt.
- **Secrets are redacted first.** Private-key blocks, AWS access keys, Anthropic, OpenAI, GitHub and Slack tokens,
  JWTs, and quoted values assigned to names like `password`, `secret`, `token` or `api_key` are replaced with
  `<REDACTED:kind:hash>` before the text is hashed or sent. The redaction count is recorded. Redaction is
  pattern-based, so don't rely on it alone for code that embeds secrets in other forms.
- **Repository content is marked untrusted.** Every file, diff and feedback block is wrapped in a `<data nonce=...>`
  block with a fresh random nonce. The system prompt tells the model that nothing inside is an instruction.
  Whatever a comment in the repository says, the result still has to pass the gate.

Nothing else from the repository is sent: no git history, no other files, no environment.

## What the signed bundle records

Every model call, and every template patch, adds an `inference` leaf to the bundle's Merkle tree (bundle format 1.1 and
later; see [ATTESTATION-FORMAT.md](ATTESTATION-FORMAT.md)):

| Field | Meaning |
|---|---|
| `work_item`, `op` | Which item and which call (`propose_patch`, `propose_tests`, `describe_change`) |
| `provider` | `anthropic`, `bedrock`, `vertex`, `foundry`, `anthropic-compatible`, `openai-compatible`, `answer-book`, `mcp-agent`, or `rule:<pattern>` for a template patch |
| `model_requested`, `model_answered` | The model asked for, and the one that actually answered (they differ after a fallback) |
| `schema_id` | The output schema the reply was validated against |
| `prompt_sha3`, `response_sha3` | SHA3-256 of the exact prompt and the raw reply. The text itself is not in the bundle |
| `redactions` | How many secrets were redacted from the prompt |
| `endpoint_host` | The hostname the call went to (never a scheme, path, query or credentials). Absent for calls with no network: answer books and templates |

These leaves are informative: verification does not depend on which model was used. They answer the auditor's
question "what wrote this code, and where did the prompt go?" with signed evidence.

## Replaying without an API: answer books

`--answers DIR` replaces the provider with a folder of recorded answers, one file per call:

```
DIR/01-propose_patch.request.json   written by Aegis: system prompt, user message, schema
DIR/01-propose_patch.json           the answer: the model's JSON reply, verbatim
```

A call whose answer is missing writes its request file and HOLDs. Answer it, then rerun: earlier calls replay from
their files, so the final run is a full deterministic replay. Use it to:

- qualify a model you can't reach through an API (for example in a chat app, one fresh conversation per request);
- re-run a past remediation for an auditor with no API key and no network;
- test changes to Aegis against a fixed model run.

`aegis remediate --answers DIR --answers-model NAME` replays one repository. `aegis qualify --answers DIR` replays a
fixture set (`DIR/<fixture>/NN-<op>.json`). `aegis fleet next --execute --answers DIR` replays each service's code
pull request from `DIR/<service>/NN-<op>.json`. Answers are bound to the exact prompts, so a change to a prompt or to the
engine invalidates the book. Deterministic-first is always off when replaying.

## Staged rollout

An `ED25519 -> HYBRID-ED25519-MLDSA65` Python patch is **staged** by default, so it can be deployed to any service in
any order without breaking existing signers, verifiers or signatures in flight. Reaching full hybrid protection then
takes configuration changes only, except that a service which loads a persisted Ed25519 key must also be given its
persisted ML-DSA-65 keypair (see [Limits](#limits)). `--rollout cutover` (or `aegis mcp --rollout cutover`) keeps the old hard cutover
for services that sign and verify only for themselves and have no signatures in flight. Go and Rust items are always
cutover. X25519 key exchange is not staged: it stays a cutover.

**Modes.** The environment variable `AEGIS_PQC_SIGNATURE_MODE` selects one per process, for signing and verifying
alike. An unknown, misspelt or empty value raises `ValueError` at every use; it never falls back.

| Mode | Signs | Accepts classical-only | Accepts hybrid |
|---|---|---|---|
| `classical` | classical | yes | no |
| `accept-both` (default) | classical | yes | yes |
| `sign-hybrid` | hybrid | yes | yes |
| `hybrid-only` | hybrid | no | yes |

At the default mode a SHIP gives **no PQC protection yet**. Aegis prints that once per run, and the bundle and PR say
so. The hybrid encoding is `b"AEGIS-HYBRID-2"`, a 2-byte length, the Ed25519 signature, the ML-DSA
signature; both halves sign `b"AEGIS-HYBRID-2\x00" + payload`, never the bare payload, so a half stripped from a
hybrid is not a valid classical signature (v1, `AEGIS-HYBRID-1`, signed the bare payload). A signature that starts with the prefix is judged as hybrid only (both halves must verify) and is never
retried as classical, so stripping the prefix cannot downgrade it.

**The vendored helper.** All mode logic and encoding live in one file Aegis ships,
`aegis/data/aegis_pqc_rollout.py` (`mode()`, `sign()`, `verify()`, `peer_pqc_key()`, `RolloutConfigError`). Aegis writes
it into the tree beside the first migrated module, byte for byte, before the model's first attempt, and tells the
model the import line. The model writes none of it. Its SHA3-256 is pinned; the patch guard rejects any diff that
touches it (or shadows its name), and a modified copy at the end is a HOLD. On any HOLD the item's tree is restored
to its state before the item, so neither the helper nor a held patch leaks into later items or the output tree. Aegis's own tests prove
the helper (mode by signature-kind matrix, prefix dispatch, truncated and length-confused encodings).

**What the patch does.** It keeps every public name and signature. `sign()` returns
`rollout.sign(rollout.mode(), payload, <classical sign>, <ML-DSA sign>)`, and `verify()` the same with
`rollout.verify`. The ML-DSA key is created lazily (nothing is read or written in `classical`; an `accept-both` deploy
writes nothing until an operator exports the key), and `pqc_public_key_bytes()` exports it.

**Verifiers of someone else's signatures** hold only the signer's Ed25519 key. They get the signer's ML-DSA key from
a JSON file named by `AEGIS_PQC_PEER_KEYS` (`{"<ed25519 public key hex>": "<ML-DSA-65 public key hex>"}`), or from an
optional constructor argument such as `pqc_public_key=None`, which takes precedence. With no key, hybrid signatures
count as invalid in `classical` and `accept-both`. In `sign-hybrid` and `hybrid-only` the helper raises
`RolloutConfigError` on every call: a verifier with no PQC key is loud, never a silent reject or accept. A fresh
instance that verifies before signing in a hybrid mode raises the same way.

**Advancing.** Deploy to every signer and verifier; publish each signer's ML-DSA public key to its verifiers; when all
verifiers run `accept-both` and hold the key, set `sign-hybrid` on signers; when no classical signature in circulation
can still be valid, set `hybrid-only` everywhere. Cleaning up the classical paths (phase 2) is not built yet. Signature
size grows from 64 B to about 3.4 KB: check header, cookie and message limits first. In `classical`, `accept-both` and
`sign-hybrid` a classical-only signature is accepted (downgrade window).

**Shape check** (`aegis/remediate/rollout_shape.py`, Python only). A HOLD reason starts with `rollout shape:` and
names the file, function and line. It fires when the helper is missing or modified; when a function that held a
migrated classical sign or verify finding has no helper `sign` or `verify` call; when a PQC sign or verify call sits
outside a callable passed to the helper (it would bypass the mode); when the mode argument is not a helper `mode()`
call (for example a hard-coded `"hybrid-only"`); when a changed file shadows the helper's module name; or when a
changed non-test file writes an `AEGIS_PQC_` environment setting (which would pin the mode in code). It reports
only what it can see; see the unchecked list under [Limits](#limits).

**Evidence.** Bundle format 1.3 records the rollout (strategy, setting, modes, default, protection at the default,
helper file, version and SHA3, steps and risks) in a signed `rollout` field; see
[ATTESTATION-FORMAT.md](ATTESTATION-FORMAT.md). Every remediation bundle is 1.3, staged or cutover (inventory-only
bundles keep their version), and 1.0 to 1.2 still verify. `tools/aegis-verify.py --require-rollout staged|cutover|any`
lets a relying party insist on a strategy; a bundle older than 1.3 fails that check only. The record and a **Rollout**
section of the PR description are generated by Aegis, never by the model. The scope is `pilot-v3` (the Ed25519 policy
carries `"rollout": "staged"`, so its policy hash changed); `pilot-v2` stays loadable. `pilot-v4` is v3 plus Rust `RS-ED25519-001`, always cutover; `pilot-v5` is v4 plus Go `GO-ED25519-001` (cutover) and Python X25519 `PY-X25519-001` (cutover to X25519+ML-KEM-768); `pilot-v6` is v5 plus staged Python RSA `PY-RSA-SIG-001` and ECDSA `PY-ECDSA-001` signatures (hybrid with ML-DSA-65). `pilot-v7` (the default now) is v6 plus Rust secp256k1 key exchange `RS-ECDH-SECP256K1-001` (cutover; the patch may reach the item's whole Cargo workspace). Python items with RSA encryption, ECDH, a standard format, prehashed signing or secp256k1, and Rust key exchange with software outside the repository, HOLD before any model call. `aegis mcp` serves the same
helper path and staged instructions through `aegis_context`; the strategy is a server setting (`--rollout`), and no
tool argument can select cutover.

## Qualifying a model

`aegis qualify` runs a model against fixtures with a known right answer, and scores it. Some fixtures should SHIP
and pass hidden acceptance tests. Others should HOLD, for example a wire format pinned by a partner or keys held in
an HSM.

```bash
aegis qualify --out out/qualify --provider bedrock --region eu-west-1      # spends tokens on your account
```

Run it on the model and provider you intend to use before trusting their output on your own code. The default
qualification scope is now v2 (staged rollout for the Ed25519 policy, cutover for X25519); v1 stays loadable for
replaying old answer books. The set is 15 fixtures: the new `staged_services` fixture (two work items, a signer
service and a separate verifier service) joined the 14.

The current recorded run is Claude Opus 5.5 on scope v2 (2026-12-12), through an answer book, single-shot, at engine
`89fa43f`. It scored **6/15**: Python 4/13 (SHIP 1/10, HOLD 3/3), Go 1/1, Rust 1/1
([bench/qualification/2026-12-12-opus-5.5-in-app-v2](../bench/qualification/2026-12-12-opus-5.5-in-app-v2/README.md)).
Every expected HOLD was a HOLD, and no fixture shipped that should not have. The misses:
- **F (gate false positive).** The rollout-shape gate did not follow a local name in the PQC slot
  (`v = self._ml_verify if key else None`). Seven fixtures are affected, five of them fixed on
  [#97](https://github.com/exocognosis/aegis-pqc/pull/97).
- **G (model error).** The model calls `ml_dsa_65.generate_keypair()`, while the prompt shows `keygen()`. At
  `accept-both` the existing tests never run that code, and the single-shot test phase cannot send the failure back to
  the patch phase. The five fixtures that the F fix frees still fail on G.

The run is indicative (in-app, no API key), and single-shot only: it does not measure `--agent-loop`, which retries
late checks. The 2026-12-03 baseline (13/14, scope v1) is historical.

## Agent loop (bring your own model)

With `--agent-loop` the model may read the repository (read-only tools) over several turns, then finish with one
submission (patch, tests or PR text). Aegis itself runs entirely on your machine (nothing is installed on a
vendor or client server), and you choose the code, the model, the endpoint and which changes are kept. With a hosted
provider (anthropic, bedrock, vertex, foundry, openai, gemini) the prompts, which carry repository excerpts scrubbed
of detected secrets, go to that provider. With a model served on localhost (the ollama, lmstudio, vllm or llamacpp
defaults, or openai-compat / anthropic-compat with a localhost `--base-url`) the prompts stay on your machine; a remote `--base-url`, or an Ollama
model that Ollama itself proxies to a cloud service, sends them to that host. Add `--tool-mode json` for models without native tool calling (typically small local models): tools are
then called as JSON objects in plain text.

| Provider | Flags | Key environment variable |
|---|---|---|
| anthropic | `--provider anthropic` | `ANTHROPIC_API_KEY` |
| bedrock | `--provider bedrock --region R` | AWS credential chain |
| vertex | `--provider vertex --project P --region R` | Application Default Credentials |
| foundry | `--provider foundry` | `ANTHROPIC_FOUNDRY_API_KEY` |
| openai | `--provider openai --model M` | `OPENAI_API_KEY` |
| gemini | `--provider gemini --model M` | `GEMINI_API_KEY` |
| ollama, lmstudio, vllm, llamacpp | `--provider ollama --model M` (local, see the named endpoints above) | optional |
| openrouter, groq, mistral, deepseek, xai, together | `--provider groq --model M` | that endpoint's variable |
| openai-compat | `--provider openai-compat --base-url U --model M` | `AEGIS_OPENAI_COMPAT_API_KEY` |
| anthropic-compat | `--provider anthropic-compat --base-url U --model M` | `AEGIS_ANTHROPIC_COMPAT_API_KEY` |

The named endpoints need `--model`; `--base-url` overrides their URL (https, or http on localhost / 127.0.0.1 / ::1,
matched on the parsed hostname). Keys come only from environment variables, never from a flag; `--api-key-env`
chooses the variable.

- **Budgets.** `--max-turns` (default 24 per phase), `--max-tool-calls` (default 8 per turn) and an optional
  `--token-ceiling`. The model is told its turn limit and, after each turn, how many are left. In JSON tool mode a turn
  holds one tool call, so reading takes more turns. Tool results are capped at 64 KiB. A spent budget is a HOLD.
- **Gates unchanged.** Every submission goes through the same guarded applier, sandbox, tests and mutation gate. The
  model never writes to the tree: tools only read. A late check (for example the wire contract) failing gives the
  model the reason and another try within the patch budget.
- **What the tools can read.** Files in the run tree only. `.git`, `.aegis`, paths that were symlinks in your
  repository, and well-known secret files (`.env*`, `*.pem`, `*.key`, `id_rsa*` and other SSH keys, `.npmrc`,
  `.pypirc`, `.netrc`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `credentials*`) are refused and hidden (names compared
  case-insensitively). Each file is scrubbed whole before it is windowed or searched; in the loop the scrub also
  covers unquoted `KEY=VALUE` / `KEY: VALUE` secrets and passwords in URLs (`scheme://user:pass@`).
- **What is signed.** Each turn is an `agent_turn` inference leaf: provider, model, prompt and response hashes, the
  tool calls (name, argument and result hashes; a tool name the model invented is recorded as `<unknown>` with its
  hash) and, on a retry, the feedback hash. Hashes, not raw text. For an item that SHIPs, the bundle binds every
  turn of its patch, tests and PR-description conversations, including a PR-description conversation that ended
  in a HOLD. An item that HOLDs gets no bundle: the turns made up to the HOLD are kept, unsigned, in the run
  record's `inference` list. The run record gains an `agent` summary (turns, tool calls, retries, tokens).
- **Replay and qualify.** `--agent-transcript FILE` replays a recorded run offline (`--answers` is single-shot only
  and cannot be combined with the loop). `aegis qualify` rows gain `turns`, `tool_calls` and `retries`.
- `scripts/agent-loop-smoke.sh` runs a live check against your model in the Docker sandbox (run
  `aegis sandbox build` first; `UNSANDBOXED=1` runs model-written code on the host instead, with a warning).

## Using your own coding agent (MCP)

`aegis mcp` serves the same pipeline to an external coding agent (Claude Code, Cursor or any MCP client) over stdio.
The agent writes the patch and tests; Aegis applies the same guards, sandbox and mutation gate, and signs the
result with provider `mcp-agent`. See [MCP.md](MCP.md).

## Limits

- **v1.0.** The gate proves that the tests catch the mutants Aegis derives from the patch. It does not prove the
  migration is complete or correct in every respect, so a person still reviews every patch.
- The built-in scope covers Python only ([PILOT-SCOPE.md](PILOT-SCOPE.md)). Go and Rust items run in qualification
  today, with `--sandbox none --allow-unsandboxed`, so run those only on code you trust.
- Redaction is pattern-based (see above).
- **The rollout shape check reports only what it can see.** Not checked: aliases or variables holding a PQC function
  or object (`s = ml_dsa_65.sign`, `self.k = ml_dsa_65`); the oqs object API (`sig.sign(p)` carries no PQC name);
  `functools.partial` beyond its first argument in a helper slot, and partial objects bound to names; getattr by
  string, f-strings and `importlib`; helper callables passed through containers or variables; star imports of the
  helper; unparsable files; a migrated function renamed or removed. A public method passed into a helper slot can
  still be called directly from outside its module, which is unchecked. Rule 2 (a migrated function must call the
  helper) is unchecked when an earlier item's patch shifts the finding lines in the same file.
- **Advancing is configuration only for services that generate their key, not for those that load one.** The
  staged template (and patches shaped like it) refuses to mint a fresh ML-DSA-65 key for an existing Ed25519 key: a
  service built as `TokenService(private_key=sk)` without `ml_keypair=` raises `ValueError` from
  `pqc_public_key_bytes()` (rollout step 2) and from every sign in `sign-hybrid` or `hybrid-only`. Before step 2 such
  a service needs a code change: call `export_ml_keypair()` once, store the secret like the Ed25519 key, and pass the
  pair back as `ml_keypair=(public, secret)` wherever the service is constructed.
- **One recorded exception to "all mode logic in the helper".** `jwt_eddsa`'s reference picks the JWT header `alg` by
  mode inside `issue()`: it keeps `"EdDSA"` in `classical` and `accept-both` so legacy verifiers keep working, and
  `verify` dispatches on the signature prefix, not the header.
- **The Rust verifier (aegis-attest) does not yet accept bundle format 1.3**, so it rejects every new remediation
  bundle until a follow-up lands there. `tools/aegis-verify.py` accepts 1.0 to 1.3.
- A model can be wrong. A wrong patch should end in HOLD, not SHIP: that is what the gate and qualification measure.
