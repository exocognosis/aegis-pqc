# Runbook: your first evaluation run

This runbook walks you through a first evaluation run of Aegis-PQC on your own repository, in five stages. You run everything inside
your own network, with your own model account and your own signing key. Aegis never sends anything to its authors.
By Day 5 you should have:

- an inventory of the quantum-vulnerable cryptography in one repository;
- at least one reviewed pull request that migrates an in-scope Ed25519 call site to hybrid Ed25519 + ML-DSA-65;
- a signed bundle for that pull request, verified independently;
- a first draft of the evaluation report.

What a run may change is fixed by the scope document, [PILOT-SCOPE.md](PILOT-SCOPE.md) (`aegis-pilot` version 2).
Read it first. It takes five minutes.

## Terms used below

| Term | Meaning |
|---|---|
| Finding | One detected use of classical cryptography (file, line, rule, evidence), with a stable ID `F1-…` that survives line shifts. See [SCANNER-EVIDENCE.md](SCANNER-EVIDENCE.md). |
| HNDL / TNFL | Harvest-now-decrypt-later (encryption and key agreement that is recorded today and decrypted later) and trust-now-forge-later (signatures that can be forged later). They are the two risk axes used for ranking. |
| Work item | The findings Aegis migrates together, usually in one directory, under one policy. Its ID looks like `wi-ff5f53da`. Each work item gets its own verdict and bundle. |
| Anchor / companion | Within a work item, an *anchor* is a finding whose code matches a supported pattern exactly, with code evidence. A *companion* is a related finding in the same item that matches no pattern (other code, or a flagged string literal); it is migrated alongside the anchor. A work item needs at least one anchor; the pilot scope admits companions. |
| Policy | A supported migration, e.g. `ED25519 -> HYBRID-ED25519-MLDSA65`. The pilot scope allows exactly one policy, for Python code using pyca/cryptography. |
| Scope hash | SHA3-256 of the pilot scope document: `08812d8e652db613909b29ba088d4300209b1e742138ab5b6e833ae909a1c4cd` for `aegis-pilot@3` (`aegis-pilot@2` is `704b6be44accb9ae…`, still loadable for replaying old runs). It is signed into every bundle. |
| Mutation gate | Aegis derives small faults ("mutants") from its own patch. The new tests must fail on every one of them (100 % kill). A mutant that cannot change behaviour can be marked *equivalent* (with a human justification, signed into the gate result) only through the Python API in this release; the CLI has no option for it. |
| SHIP / HOLD | The verdict for each work item. SHIP means every gate passed and a signed bundle was written. HOLD means Aegis stopped and changed nothing, and it gives a reason (see [HOLD reasons](#hold-reasons-and-what-to-do)). |
| Bundle / run record | The signed evidence for one work item: `.aegis/attestations/<work_item>.json`, committed in the pull request. Format 1.3, specified in [ATTESTATION-FORMAT.md](ATTESTATION-FORMAT.md). |
| Fingerprint | SHA3-256 of your ML-DSA-65 public key. Verifiers accept only bundles signed by a fingerprint they pinned with `--trust`. |
| Answer book | A recorded model run stored as files, one answer per model call. It lets Aegis run with no model key, as in the dry run. |

## Day 1: prerequisites, install, dry run

### Prerequisites

- **Python 3.11 or later** (3.12 recommended: the sandbox image uses 3.12), with `venv` and `pip`.
- **Docker** (Docker Engine or Docker Desktop), usable by the account that runs Aegis without `sudo`: check that
  `docker info` works. The repository's tests, the mutation gate and the new tests all run in a
  container with `--network none`.
- **git**, and a clone of the repository you will pilot on, with a clean working tree.
- **Outbound network access**, and nothing else:
  - your model endpoint (Claude API, Amazon Bedrock, Google Vertex AI, Microsoft Foundry, or your own
    OpenAI-compatible server);
  - a package index, used in two places only: installing Aegis, and the dependency-resolve phase of
    `aegis remediate`. That phase runs in the sandbox image with network on and the repository not mounted, and
    downloads the repository's own dependencies as wheels into a cache. The index is PyPI by default; pass
    `--index-url https://pypi.internal.example/simple` to use an internal one.
- About 3 GB of disk: the sandbox image, the dependency cache (capped at 20 GiB by default, see
  `--deps-cache-max-gib`) and the run outputs.

### Install from the repository

There is no tagged release, PyPI package or published container image yet, so install from a commit you have chosen:

```bash
python3.12 -m venv ~/aegis-venv && . ~/aegis-venv/bin/activate
pip install "aegis-pqc[agents] @ git+https://github.com/exocognosis/aegis-pqc@<full-commit-sha>"
aegis keygen --show || true     # smoke test: prints "no keys under ..." on a fresh install
```

Pin the full commit SHA and record it with your pilot results. A commit install has no Sigstore signature to check.

### Install from the signed release (once one is published)

```bash
python3.12 -m venv ~/aegis-venv && . ~/aegis-venv/bin/activate
pip download aegis-pqc==X.Y.Z --no-deps -d dist/            # 1. fetch the wheel only
#   2. verify its Sigstore signature: RELEASING.md, "Verifying a release (users)"
pip install "dist/aegis_pqc-X.Y.Z-py3-none-any.whl[agents]"  # 3. install the file you verified
aegis keygen --show || true     # smoke test: prints "no keys under ..." on a fresh install
```

For either install:

- `X.Y.Z` is the release you are evaluating.
- `[agents]` adds the model SDK and `jsonschema`, which `aegis remediate` needs.
- Signature verification steps: [RELEASING.md](RELEASING.md#verifying-a-release-users).
- Without `[agents]`, `aegis scan` works but `aegis remediate` fails on the first model call.
- For Amazon Bedrock also run `pip install 'anthropic[bedrock]'`; for Google Vertex AI, `pip install 'anthropic[vertex]'`.
- For KMS signing also run `pip install 'boto3>=1.34'` (the `kms` extra).

The standalone verifier, `tools/aegis-verify.py`, is one file that needs only `pqcrypto`. Take it from the
repository for now; the release workflow attaches it, with its Sigstore signature, to each GitHub release. Relying
parties can verify bundles without installing Aegis.

The sandbox image:

No image is published yet, so build it locally with the commands below (or run `aegis setup <repo>`).

By default `aegis remediate` and `aegis qualify` look for the signed image for your Aegis version,
`ghcr.io/exocognosis/aegis-sandbox-python:<version>` (`aegis sandbox show` prints it). Once it is
published, verify it with cosign as in docs/OFFLINE-INSTALL.md. To use a mirror instead, set `AEGIS_SANDBOX_IMAGE` (or pass `--image`), ideally pinned
by digest. To build the image yourself from the Dockerfile shipped in the package:

```bash
aegis sandbox build                     # tags aegis-sandbox-python:local
export AEGIS_SANDBOX_IMAGE=aegis-sandbox-python:local
```

If the image is missing, the item HOLDs with a reason that names these options. A bare `python:*` image cannot be
used: tests run with no network, so pytest and the PQC libraries must already be in the image.

**Offline or air-gapped hosts:** follow [OFFLINE-INSTALL.md](OFFLINE-INSTALL.md). On a connected machine,
`tools/make-offline-bundle.sh` builds a checksummed bundle (wheelhouse, plus optionally the signed scanner and
sandbox images); copy it across and run its `install.sh`. The bundle includes the `[agents]` extra (the Anthropic SDK,
needed for the anthropic, bedrock, vertex and foundry providers). On such hosts
`aegis remediate` still needs an internal index for the dependency-resolve phase (`--index-url`), unless the
repository has no third-party dependencies.

### Dry run (30 minutes, no model key, no internet after install)

From a checkout of the release tag:

```bash
aegis sandbox build   # once; or use the signed ghcr.io image (the default)
tools/pilot-dryrun.sh --wheelhouse ~/aegis-wheelhouse     # fills the wheelhouse from your index, then runs
tools/pilot-dryrun.sh --wheelhouse ~/aegis-wheelhouse --offline                    # proves the offline path
```

The script builds Aegis from that checkout, not from PyPI. It runs the whole flow on a small Ed25519 token service,
with a throwaway key and a temporary `AEGIS_HOME`, and never touches `~/.aegis`:

1. builds the wheel and installs it into a fresh venv;
2. scans the target;
3. remediates it under the pilot scope from a recorded answer book (Claude Opus 5.5; no API call);
4. verifies the bundle with `tools/aegis-verify.py` alone in an empty directory;
5. exports and verifies a DSSE envelope.

After the install step it blocks outbound connections (`sandbox-exec` on macOS, `unshare --net` on Linux where
possible). It prints a PASS/FAIL summary and exits non-zero on any failure. If it passes on your build host, the host
is ready. If it fails, send the summary (see [support checklist](#support-checklist)).

## Day 2: signing key and model

### Signing key

Local key file, which is fine for an evaluation run:

```bash
export AEGIS_HOME=/secure/path/aegis-pilot      # default ~/.aegis; keys are written with mode 0600
aegis keygen                                    # bundle key (ML-DSA-65) plus re-anchor keys; never overwrites
aegis keygen --show                             # prints the fingerprints
```

Publish the **bundle key (ML-DSA-65) fingerprint** where reviewers and auditors will find it, through a channel they
already trust: an internal wiki page owned by security, a signed commit in a policy repository, or a ticket. Everyone
who verifies a bundle pins that value with `--trust`. Back up `$AEGIS_HOME/aegis.key.json` like any other signing key:
anyone who holds it can sign bundles as you.

**AWS KMS** (recommended once a run moves past a single laptop):

```bash
pip install 'boto3>=1.34'                       # the kms extra
export AEGIS_SIGNER=kms
export AEGIS_KMS_KEY_ID=arn:aws:kms:eu-west-1:111122223333:key/...   # key spec ML_DSA_65, usage SIGN_VERIFY
# export AEGIS_KMS_ALGORITHM=ML_DSA_SHAKE_256                        # default
aegis kms-check                                 # "ready": true needs AEGIS_SIGNER=kms, the key id and boto3
```

The process signs with your normal AWS credentials and needs `kms:Sign` and `kms:GetPublicKey` on the key. To get the
fingerprint to publish:

```bash
aws kms get-public-key --key-id "$AEGIS_KMS_KEY_ID" --query PublicKey --output text | base64 -d > kms-pub.der
python -c "import hashlib; from aegis.kms_signer import spki_to_raw; print(hashlib.sha3_256(spki_to_raw(open('kms-pub.der','rb').read())).hexdigest())"
```

`aegis export-dsse` refuses to run with `AEGIS_SIGNER=kms`, because KMS signs messages of at most 4096 bytes. Bundles
signed through KMS verify as usual.

### Compliance policy: `--policy nist-default` or `--policy cnsa-2.0`

`aegis scan`, `aegis plan`, `aegis remediate`, `aegis preflight` and the `aegis migrate*` commands take `--policy`. It
fixes the FIPS 203/204/205 parameter sets that Aegis plans, emits, signs with and accepts:

| | `nist-default` (default) | `cnsa-2.0` |
|---|---|---|
| Key establishment (FIPS 203) | ML-KEM-768 | ML-KEM-1024 |
| Signatures (FIPS 204) | ML-DSA-65 | ML-DSA-87 |
| Long-lived signing (FIPS 205) | SLH-DSA-SHA2-128f | SLH-DSA-SHA2-256f (256s accepted) |
| Bundle and run-record signer | ML-DSA-65 | ML-DSA-87 (a separate key) |

```bash
aegis keygen cnsa-2.0                                          # once: the ML-DSA-87 bundle key; publish its fingerprint
aegis scan path/to/repo --out scan --policy cnsa-2.0           # REPORT.md marks ML-KEM-768 / ML-DSA-65 NON-COMPLIANT
aegis plan path/to/repo --policy cnsa-2.0 --out plan.json      # the migration plan alone, as JSON
aegis remediate path/to/repo --out out/run --policy cnsa-2.0 --agent-loop --provider anthropic
python3 tools/aegis-verify.py bundle <record.json> --trust <ML-DSA-87 fingerprint> --require-policy cnsa-2.0
aegis verify-run out/run/remediation-run.json --trust <ML-DSA-87 fingerprint> --require-policy cnsa-2.0
```

Under `cnsa-2.0` an item whose shipped files name any other post-quantum parameter set HOLDs
(`HOLD - policy cnsa-2.0: ML-DSA-65`), and `--security-level L1` or `L3` is refused as a contradiction. With
`AEGIS_SIGNER=kms`, `AEGIS_KMS_KEY_ID` must name an `ML_DSA_87` key.

**What `cnsa-2.0` does not claim.** It enforces parameter sets. It does not make a system CNSA 2.0 compliant:

- **SLH-DSA is not in NSA's CNSA 2.0 suite.** It is a FIPS 205 standard, accepted here at category 5. For firmware and
  software signing in a National Security System, use ML-DSA-87 or LMS/XMSS (SP 800-208). Aegis does not emit LMS/XMSS.
- **Output is hybrid.** The Ed25519, X25519, RSA or ECDSA half is not a CNSA 2.0 algorithm. The signed bundle says so
  (`policy_parameters.hybrid: true`). The Core's stricter `cnsa2` profile (`aegis-core equiv`) rejects hybrids.
- **Aegis's own evidence** is hashed with SHA3-256, where CNSA 2.0 names SHA-384 and SHA-512. `aegis reanchor` still
  uses ML-DSA-65 and SLH-DSA-SHA2-128f under either policy.
- The check reads parameter-set names in non-test source code. A set chosen at run time, in a dependency or by a
  library default is not seen. Policy violations are in the inventory, plan and report, not in the SARIF file.

### Crypto library of the output

`aegis remediate --crypto-backend NAME[,NAME]` picks the library, at most one per language: `pyca` for Python, `circl`
for Go, `aws-lc-rs` for Rust. The defaults are `pqcrypto`, `stdlib` and `rustcrypto`. The README's project status says
what each one needs to run on a FIPS 140-3 module.

The Go default needs Go 1.27. Aegis raises the `go` directive in `go.mod` itself and records it in
`items[].dependency_change`. An older sandbox image then HOLDs with `go.mod requires go >= 1.27.0`: rebuild it with
`aegis sandbox build --go`, or pass `--crypto-backend circl`. Raising the directive also moves the module to the Go 1.27
`GODEBUG` defaults, so review it like any toolchain upgrade.

### Model provider

Every option below works the same for `aegis remediate` and `aegis qualify`. The flags are defined in `aegis/cli.py`
(`_provider_args`). Credentials are read by the provider's own SDK; Aegis ships none and stores none.

| Provider | Flags | Credentials and environment |
|---|---|---|
| Claude API (default) | `--provider anthropic [--model claude-opus-5-5]` | `ANTHROPIC_API_KEY` (or `ANTHROPIC_AUTH_TOKEN`); `ANTHROPIC_BASE_URL` for a gateway. Server-side refusal fallbacks are on, and the model that actually answered is recorded; `--no-fallbacks` turns them off. |
| Amazon Bedrock | `--provider bedrock --region eu-west-1 [--model anthropic.claude-opus-5-5]` | Standard AWS credential chain (`AWS_PROFILE`, instance role, ...). Region from `--region` or `AWS_REGION` / `AWS_DEFAULT_REGION`. `ANTHROPIC_BEDROCK_MANTLE_BASE_URL` for a VPC endpoint. Needs `pip install 'anthropic[bedrock]'`. |
| Google Vertex AI | `--provider vertex --project my-project --region us-east5` | Google Application Default Credentials (`gcloud auth application-default login` or a service account). `ANTHROPIC_VERTEX_PROJECT_ID` and `CLOUD_ML_REGION` work in place of the flags. Needs `pip install 'anthropic[vertex]'`. |
| Microsoft Foundry | `--provider foundry` | `ANTHROPIC_FOUNDRY_API_KEY`, plus `ANTHROPIC_FOUNDRY_RESOURCE` (resource name) or `ANTHROPIC_FOUNDRY_BASE_URL`. There are no Aegis flags for these. |
| OpenAI-compatible (vLLM, Ollama, LM Studio, a gateway) | `--provider openai-compat --base-url https://llm.internal/v1 --model <name>` | `AEGIS_OPENAI_COMPAT_API_KEY` if the server needs a key. Both flags are required. |
| Anthropic Messages protocol (a gateway, LiteLLM, a local server with `/v1/messages`) | `--provider anthropic-compat --base-url https://llm.internal --model <name>` | `AEGIS_ANTHROPIC_COMPAT_API_KEY` if the server needs a key; never `ANTHROPIC_API_KEY` or a stored login. Both flags are required. |
| Named endpoint, hosted or local (`openai`, `gemini`, `openrouter`, `groq`, `mistral`, `deepseek`, `xai`, `together`, `ollama`, `lmstudio`, `vllm`, `llamacpp`) | `--provider <name> --model <name>` | That endpoint's own `*_API_KEY` variable (URLs and names in [INFERENCE.md](INFERENCE.md#choosing-a-model-provider)). `--api-key-env VAR` picks a different variable. |

Other options you may need:

| Option | Default | Use |
|---|---|---|
| `--image TAG` | `$AEGIS_SANDBOX_IMAGE`, else the signed `ghcr.io/exocognosis/aegis-sandbox-python:<version>` | Pass a mirror or `aegis-sandbox-python:local` from `aegis sandbox build`. |
| `--attempts N` / `--test-attempts N` | 4 / 3 | Patch and test retry budgets per work item. |
| `--index-url URL` | PyPI | Package index for the dependency-resolve phase. The repository can never choose it. |
| `--test-exclude CRATE` | none | Leave this crate out of a Rust workspace's tests, for one that cannot build without a network. Refused for a crate that a work item or its patch changes, and recorded in the signed test command. Repeatable. |
| `--test-skip TEST` | none | Leave out one Go or Rust test by its exact name (Rust: with its module path, `module::test`), for one the sandbox cannot run (it needs a network, raw sockets, Docker or a TPM). Refused for a test in a work item's own package. The signed test command records it; the run record also names a skipped test in any other crate the patch changes. Repeatable. |
| `--allow-git-host HOST` | none | Accept Rust git dependencies from this host when `Cargo.lock` pins them to a full commit. Repeatable. |
| `--sandbox-tmp SIZE`, `--sandbox-memory SIZE` | `512m`, `2g` | Raise for large builds ("no space left on device"). The temporary space counts as memory, so raise both. |
| `--sandbox-timeout SECONDS` | `600` | Limit for one test run. |
| `--egress-host HOST` | none | An extra host the resolve phase may reach, e.g. a separate file host for your index. |
| `--no-resolve-deps` | off | Skip the resolve phase. Use it only if the repository has no third-party dependencies, or they are baked into your image. |
| `--require-locked-deps` | off | HOLD unless dependencies are hash-locked (`uv.lock`, `poetry.lock`, `requirements.txt` with `--hash`). |
| `--deps-cache DIR` | `$AEGIS_DEPS_CACHE` or `~/.cache/aegis/deps` | Dependency cache location. |
| `--sandbox none --allow-unsandboxed` | off | Runs tests on the host. Never use this for a pilot run: tests would run with your network and credentials. |

### Qualify your model (optional, spends tokens)

```bash
aegis qualify --out qual --fixtures <release checkout>/tests/fixtures/remediation \
    --image aegis-sandbox-python:local --provider bedrock --region eu-west-1
```

The fixtures are not in the wheel, so `--fixtures` must point at the release checkout. This runs 15 fixtures through
your model, with hidden acceptance tests, and reports a pass rate and a score, plus one `ok`/`MISS` line per fixture.
The `go_token` and `rs_token` fixtures need `go` and `cargo`, which the Python sandbox image lacks. They show as
`MISS ... HOLD (existing tests fail before any change)`, so the overall score tops out at 13/15. They are outside the
pilot scope: report the 13 Python fixtures, counting their `ok` lines. The evaluation report asks for this number.
Qualification uses the wider `aegis-qualification` scope on purpose, so its bundles do not verify under
`--require-scope`. Its default is qualification scope v2: staged rollout for the Ed25519 policy, cutover for X25519
(v1 stays loadable for replaying old answer books). The earlier Claude Opus 5.5 result (13/14 overall, 12/12 on the
Python fixtures, `bench/qualification/2026-12-03-opus-5.5-in-app-cd/`) predates staged rollout and is superseded
until qualification is rerun, so do not quote it as current.

## Day 3: scan and triage

```bash
aegis scan path/to/repo --out scan
```

This writes:

- `scan/REPORT.md`: the human summary;
- `scan/inventory.json`: every finding, with ID, rule, evidence, confidence and context flags;
- `scan/migration-plan.json`: findings ranked by HNDL/TNFL exposure;
- `scan/aegis.sarif`: SARIF 2.1.0, with stable finding IDs as fingerprints;
- `scan/attestation-bundle.json`: a signed inventory, with no migration.

Triage:

1. **Read the SARIF in your usual tool.** In GitHub, use the Action with `upload-sarif: true` (see the README); in
   VS Code, use the SARIF Viewer extension.
2. **Suppress false positives with a reason and an expiry.** For example, a region code "RSA" or a key-type string in
   a protocol table. Write them to `<repo>/.aegis/suppressions.json`; the file format is in
   [SUPPRESSIONS.md](SUPPRESSIONS.md). Entries without a reason, expiry or author fail the scan. Expired entries stop
   applying. Suppressed findings stay in the inventory and are still protected from patches.
3. **Baseline what you accept for now.** Run `aegis scan path/to/repo --out scan --write-baseline baseline.json`
   once, then `--baseline baseline.json` on later scans to see only new findings. Baselined findings are not
   remediated.
4. **Decide the pilot target.** Look for Ed25519 findings matching pattern `PY-ED25519-001` (pyca/cryptography: an
   import of the `ed25519` module or use of `Ed25519PrivateKey` / `Ed25519PublicKey`), in
   non-test, non-vendored Python. These are the only ones the pilot scope migrates. Everything else is reported, not
   patched; [PILOT-SCOPE.md](PILOT-SCOPE.md) lists what is out of scope.

## Day 4: remediate and review

```bash
REPO=$PWD/path/to/repo OUT=$PWD/remediation
git -C "$REPO" status --short        # must print nothing (see below)
git -C "$REPO" rev-parse HEAD        # note it: this is the base commit verifiers check
aegis remediate "$REPO" --out "$OUT" --image aegis-sandbox-python:local \
    --provider anthropic             # or your provider flags from day 2
```

The output starts with `Scope: aegis-pilot@3 sha3=08812d8e…`. Then it prints one line per work item, ending in `SHIP`
or `HOLD - <reason>`. The exit status is 0 only if every item shipped.

- `remediation/remediation-run.json` is the full run record: every finding ID, the scope, and for each item its state
  transitions, attempts, token usage, mutants, gate result, the PR title and body, and the verdict.
  It is signed with the bundle key under its own domain (`AEGIS-RUN-v1`), so a HOLD is evidenced as well as a SHIP.
  Check it with `python -m aegis verify-run remediation/remediation-run.json --trust <fingerprint>`. Without a usable
  key it is written `UNSIGNED - <reason>`; verdicts are unchanged either way.
- `remediation/escalations.jsonl` gets one line per HOLD item: the verdict, its kind and what to do (the same
  classification as `aegis_explain_hold`), and the SHA3-256 of the run record it came from. With
  `--escalate-issues OWNER/REPO` (opt-in, off by default) Aegis also opens one GitHub issue per work item and HOLD kind
  through `gh`, and never opens a second one while the first is open. A forge error is reported, never fatal.
- `remediation/agent-transcript.json` (agent-loop runs only) is every model turn in the replay format. Re-run the same
  repository with `--agent-transcript remediation/agent-transcript.json --out replay` (a different `--out`, so the
  evidence being replayed is not overwritten) to replay it with no model calls, then compare each item's verdict and
  the bundles' `subject.head.tree_sha3`. Any difference in a tool result HOLDs with `replay_divergence`. It contains repository source: keep it with
  the run, not in the PR. The run record signs its SHA3-256.
- `remediation/tree/` is a patched copy of the repository, including `.aegis/attestations/<work_item>.json` for each
  SHIP. The original repository is never modified.

Point Aegis at the repository root, with a clean working tree. Aegis copies the working tree as it is, but the
bundle records `HEAD` as the base commit, so uncommitted changes would make the recorded base wrong. If the path is
not a git repository root (for example a subdirectory of a monorepo), the bundle records no base commit, and
`--base-commit` verification fails.

### Turn a SHIP into a pull request

`aegis remediate` never pushes, merges or opens pull requests. A person does. (The only exception is
`aegis fleet next --execute`, or an MCP server started with `--fleet-execute`, which pushes and opens pull requests
with the operator's own `gh` login; it never merges. See [FLEET.md](FLEET.md).)

```bash
cd "$REPO"
git switch -c aegis/wi-ff5f53da
rsync -a --exclude .git --exclude __pycache__ --exclude .pytest_cache "$OUT/tree/" ./   # patch, new tests, bundle
git status && git diff                      # review: the work item's files, new tests, .aegis/attestations/,
                                            # and aegis_pqc_rollout.py for a staged item
git add -A && git commit -m "<PR title from remediation-run.json>"
git push -u origin aegis/wi-ff5f53da
```

`$OUT/tree` holds every shipped item at once; HOLD items are left unchanged: whatever check holds an item, Aegis
restores the tree to its state before that item (its patch, new tests and rollout helper are all removed), so later
items start from the shipped changes only. A HOLD's proposed patch stays in `applied_diff` for review. If more than one item shipped, the
simplest path is one PR with all of them (each keeps its own bundle). To split them, build each branch by hand from
that item's `applied_diff` (`git apply`), its new test files (`gate.new_tests`), its
`.aegis/attestations/<work_item>.json` and, for a staged item, the rollout helper copied from
`$OUT/tree/<items[].rollout_helper>` (`aegis_pqc_rollout.py`). Aegis installs the helper itself, so it is not in
`applied_diff`, but the patch imports it and the bundle's head tree hash covers it.

Copy the PR title and body from `items[].pr` in `remediation-run.json` (`title`, `summary`, `risk_notes`,
`touched_files`, `new_dependencies`). Reviewers should check:

- the diff touches only the files listed for the item, plus new test files, `.aegis/attestations/` and, for a staged
  item, the rollout helper `aegis_pqc_rollout.py` at `items[].rollout_helper`. It must match the shipped helper byte
  for byte: its SHA3-256 is the `helper.sha3` in the PR's rollout section;
- the existing signature field now carries the hybrid encoding. A separate side-channel field would have been HELD,
  but check anyway;
- `new_dependencies` (normally `pqcrypto`) is acceptable, and the lockfile change, if any, is what you expect;
- the repository's own CI passes on the branch;
- the rollout section of the PR description (see [Staged rollout](#staged-rollout-of-a-signature-patch) below). Aegis
  generates it from the signed rollout record. Check which strategy it states, and that a staged patch at the default
  mode is labelled as giving no PQC protection yet.

### Staged rollout of a signature patch

A Python Ed25519 patch is **staged** by default: it deploys to any service in any order and changes nothing until an
operator moves the mode. Use `--rollout cutover` only for a service that signs and verifies only for itself and has
no signatures in flight (Go, Rust and key-exchange items are always cutover). Aegis does not map or sequence services: you decide
which service runs which mode. The setting is the environment variable `AEGIS_PQC_SIGNATURE_MODE`, set per process:

| Mode | Signs | Accepts classical-only | Accepts hybrid |
|---|---|---|---|
| `classical` | classical | yes | no |
| `accept-both` (default) | classical | yes | yes |
| `sign-hybrid` | hybrid | yes | yes |
| `hybrid-only` | hybrid | no | yes |

An unknown or empty value fails closed with an error. Procedure, one configuration change per step (step 2 also
needs a code change for signers that load a persisted key):

1. **Deploy** the merged change to every signer and verifier. At the default `accept-both` this gives **no PQC
   protection yet** and no behaviour change for classical signatures.
2. **Publish keys.** Call `pqc_public_key_bytes()` on each signer (it creates the ML-DSA key on first use) and give
   that key to every verifier of its signatures. A verify-only service takes it from the JSON file named by
   `AEGIS_PQC_PEER_KEYS` (`{"<ed25519 public key hex>": "<ML-DSA-65 public key hex>"}`) or from the constructor
   argument the patch added. **This step needs a code change for a signer that loads a persisted Ed25519 key**
   (for example `TokenService(private_key=sk)`): without its ML-DSA keypair, `pqc_public_key_bytes()` and every sign
   in `sign-hybrid` raise `ValueError`, because the patch never mints a new ML-DSA key for an existing identity. Call
   `export_ml_keypair()` once, store the secret like the Ed25519 key, and pass `ml_keypair=(public, secret)` wherever
   the service is constructed. A service that generates its Ed25519 key needs no change.
3. **Signers to `sign-hybrid`**, once every verifier runs `accept-both` and holds the key. Check header, cookie and
   message size limits first: a signature grows from 64 B to about 3.4 KB.
4. **Everyone to `hybrid-only`**, once no classical signature still in circulation can be valid (the longest token or
   signature lifetime has passed). Only now are classical-only signatures rejected.
5. Removing the classical code paths (a cleanup patch) is not built yet.

A verifier with no ML-DSA key raises `RolloutConfigError` in `sign-hybrid` and `hybrid-only`, on every call. That is
deliberate, and so is the same error from a fresh instance that verifies before it has signed in a hybrid mode. Fix
step 2 rather than catching it. In `classical`, `accept-both` and `sign-hybrid` a classical-only signature is
accepted, which is the downgrade window. The checks Aegis cannot make, and the one recorded exception (`jwt_eddsa`
picks the JWT header `alg` by mode in `issue()`), are under [Limits](INFERENCE.md#limits). The Rust verifier
(aegis-attest) does not yet accept bundle format 1.3.

### Verify the bundle (reviewer, auditor, or CI)

```bash
python3 tools/aegis-verify.py bundle .aegis/attestations/wi-ff5f53da.json \
    --trust <published bundle fingerprint> \
    --require-scope 08812d8e652db613909b29ba088d4300209b1e742138ab5b6e833ae909a1c4cd \
    --require-rollout staged \
    --min-mutation-score 1.0 --min-mutants 1 --max-equivalent 0 \
    --base-commit <the HEAD you noted before remediate>
```

The verifier needs Python 3 and `pqcrypto`, and nothing else from Aegis. It prints each check as JSON, then `VERIFIED`
(exit 0) or `FAILED` (exit 1). What each check means:

| Check | Fails when |
|---|---|
| signature, signer pin | The bundle was altered, or signed by a key whose fingerprint you did not pass with `--trust`. |
| inventory / plan hashes, Merkle root | The recorded findings or plan were edited after signing. |
| policy hash, scope hash, `--require-scope` | The run used a different policy or scope document, or is not format 1.2 or later under exactly `aegis-pilot@3`. |
| scope override | Someone ran with `--scope-override`. Verifiers reject this unless you pass `--allow-scope-override`. |
| `--require-rollout staged\|cutover\|any` | The bundle has no signed `rollout` record (older than format 1.3), or its strategy differs (`any`: the strategy is neither `staged` nor `cutover`). Go, Rust and key-exchange items are always `cutover`, so `staged` rejects them. |
| `--require-policy nist-default\|cnsa-2.0` | The signed `policy_profile` is absent or different, a signed parameter set or the signer's own key is not allowed by the profile, or the run record's policy definition carries another security level. An ML-DSA-65 bundle fails `cnsa-2.0` whatever its label says. |
| `--min-mutation-score F` | Fewer than F of the judged mutants were killed. Use 1.0 for an evaluation run. |
| `--min-mutants N` | The gate judged fewer than N mutants. A patch with almost nothing to mutate proves little. |
| `--max-equivalent N` | More than N mutants were marked equivalent by a human. |
| `--base-commit SHA` | The bundle's `subject.base.git_commit` does not start with SHA (7 to 64 hex characters). |

For in-toto/DSSE tooling, wrap the same record:

```bash
aegis export-dsse .aegis/attestations/wi-ff5f53da.json --out wi-ff5f53da.dsse.json
aegis verify-dsse wi-ff5f53da.dsse.json --trust <fingerprint>
```

`export-dsse` must run where the signing key is (`AEGIS_HOME`), because it signs the envelope with the same key.

## HOLD reasons and what to do

A HOLD never changes your repository. The reason is in the console line, in `items[].verdict` and in
`items[].transitions` of `remediation-run.json`. The reasons come from `aegis/remediate/eligibility.py`,
`aegis/remediate/orchestrator.py`, `aegis/inference/port.py` and `aegis/attest.py`.

**What an agent may do next.** `aegis_explain_hold`, every line of `escalations.jsonl` and the `escalation` field of
`aegis_qualify_patch` carry an `action` and a `next_step`, from `HOLD_ACTIONS` in `aegis/holds.py`. An agent follows
it without a human:

| Action | Reasons | What the agent does |
|---|---|---|
| `retry` | rollout shape, wire contract, signing mode, post-patch re-scan, awaiting_answer, mutation (survivors) | Revise the same submission using the feedback and resubmit, within the item's attempt budget |
| `change` | context too large, invalid_output, max_tokens, replay_divergence | Change approach (split the item, `--tool-mode json`, a smaller item, a fresh live recording), then start again |
| `stop` | everything else: precondition, scope, baseline, workspace, signing, no mutants, dependencies, budget, refusal, provider_error, unsupported, internal, and any reason not listed | Stop work on the item; the escalation record is for a human |

Inside one `aegis remediate --agent-loop` run, the engine follows the table itself. A `retry` HOLD from a late check
(re-scan, wire contract, rollout shape) or from surviving mutants goes back to the model with its `next_step` while
attempts remain. A model that breaks the native tool protocol (`invalid_output`), or an adapter without tool calling
(the one `unsupported` reason that says "no tool calling"), switches the loop to `--tool-mode json` once and retries; the switch is a `RETRY` transition in the
signed run record and `agent.tool_mode` in the item that switched (later items start in JSON mode). Replays never
switch. The other `change` rows, every other `unsupported` reason and every `stop` row end the item.

The table is fail-closed: an unknown reason is `stop`, words inside a reason's detail never change its action, and no
action skips or weakens a gate.

**Python version.** If the repository declares `requires-python` (in `uv.lock` or `pyproject.toml`) and the sandbox
interpreter is outside it, the item HOLDs before pip runs: `dependency manifest not resolvable: the project requires
Python >=3.13 and the sandbox has Python 3.12.x`. Build a sandbox for that interpreter with
`aegis sandbox build --python 3.13` (same Dockerfile and isolation, base image pinned by digest) and set
`AEGIS_SANDBOX_IMAGE=aegis-sandbox-python3.13:local`.

**Before any model call.** These cost no tokens. `aegis preflight <repo> --out <dir>` (same sandbox and dependency
options as `aegis remediate`) runs exactly these checks, plus the bundle signer, and writes an unsigned
`preflight.json` of kind `preflight` with each item `READY` or a HOLD and its action; it calls no model. Run it first
when you will hand the repository to an external agent (`aegis_preflight` in MCP does the same).

| Reason starts with | Meaning | What to do |
|---|---|---|
| `precondition failed: ... rule ... not accepted` / `language ... not supported` / `context <flag>` | A finding in the item is a construct the policy cannot migrate: wrong rule or language, or a forbidden context such as `wire_identifier` (SSH key type, JOSE `crv`/`alg`), `already_hybrid`, test or vendored code. | Expected. Record it in the pilot report as inventoried, not patched. |
| `precondition failed: ... missing evidence` / `below the policy's anchor bar` | The scanner could not tie the finding to real code with enough confidence. | Check the finding in `inventory.json`. If it is noise, suppress it with a reason. |
| `precondition failed: no anchor` | The item has only string literals or code that matches no supported pattern, e.g. Ed25519 through PyNaCl or a home-grown wrapper. | Out of scope for this pilot; record it. |
| `out of pilot scope aegis-pilot@3: ...` | The construct is valid for the engine but not allowed by the pilot scope: another policy or language, an excluded path, more than 8 files, or a companion finding the scope does not admit. | Record it. `--scope-override "<reason>"` exists for an agreed exception, but the reason is signed into the bundle, and verifiers reject it unless they pass `--allow-scope-override`. Decide any override deliberately and record the reason first. |
| `no existing tests found` | No test suite was detected, so there is nothing to protect behaviour. | Add tests to the repository first. Aegis does not migrate untested code. |
| `existing tests fail before any change` | The baseline run of the repository's own tests failed in the sandbox. | Run the tests in the image yourself: `docker run --rm --network none -v "$PWD:/w" -w /w aegis-sandbox-python:local python -m pytest -q -p no:cacheprovider`. This plain run lacks the repository's third-party dependencies, so an import error there is expected. Usual causes are tests that need network or services, missing system packages, or the wrong `--image`. |
| `dependency manifest not resolvable: ...` | The manifest uses something the resolver refuses: direct URL, VCS or local-path requirements, options other than `--hash`, dynamic `pyproject.toml` dependencies, or a symlinked manifest. | Pin dependencies from an index. With `--require-locked-deps`, provide a hash-locked lockfile. |
| `dependency resolution failed: ...` | The resolve phase could not download wheels: index unreachable, no wheel for a package, or over `--deps-max-resolve-gib`. | Check egress to the index (`--index-url`, `--egress-host`), and that every dependency has a wheel. |

**During patching and testing.** These cost tokens.

| Reason starts with | Meaning | What to do |
|---|---|---|
| `refusal: ...` | The model declined, or replied with an empty diff and a rationale ("declined with an empty diff"). This is often correct, e.g. a pinned 64-byte signature in firmware. | Read the rationale. If the model is right, record it as a correct HOLD. |
| `invalid_output: ...` | The reply was not valid JSON for the schema, or named the wrong work item. | Retry once. If it repeats, send the run record. |
| `max_tokens: ...` / `provider_error: ...` | The output was truncated, or the provider returned an error (auth, quota, network). | Check credentials, quotas and egress to the model endpoint. |
| `awaiting_answer: ...` | Answer-book mode only: a recorded answer is missing. | Expected while recording an answer book. |
| `context too large: ...` | A file exceeds the per-file context cap. | Out of scope for this pilot; record it. |
| `budget: N patch attempts failed` | No proposed patch applied and passed the existing tests within the budget. | See `transitions` for the failures. Raise `--attempts` once; if it still fails, send the run record. |
| `dependency add failed: ...` | The patch needed a dependency that is not allowed or could not be added to the manifest or lockfile. | Check `items[].dependency_change`. Only the approved PQC library may be added. |
| `post-patch re-scan: classical ... has no PQC companion in the same code path` | The patch left a classical sign or verify path without its PQC half. | A correct HOLD: shipping would leave a downgrade path. Send the run record. |
| `policy cnsa-2.0: ...` | The migrated files name a parameter set outside the chosen `--policy`, or none. | Revise the patch to the profile's parameter sets. |
| `wire contract: ... side-channel hybrid ...` | The patch added the PQC signature in a new field and left the original field classical-only, so existing verifiers would still accept classical-only. | A correct HOLD that needs human design: the existing field must carry the hybrid encoding. |
| `signing mode: ... randomized-output site(s) hashed, keyed or compared ...` | After the patch, a hedged ML-DSA signature or an ML-KEM ciphertext in the item's files is still used as a map key, hashed, or byte-compared; those bytes differ on every call (Layer 1, `aegis/mode_equivalence.py`). | Retry: key, hash or compare the canonical payload and signer key id. Deterministic ML-DSA needs a verified backend and a recorded trade-off note in `.aegis/mode-equivalence.json`; the pinned pqcrypto has none. |
| `key exchange shape: ... non-isomorphic pattern(s) ...` | Before any model call: the key-agreement item uses static-static (EC)DH, multi-DH authentication (3DH/X3DH) or a static Noise pattern, which has no 1:1 ML-KEM form. | A correct HOLD that needs protocol design (ephemeral encapsulation, transcript binding, explicit authentication). |
| `system gate: <names> not passed` | After the mutation gate passed, a Layer 5 gate failed: a PQC artifact still reaches an equality, hash, map-key or size sink (`taint_sinks_clean`), the patched suite failed under seeded or unseeded entropy (`state_equivalence_fuzz_runs`), or a cookie/header/token/datagram exceeds its transport cap (`transport_boundary_check`). The tree is restored and no PR is made. | The signed bundle names the gate; the run record carries the evidence. A human decides: fix the consumer, the flaky or order-dependent test, or the transport. |
| `rollout shape: helper missing or modified ...` | The vendored `aegis_pqc_rollout.py` is absent or differs from the shipped file. | A correct HOLD: the helper must stay byte for byte. Send the run record. |
| `rollout shape: helper file modified` | The helper no longer matched at the end of the item, so the patch was discarded. | As above. |
| `rollout shape: missing helper sign call` / `missing helper verify call` | A function that held a migrated sign or verify finding does not call the helper's `sign` or `verify`. | A correct HOLD: that function would bypass the mode. Send the run record. |
| `rollout shape: PQC call outside a helper callable` | An ML-DSA sign or verify call sits outside a callable handed to the helper, so no mode controls it. | As above. |
| `rollout shape: mode is not a helper mode() call` | The helper's mode argument is not `mode()` (for example a hard-coded `"hybrid-only"`). | As above. |
| `rollout shape: helper shadowed` | A changed file rebinds the helper's module name or writes its `sys.modules` entry. | As above. |
| `rollout shape: rollout setting written` | A changed non-test file sets, updates or deletes an `AEGIS_PQC_` environment variable (for example `os.environ.setdefault("AEGIS_PQC_SIGNATURE_MODE", ...)`), which would pin the mode in code. | As above: the mode is set per process by the operator, never by the patch. |
| `budget: N patch attempts failed`, with `the rollout helper is provided by Aegis and may not be changed: <path>` in `transitions` | The proposed diff touched the helper file, or a path whose name shadows it. The guard rejects each such diff and the model retries. | Raise `--attempts` once. If it still fails, send the run record. |
| `no mutants: the gate cannot judge this patch` | No mutants could be derived from the patch. | Send the run record. |
| `mutation gate: N mutant(s) do not build` / `mutation gate: N surviving mutant(s) after 3 test attempts` / `budget: N test attempts failed` | The proposed tests did not kill every mutant, or did not pass on the migrated code and fail on the original. | Look at `survivors` in the run record (each mutant's file, line and description). Raise `--test-attempts` once; if it still fails, send the run record. |
| `bundle unsigned (...)` | Every gate passed, but signing failed: no key, `pqcrypto` missing, or `boto3` missing for KMS. No signature means no SHIP. | Fix what the hint names (`aegis keygen`, `pip install 'boto3>=1.34'`, `aegis kms-check`) and rerun. |

## Day 5: verification and the evaluation report

1. Verify every SHIP bundle with the command above, from a machine that has only the verifier and the published
   fingerprint. Keep the JSON output; the report asks for it.
2. Rerun the repository's own CI on each PR branch.
3. Fill in [PILOT-REPORT-TEMPLATE.md](PILOT-REPORT-TEMPLATE.md) from `remediation-run.json` and the bundles. Copy
   numbers from the files, never retype them. The template covers the inventory disposition, ranked channels, each
   work item and its HOLD reason, PRs, bundles, verification results, residual risk and next steps.
4. Keep `scan/`, `remediation/remediation-run.json` and the verifier outputs together for review.

## Support checklist

When something fails, send these. They contain hashes, finding IDs, rule names, file paths and line numbers, verdicts
and token counts. They contain **no source code and no secrets**:

- [ ] the console output of the failing command (with the `Scope: ... sha3=...` line);
- [ ] the `tools/pilot-dryrun.sh` summary block, if the dry run failed;
- [ ] `aegis-pqc` version (`pip show aegis-pqc`), Python version, OS, Docker version, `--image` used;
- [ ] provider and model (`--provider`, `--model`). Never send keys or tokens;
- [ ] for a HOLD: from `remediation-run.json`, each item's `id`, `policy`, `verdict`, `attempts`, `test_attempts`,
      `transitions` and `eligibility`, plus the top-level `scope`, `dependencies` and `baseline_tests_pass`.
      Read the `transitions` notes before sending: a retry note can quote a line of a test failure;
- [ ] for a verification failure: the verifier's JSON output and the fingerprint you pinned;
- [ ] `aegis kms-check` output, if you sign with KMS.

**Do not send** the repository, `remediation/tree/`, `applied_diff`, the `inference` entries, test output tails, or
the answer-book files without reviewing them first. Those contain your source code. Never send anything from
`$AEGIS_HOME`, and never send environment dumps: they hold your keys.
