# One-command path as the default for both agent-loop and MCP

Status: approved 2026-12-11. Step 4 of the agentic-migration list.

## Intent
A third party points either Aegis's own agent loop (their model) or their own MCP coding agent at a repository and
gets a signed SHIP or a structured HOLD, with minimal setup. The sandbox, the 100% mutation gate and the signed
attestation stay mandatory on both paths. The end user stays in control of keys: a key is only ever created by a
command they run.

## Today
Install, then `aegis keygen`, `aegis sandbox build [--python X]`, `export AEGIS_SANDBOX_IMAGE=...`, `aegis preflight`,
then `aegis remediate --agent-loop`. MCP is a separate README section. `aegis remediate` calls the model even when the
signer is missing (the bundle then HOLDs unsigned after the spend). `aegis migrate` is the legacy deterministic demo.

## Design
1. `aegis setup <repo>` (idempotent): create the bundle signing key only if none exists (print its fingerprint either
   way); pick the sandbox image for the repo (Rust image for a Cargo workspace; else the Python image whose
   interpreter satisfies the repo's `requires-python`, the default 3.12 image when it does or nothing is declared);
   build it when missing or built by another Aegis version (version label); print the next command for each path.
2. Image precedence: `--image` > `AEGIS_SANDBOX_IMAGE` > per repository at run time (`image_for`: the Rust image for
   a Cargo workspace, else the local build matching the repository's Python when present) > published image.
   Revised after review: an earlier draft saved one global choice, which broke a second repository with another
   Python and pinned a stale `:local` image across upgrades.
3. `aegis remediate` (live model, not `--answers`) runs the zero-token preflight first. No READY item: print the HOLDs
   and exit 1 without calling the model. (The port object is built first so bad provider options still fail as usage
   errors; building it calls no model.) Otherwise run only the READY items.
4. `aegis mcp` prints a readiness line on start (signer fingerprint or the setup hint; the image it will use).
5. README Quickstart: one install-and-setup line, then the two paths side by side. `docs/MCP.md` setup uses
   `aegis setup`.

## Non-goals
Automatic key creation; renaming the legacy `migrate`; new flags that weaken the sandbox, gate or signing; publishing
images.

## Approaches considered
Docs only (setup stays four commands); auto-keygen inside remediate/mcp (takes key control away); the picked design.
