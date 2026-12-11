# One-Command Setup Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:executing-plans. Steps use checkbox syntax.

**Goal:** `aegis setup <repo>` plus preflight-first `remediate` and an MCP readiness line, so both paths are one setup
line and one command. **Spec:** `docs/superpowers/specs/2026-12-11-one-command-setup-design.md`

## Global Constraints
- Never weaken the sandbox, the 100% mutation gate or signing; no key is created except by `aegis setup`/`keygen`.
- Tests use a temp `AEGIS_HOME`; no docker in tests (monkeypatch `sandbox_image.build` / presence check).

## Review Focus
- `AEGIS_SANDBOX_IMAGE` set: it still wins over the saved choice.
- A Cargo repo: setup builds the Rust image and does not overwrite the saved Python choice.
- A repo requiring a Python no pinned base satisfies: setup exits 2 with the known versions.
- Setup run twice: no second key, no rebuild of a present image.
- `--answers` remediate: no preflight (replays stay byte-identical).

### Task 1: saved image and Python choice (`aegis/sandbox_image.py`)
- Produces: `saved_image() -> str|None`, `save_image(tag) -> None` (`$AEGIS_HOME/sandbox.json`), `default_image()`
  precedence env > saved > published; `python_for(repo) -> str|None` (None = default image; raises ValueError when no
  pinned base satisfies); `DEFAULT_PYTHON = "3.12"`; `image_present(tag) -> bool` (`docker image inspect`).
- Tests (`tests/test_setup.py`): env beats saved; saved beats published; python_for None for no spec / `>=3.10`,
  "3.13" for `>=3.13`, ValueError for `>=3.99`.

### Task 2: `aegis setup` (`aegis/cli.py`)
- Produces: `setup_cmd(argv)`, COMMANDS entry, usage line.
- Tests: fresh home → key created, build called once with the 3.13 tag for a `>=3.13` repo, saved; second run → no
  new key ("existing"), no build when present; Cargo repo → Rust build, saved choice untouched; unknown Python → 2.

### Task 3: preflight-first remediate, MCP readiness
- `remediate_cmd`: unless `--answers`, `Orchestrator(None, same runner, ...).preflight(repo, out/preflight)`; no READY →
  print HOLDs, exit 1, port never built; else `o.run(repo, out, only=set(ready))`.
- `aegis mcp` main: `readiness_line(image) -> str` printed to stderr.
- Tests: remediate with a signer missing → exit 1 and `_make_port` not called; READY subset passed as `only`;
  readiness line names the fingerprint or `aegis setup`.

### Task 4: docs
- README Quickstart and MCP section, `docs/MCP.md` setup, `changes/one-command-setup.added.md`. Full suite.
