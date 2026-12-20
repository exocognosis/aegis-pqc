# Contributing to Aegis-PQC

Thanks for helping move software to post-quantum cryptography. Contributions are welcome, and forks are welcome too: Aegis-PQC is Apache-2.0, free to use, fork, embed and build on, with no permission needed.

Bug reports, false-positive reports, new detection rules and new migration patterns are all welcome.

## Where conversation happens

- **Questions, ideas and show-and-tell:** [GitHub Discussions](https://github.com/exocognosis/aegis-pqc/discussions)
- **Bugs, false positives and concrete feature requests:** [GitHub Issues](https://github.com/exocognosis/aegis-pqc/issues)
- **Code, docs and tests:** pull requests against `main`, kept focused, with what you verified stated in the description
- **Security problems:** never a public issue or discussion. Report privately, see [SECURITY.md](SECURITY.md)

## Development setup

```bash
git clone https://github.com/exocognosis/aegis-pqc && cd aegis-pqc
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt && pip install -e .
python -m pytest -q                       # unit + adversarial trust-model tests
(cd core && cargo test --locked)          # Deterministic Core (Rust)
```

The Go and Rust migration patterns need `go` and `cargo` on your PATH.
Tests use a temporary `AEGIS_HOME`, so they never touch your real keys.

## Good first contributions

- **False positives / negatives:** open an issue with a minimal snippet and the expected result.
- **Detection rules:** `aegis/rules.py` (regex) and `aegis/ast_scan.py` (Python AST). Add a test in `tests/`.
- **Migration patterns:** a pattern is a refactorer (`aegis/refactor*.py`), a code template
  (`aegis/*_template.py`), generated tests and mutants (`aegis/mutate_run.py`). The mutation
  gate must kill 100% of mutants on your reference example in `examples/`.

## Ground rules

- Use only standardized algorithms (FIPS 203/204/205 and established hybrids). No new primitives.
- Changes to signing, verification, Merkle or key handling need a negative test in
  `tests/test_trust.py` showing the attack you are preventing fails.
- Keep pull requests focused; describe what you verified and how.
- Don't edit `CHANGELOG.md`: add a fragment under `changes/` ([changes/README.md](changes/README.md)), so parallel
  pull requests don't conflict. New subcommands are one line in `aegis.cli.COMMANDS`, in alphabetical order.
- **No contributor license agreement.** Aegis-PQC is open source under the
  [Apache License 2.0](LICENSE). By submitting a contribution, you agree to license
  it under Apache-2.0, and you confirm you have the right to do so. That is the whole
  agreement. Please add a `Signed-off-by:` line to commits if you can (Developer
  Certificate of Origin style), but a missing sign-off will not block a good fix.
- Everything in this repository is Apache-2.0, including `tools/aegis-verify.py`
  and `docs/ATTESTATION-FORMAT.md`.
- Follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Reporting security issues

Do not open public issues for vulnerabilities. See [SECURITY.md](SECURITY.md).
