# Files Not Scanned (COBOL Phase 0) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Read the source extensions Aegis skips today, and report every source file it still cannot read.

**Architecture:** Extend the two extension tables and the Rust core's copy of the first. A new module, `aegis/unscanned.py`, decides what counts as an unread source file; `scan_path` feeds it and puts its counts in the inventory.

**Tech Stack:** Python 3.11+, pytest, tree-sitter (already installed), Rust core for the parity test.

**Spec:** `docs/superpowers/specs/2026-12-24-cobol-transition-design.md`, section "Phase 0"

## Global Constraints

- Branch `feat/files-not-scanned` from `origin/main`. One pull request. The design and the three plans go in it.
- Existing finding IDs do not change. No new dependency.
- `tests/test_core_parity.py` requires `core/rules/rules.json` `languages` to equal `aegis.rules.LANGUAGES`.
- `files_not_scanned` is `{"total": n, "by_extension": {".kt": 12, ".pli": 3}}`: counts only, never file names.
- Do not edit `CHANGELOG.md`; add a fragment in `changes/`.
- Use a virtual environment set up as CI does: `pip install -r requirements.txt -r requirements-agents.txt`. Without the tree-sitter parsers the C++ tests fail for the wrong reason.
- Before Task 1, run `python -m pytest -q` and keep the list of failures. "Suite passes" below means no failure outside it.

## Review Focus

- JSX text with an apostrophe (`<p>Don't</p>`): code on the following lines is still scanned as code. (Task 1)
- A header named `.hpp` that includes OpenSSL and is included by a `.cpp`: the `.cpp` call still resolves. (Task 1)
- A source file the user has no permission to read: counted, and the scan finishes. (Task 2)
- A repository of only unreadable languages: the report must not look clean. (Task 2)
- Extensionless data such as `LICENSE`, `Makefile` or a binary: not counted. (Task 2)

---

### Task 1: Read the skipped extensions

**Files:**
- Modify: `aegis/rules.py` (`LANGUAGES`), `aegis/ts_detect.py` (`LANG_OF_EXT`), `aegis/taint_sinks.py` (`NOT_CHECKED_EXT`), `core/rules/rules.json` (`languages`)
- Test: `tests/test_extensions.py`

**Interfaces:**
- Produces: `LANGUAGES` with these added entries: `.tsx .mts .cts` = `"TypeScript"`; `.jsx .mjs .cjs` = `"JavaScript"`; `.cxx` = `"C++"`; `.hpp .hh .hxx` = `"C/C++ header"`.

- [ ] **Step 1: Write the failing tests**

```python
JS = "import crypto from 'node:crypto';\nconst k = crypto.generateKeyPairSync('rsa', {modulusLength: 2048});\n"
CPP = "#include <openssl/rsa.h>\nvoid f() { RSA_generate_key_ex(r, 2048, e, 0); }\n"

@pytest.mark.parametrize("ext,text", [(e, JS) for e in (".tsx", ".jsx", ".mjs", ".cjs", ".mts", ".cts")]
                                   + [(e, CPP) for e in (".cxx", ".hpp", ".hh", ".hxx")])
def test_extension_is_scanned_and_ranked(tmp_path, ext, text):
    (tmp_path / f"a{ext}").write_text(text)
    inv = scan_path(str(tmp_path))
    assert inv["files_scanned"] == 1 and inv["by_algorithm"].get("RSA", 0) >= 1

def test_tables_agree():
    assert all(LANG_OF_EXT[e] == lang for e, lang in LANGUAGES.items() if e != ".rb")

@pytest.mark.parametrize("ext", [".jsx", ".tsx"])
def test_jsx_apostrophe_does_not_hide_code(tmp_path, ext):
    (tmp_path / f"a{ext}").write_text("import crypto from 'node:crypto';\nconst P = () => <p>Don't</p>;\n"
                                      "const k = crypto.generateKeyPairSync('rsa', {modulusLength: 2048});\n")
    assert [f["line"] for f in ranked(scan_path(str(tmp_path))["findings"]) if f["rule"] == "RSA_KEYGEN"] == [3]

def test_call_resolves_through_hpp(tmp_path):
    (tmp_path / "w.hpp").write_text("#include <openssl/rsa.h>\n")
    (tmp_path / "a.cpp").write_text('#include "w.hpp"\nvoid f() { RSA_generate_key_ex(r, 2048, e, 0); }\n')
    assert any(f["file"] == "a.cpp" for f in ranked(scan_path(str(tmp_path))["findings"]))
```

- [ ] **Step 2: Run them.** `python -m pytest tests/test_extensions.py -q`. Expected: FAIL, `files_scanned` is 0.
- [ ] **Step 3: Add the entries** to `LANGUAGES`, `LANG_OF_EXT` and `rules.json`. `NOT_CHECKED_EXT` gets the same extensions with its own lower-case names (`typescript`, `javascript`, `cpp`).
- [ ] **Step 4: Run** `python -m pytest tests/test_extensions.py tests/test_core_parity.py -q`. Expected: PASS (parity runs may skip). If the apostrophe test fails, fix `_classify_c_like` in `aegis/findings.py` so a `'` string never continues past its line.
- [ ] **Step 5: Check the published numbers have not moved.** `python tools/measure.py --check` and `python -m aegis bench-scanner --gate`. Expected: both exit 0.
- [ ] **Step 6: Check the Rust core.** `scripts/core-vendor.sh`, then in `core/`: `cargo test --release --offline` and `cargo build --release --offline`; then `AEGIS_CORE_BIN=core/target/release/aegis-core python -m pytest tests/test_core_parity.py -q`. Expected: PASS, none skipped.
- [ ] **Step 7: Commit** `fix(scanner): read .tsx, .jsx, .mjs, .cjs, .mts, .cts, .cxx, .hpp, .hh and .hxx`.

### Task 2: Report what was not scanned

**Files:**
- Create: `aegis/unscanned.py`, `changes/files-not-scanned.added.md`, `changes/skipped-extensions.fixed.md`
- Modify: `aegis/scanner.py` (`scan_path`), `aegis/cli.py` (`main`), `docs/SCANNER-EVIDENCE.md`
- Test: `tests/test_unscanned.py`

**Interfaces:**
- Produces: `KNOWN_SOURCE_EXT: frozenset[str]`; `looks_like_source(path: str) -> bool`; `class Unscanned` with `note(filename: str) -> None` and `block() -> dict`. Inventory key `files_not_scanned`. Phase 1 stops calling `note` for COBOL files it reads.

`KNOWN_SOURCE_EXT` is exactly: `.kt .kts .scala .swift .php .m .mm .pl .pm .ps1 .vb .fs .dart .lua .r .jl .ex .exs .erl .hs .clj .groovy .sol .zig .nim .vue .svelte .sh .bash .f .f90 .ada .adb .pas .cbl .cob .cobol .cpy .pli .pl1 .asm .s .hlasm .jcl .rexx .rex .pco .sqb`.

- [ ] **Step 1: Write the failing tests**

```python
def test_counts_by_extension(tmp_path):
    for n in ("a.kt", "b.kt", "c.pli", "logo.png", "LICENSE", "Makefile"):
        (tmp_path / n).write_text("x\n")
    (tmp_path / "PAYROLL").write_text("000100 IDENTIFICATION DIVISION.\n")
    (tmp_path / "tool").write_text("#!/usr/bin/env perl\n")
    (tmp_path / "blob").write_bytes(b"\x00\x01#!")
    assert scan_path(str(tmp_path))["files_not_scanned"] == {
        "total": 5, "by_extension": {"(none)": 2, ".kt": 2, ".pli": 1}}

def test_clean_repo_reports_zero(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n")
    assert scan_path(str(tmp_path))["files_not_scanned"] == {"total": 0, "by_extension": {}}

@pytest.mark.skipif(os.geteuid() == 0, reason="root reads everything")
def test_unreadable_file_is_counted(tmp_path):
    p = tmp_path / "a.py"; p.write_text("x = 1\n"); p.chmod(0)
    assert scan_path(str(tmp_path))["files_not_scanned"]["by_extension"] == {".py": 1}

def test_cli_and_report_say_so(tmp_path, capsys):
    (tmp_path / "src").mkdir(); (tmp_path / "src" / "a.kt").write_text("x\n")
    main(["scan", str(tmp_path / "src"), "--out", str(tmp_path / "out")])
    line = "**Not scanned: 1 source file(s)** Aegis cannot read (.kt 1). No findings there does not mean no cryptography."
    assert line in (tmp_path / "out" / "REPORT.md").read_text() and line in capsys.readouterr().out
```

- [ ] **Step 2: Run them.** `python -m pytest tests/test_unscanned.py -q`. Expected: FAIL, `KeyError: 'files_not_scanned'`.
- [ ] **Step 3: Implement `aegis/unscanned.py`.** `looks_like_source` reads the first 65,536 bytes and is true for a `#!` start or, in the text decoded as UTF-8 or cp037, any of: a COBOL `ID DIVISION` / `IDENTIFICATION DIVISION`; a JCL statement (`//NAME JOB`, `EXEC`, `DD` or `PROC`); a first comment containing `REXX`; a copybook data line (level number, name, `PIC`); PL/I `PROC OPTIONS(MAIN)`; an assembler `CSECT` or `DSECT`. It is also true for a regular file that cannot be opened. `by_extension` is sorted by key, lower case, with `(none)` for no extension.
- [ ] **Step 4: Call it from `scan_path`** in each place a file is passed over: a known source extension, an extensionless file that looks like source, an `OSError` on open, a config or manifest over 1,000,000 bytes, and a folder that cannot be listed (key `(folder)`). The MCP `scan` summary carries the block too.
- [ ] **Step 5: Print the line** in `REPORT.md` directly after the `Repo:` line, only when the total is not zero. List at most 8 extensions, largest count first, then `...`.
- [ ] **Step 6: Run** `python -m pytest -q`. Expected: suite passes.
- [ ] **Step 7: Document** the block in `docs/SCANNER-EVIDENCE.md`, including that `SKIP_DIRS` folders are not counted. Write both fragments; run `python tools/changelog.py check`.
- [ ] **Step 8: Commit** `feat(scanner): report source files that were not scanned`.

**Amended after the whole-branch review (these replace the narrower wording above):**

- The extension list also holds `.ipynb .pyw .pyx .jsp .ksh .zsh .psm1 .bat .cmd .sql .cshtml .phtml .erb .gradle .vbs .fsx .tcl .f95 .for .inl .ipp .c++ .cu .sqc .pc .clist .bms`.
- A file that was read but not examined is counted too: one with a UTF-16 mark or NUL bytes, and one over the parser's size limit that has a line the pattern pass skips. It is still scanned as before, so it can appear in both counts and no finding changes.
- A scan that read no file says so on its own line and names the folders it never enters.
- The dashboard, the CBOM and the SARIF file carry the count as well as the inventory.

### Task 3: Regenerate the open-source benchmark

**Files:**
- Modify: `tools/oss_benchmark.py` (`measure`, `render`, `_render_triage`), `bench/oss-benchmark-results.json`, `docs/OSS-PQC-BENCHMARK.md`, and any count quoted from it in `README.md`
- Test: `tests/test_oss_benchmark.py`

- [ ] **Step 1: Write failing tests:** `measure(inv, 1.0)["not_scanned"] == 3` for an inventory whose total is 3; the rendered text contains `Labelled on 2026-12-21, before .tsx, .jsx, .mjs, .cjs and C++ header files were read`.
- [ ] **Step 2: Implement** the field, a "Not scanned" column in the per-repository table, and that sentence. Do not change the labels in `bench/oss-triage.json`.
- [ ] **Step 3: Run** `python tools/oss_benchmark.py` in the background (network, about 4 minutes; it fetches and reads the targets and never runs their code). Expected: 46 targets, no new failures.
- [ ] **Step 4: Check the change.** Compare old and new results per target: counts may rise only in repositories that contain the new extensions. Explain any other change before going on.
- [ ] **Step 5: Update quoted counts.** `grep -rn "8,587\|8587" README.md docs` and correct each hit.
- [ ] **Step 6: Run** `python -m pytest -q`, then **commit** `docs: regenerate the OSS benchmark with the added extensions`.
