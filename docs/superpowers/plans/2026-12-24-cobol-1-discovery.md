# COBOL Discovery (Phase 1) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Find every ICSF public-key call in exported COBOL source and name its algorithm, or report it as unresolved.

**Architecture:** A new package, `aegis/cobol/`, reads COBOL into tokens, builds a small model of data items and statements, works out which literals can reach a call, and matches calls against a data file of ICSF services. `scan_path` runs it as a separate pass and merges the findings.

**Tech Stack:** Python 3.11+ standard library only, pytest.

**Spec:** `docs/superpowers/specs/2026-12-24-cobol-transition-design.md`, section "Phase 1". The ICSF table there is binding.

## Global Constraints

- Branch `feat/cobol-discovery`, on top of `feat/files-not-scanned`. One pull request.
- No new dependency. COBOL stays out of `LANGUAGES` and `RULES`; `core/` is not touched.
- Never guess: a call is resolved, or it is reported as unresolved. The rule array is found by argument position, never by field name.
- An inventory of a repository without COBOL is byte-identical to before (Task 6, Step 5).
- Key labels never reach the inventory, SARIF or a snippet: any literal that is not a service name or a known keyword is stored as `'...'`.
- Targets, fixed before measuring: held-out precision at least 0.95 on resolved calls; zero silent misses; 1,000,000 lines in under 60 seconds on one core.
- Tests use `cob(*lines)`, a helper in `tests/cobol_util.py` that prefixes 7 blanks to each line and joins them, so fixtures are fixed format.

## Review Focus

- Source saved as Latin-1 with accented comments: read, not dropped as undecodable. (Task 1)
- A `MOVE` inside an `IF` that ends with a period, followed by the call: both values stay possible. (Task 4)
- A rule array built as `FILLER` items with `VALUE`, seen through `REDEFINES`: resolved. (Task 4)
- Several programs in one file, with the same field names: values do not leak between them. (Task 2)
- One copybook containing the call, included by many programs: one finding, not hundreds. (Task 6)

---

### Task 1: Read COBOL source into tokens

**Files:**
- Create: `aegis/cobol/__init__.py`, `aegis/cobol/source.py`, `tests/cobol_util.py`
- Test: `tests/test_cobol_source.py`

**Interfaces:**
- Produces:
  - `Token(kind: str, text: str, file: str, line: int)`, frozen; `kind` is `word`, `str`, `num`, `op` or `.`. Words are upper case; `str` text has no quotes.
  - `Source(rel: str, kind: str, encoding: str, fmt: str, tokens: tuple[Token, ...], line_count: int)`; `kind` is `program` or `copybook`, `fmt` is `fixed` or `free`.
  - `Config(programs, copybooks, fmt, modules, points)` and `load_config(root) -> Config`, from `.aegis/cobol.json`. Unknown keys or a wrong type raise `CobolConfigError(ValueError)`.
  - `decode(data: bytes) -> tuple[str, str] | None` (text, encoding); `detect_format(text) -> str`; `tokenize(text, fmt, rel) -> list[Token]`.
  - `find_sources(root, config) -> tuple[list[Source], list[str]]`; the list is of relative paths that could not be decoded.

- [ ] **Step 1: Write the failing tests**

| Test | Asserts |
|---|---|
| `test_fixed_columns` | columns 1-6 and 73-80 never appear in a token |
| `test_comments` | nothing from a line with `*` or `/` in column 7, or after `*>` |
| `test_debug_line` | a `D` in column 7 is a comment |
| `test_continuation` | `'CSND` continued by `-    'DSG'` gives one `str` token `CSNDDSG`, on the first line |
| `test_free_format` | detected from `>>SOURCE FORMAT FREE`, and from code starting in columns 1-7 |
| `test_case_and_quotes` | `call "csnddsg"` gives word `CALL`, str `csnddsg`; a doubled quote is one quote |
| `test_tabs` | a line starting with a tab is code, not a sequence number |
| `test_decode` | UTF-8, cp037 with newlines, cp037 as 80-byte records with none, and Latin-1 with `é` in a comment all give the same tokens; random bytes give `None`; a copybook holding only `CALL 'CSNDDSG' USING A B.` is read |
| `test_discovery` | `.cbl .cob .cobol` and an extensionless file with `ID DIVISION` are programs; `.cpy`, and a file named by a `COPY`, are copybooks; `SKIP_DIRS` is honoured |

- [ ] **Step 2: Run them.** `python -m pytest tests/test_cobol_source.py -q`. Expected: FAIL, no module `aegis.cobol`.
- [ ] **Step 3: Implement.** `decode` tries strict UTF-8, then cp037, then Latin-1. For a known extension, or a member named by a `COPY`, valid UTF-8 without NUL bytes is accepted as it is. Markers (`DIVISION`, `PIC`, `COPY`, `CALL`, `MOVE`, `PERFORM`, or a level number followed by a name) only choose between cp037 and Latin-1; with none in either, the answer is `None`. cp037 decodes newline byte 0x15 to `\x85`: turn it into `\n`.
- [ ] **Step 4: Run them.** Expected: PASS.
- [ ] **Step 5: Commit** `feat(cobol): read fixed, free and EBCDIC source into tokens`.

### Task 2: Model data items and statements

**Files:**
- Create: `aegis/cobol/model.py`
- Test: `tests/test_cobol_model.py`

**Interfaces:**
- Consumes: `Source`, `Token`.
- Produces:
  - `DataItem(name, level, parent, offset, size, value, section, record, occurs, line)`; `offset` is from the start of its 01 record, `section` is `file`, `working`, `local` or `linkage`.
  - `Operand(kind, text, of, subscript, ref)`; `kind` is `literal`, `item` or `other`; `of` holds the `OF`/`IN` qualifiers; `subscript` is an `int`, `"variable"` or `None`; `ref` is `(start, length)` for reference modification, `"variable"`, or `None`.
  - `Call(kind, target, args, file, line, paragraph, text, index)`; `kind` is `call`, `link` or `xctl`; `index` is the statement number.
  - `Write(dst, src, index, call, position)`; `src` is an `Operand`, or `None` for a value that cannot be known. For an item passed by reference, `call` and `position` say which call and argument; otherwise both are `None`.
  - `Program(id, file, items, conditions, calls, writes, breaks, using, sql_hosts, missing_copybooks)` with `find(op: Operand) -> list[DataItem]`.
  - `parse(src: Source, copybooks: dict[str, Source]) -> list[Program]`.

- [ ] **Step 1: Write the failing tests**

| Test | Asserts |
|---|---|
| `test_offsets` | group of three `PIC X(8)`: offsets 0, 8, 16; group size 24 |
| `test_sizes` | `X(256)` 256; `9(4) COMP` 2; `S9(9) COMP-5` 4; `S9(7) COMP-3` 4; `POINTER` 4; `X(8) OCCURS 3` 24 |
| `test_redefines` | the redefining item shares offset and record with the original |
| `test_call_args` | `CALL X USING BY REFERENCE A, B BY CONTENT 'C' OMITTED LENGTH OF D RETURNING E END-CALL` has 5 args |
| `test_call_ends` | args stop at a verb, a period, `ON EXCEPTION` and `END-CALL` |
| `test_qualified` | `RULE-1 IN RULE-ARRAY-S` finds only the item in that group |
| `test_copy` | `COPY SIGREC REPLACING ==:P:== BY ==WS==` expands; `EXEC SQL INCLUDE X END-EXEC` and `++INCLUDE X` count as `COPY`; a missing or self-including copybook is named in `missing_copybooks` |
| `test_cics` | `EXEC CICS LINK PROGRAM('A') COMMAREA(B) END-EXEC` gives kind `link` with arg `B`; `XCTL` likewise |
| `test_unknown_writes` | `ACCEPT`, `READ INTO`, `STRING`, `COMPUTE`, `ADD`, `MOVE CORRESPONDING`, SQL `INTO :X` and CICS `INTO(X)` targets are writes with `src=None`; `INITIALIZE` writes spaces |
| `test_unmodelled_statement` | a verb the model does not know, naming an item, is a write to it with `src=None` |
| `test_call_writes` | an argument by reference is a write carrying its call and position; `BY CONTENT` and `BY VALUE` are not writes |
| `test_two_programs` | two `PROGRAM-ID`s in one file give two programs, each with its own items and calls |

- [ ] **Step 2: Run them.** `python -m pytest tests/test_cobol_model.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement.** `breaks` holds the index of every statement after which earlier writes are no longer certain: a paragraph label, `IF`, `ELSE`, `EVALUATE`, `WHEN`, `PERFORM`, `GO TO`, every `END-` scope terminator, and a period that closes an open conditional. Statements known only to read (`DISPLAY`, `IF`, `EVALUATE`, `WRITE`, `REWRITE`, `PERFORM`) write nothing, except that `PERFORM VARYING X` writes `X`; anything else that is not modelled counts as writing every item it names.
- [ ] **Step 4: Run them.** Expected: PASS.
- [ ] **Step 5: Commit** `feat(cobol): model data items, calls and copybooks`.

### Task 3: The ICSF service table

**Files:**
- Create: `aegis/cobol/icsf.py`, `aegis/data/icsf-services.json`
- Modify: `pyproject.toml` (package data for `aegis` gains `"data/*.json"`)
- Test: `tests/test_cobol_icsf.py`

**Interfaces:**
- Produces:
  - `Service(name, role, args, artifact, keywords, default, outputs, source)`; `role` is `sign`, `verify`, `transport`, `agree` or `key`; `args` is the number of arguments; `outputs` is the set of positions the service writes.
  - `service(name: str) -> Service | None`, case-insensitive, by any alias; `is_icsf_name(name) -> bool` for any other `CSN*`/`CSF*` name.

- [ ] **Step 1: Write the failing tests.** Name, role, artifact position and default for every row of the spec's service table, plus:

```python
def test_aliases_and_unlisted():
    assert service("csnfdsg") is service("CSFDSG") is service("CSNDDSG")
    assert service("CSNBENC") is None and is_icsf_name("CSNBENC") and not is_icsf_name("BANKSIGN")

def test_rule_array_is_never_an_output():
    assert all(5 not in s.outputs and 4 not in s.outputs for s in all_services())
```

- [ ] **Step 2: Run them.** `python -m pytest tests/test_cobol_icsf.py -q`. Expected: FAIL.
- [ ] **Step 3: Write the data file** from the spec's table, with IBM's page as `source` on every row. A keyword ending in `*` is a prefix. A keyword maps to an algorithm name, `pqc:ML-DSA`, `pqc:ML-KEM`, or `none` for symmetric. Take `outputs` from the "Direction" of each parameter; `Input/Output` counts as an output.
- [ ] **Step 4: Check the table against IBM's current guide** (z/OS 3.1 or 3.2, "Callable services"). Add keywords that are missing, with their source. If a page cannot be read, mark that row `"checked": "HCR77D2"` and say so in the pull request.
- [ ] **Step 5: Check packaging.** Build a wheel and list it: `aegis/data/icsf-services.json` is inside.
- [ ] **Step 6: Run the tests.** Expected: PASS. **Commit** `feat(cobol): ICSF service table`.

### Task 4: Work out which values reach a call

**Files:**
- Create: `aegis/cobol/values.py`
- Test: `tests/test_cobol_values.py`

**Interfaces:**
- Consumes: `Program`, `Operand`, `Call`, `Write`, `service`.
- Produces:
  - `Values(literals: frozenset[str], complete: bool)`; `complete` is false when a value could come from somewhere unseen.
  - `resolve(program, op, call) -> Values`, for program names and counts.
  - `rule_slots(program, op, call, count: Values) -> list[Values]`: one entry per 8-byte keyword, blanks stripped, so a blank slot is `""`. Limited to the largest count only when `count.complete`.

- [ ] **Step 1: Write the failing tests** (`V(...)` is `Values(frozenset({...}), complete)`)

| Test | Source shape | Expected |
|---|---|---|
| `test_name_in_variable` | `MOVE 'CSNDDSG' TO SVC. CALL SVC` | `{CSNDDSG}`, complete |
| `test_88_and_entry` | `SET USE-SIGN TO TRUE`; `SET P TO ENTRY 'CSNDDSG'` | `{CSNDDSG}` in each |
| `test_chain` | literal moved to A, A to B, `CALL B` | `{CSNDDSG}`, complete |
| `test_parts` | `RSA`, `PKCS-1.1`, `SHA-256` moved to three sub-items | three one-value slots |
| `test_concatenated` | `VALUE 'ECDSA   SHA-256 MESSAGE '` | `ECDSA`, `SHA-256`, `MESSAGE` |
| `test_filler_redefines` | `FILLER` values read through a redefining item | as `test_parts` |
| `test_count_limits` | count 1, three keywords present | one slot |
| `test_reuse_straight_line` | buffer set to `RSA`, call, set to `ECDSA`, call | first call `{RSA}`, second `{ECDSA}` |
| `test_conditional_period` | `MOVE 'RSA' TO R. IF X MOVE 'ECDSA' TO R. CALL` | `{RSA, ECDSA}`, complete |
| `test_other_paragraph` | two paragraphs set the buffer, a third calls | both values |
| `test_linkage` | rule array in `LINKAGE`, never set | no literals, not complete |
| `test_unknown_write` | `ACCEPT R` as well as `MOVE 'RSA' TO R` | `{RSA}`, not complete |
| `test_icsf_input_is_not_a_write` | two `CALL SVC` with `SVC` = `CSNDDSG`, same rule array | complete both times |
| `test_other_call_is_a_write` | `CALL 'FILLRULE' USING R` before the ICSF call | not complete |
| `test_partial_overlap` | `MOVE 'X' TO R(3:1)` after `MOVE 'RSA' TO R` | not complete |
| `test_subscripts` | `MOVE` to `R-ELEM(2)`, then to `R-ELEM(I)` | slot 2 only; then no slot is complete |
| `test_unknown_count` | count set by `ACCEPT` | every slot is kept |

- [ ] **Step 2: Run them.** `python -m pytest tests/test_cobol_values.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement per slot, by byte range in the 01 record:**
  1. Walk back from the call. Stop at the first index in `breaks`, or at the first write that touches the slot at all. A write that covers only part of it makes the slot not complete.
  2. If a covering write was found, the slot is that write's value alone.
  3. Otherwise the slot is every write in the program that covers it, plus its `VALUE`. It is complete only if each source is known, no write touches just part of it, and the item is not in `linkage` or `file`.
  4. For a write made by a call, resolve that call's target first. If it is a known service and the position is not one of its `outputs`, ignore the write. Carry a set of calls being resolved: meeting one again counts as unknown.
  5. `MOVE` pads with blanks or truncates to the target's size. Follow item-to-item moves with a visited set.
- [ ] **Step 4: Run them.** Expected: PASS.
- [ ] **Step 5: Commit** `feat(cobol): resolve program names and rule arrays`.

### Task 5: Decide the algorithm

**Files:**
- Modify: `aegis/cobol/icsf.py`
- Test: `tests/test_cobol_decide.py`

**Interfaces:**
- Consumes: `Service`, `Values`, `rule_slots`.
- Produces:
  - `Decision(algorithms, pqc, unresolved, input, hashes)`; `input` is `hash`, `message` or `None`.
  - `decide(svc: Service, slots: list[Values] | None) -> Decision`; `None` means the rule array could not be read, and is always unresolved.
  - `ALGORITHMS: dict[str, dict]`, `UNRESOLVED_RULE = "ICSF_UNRESOLVED"`, `EXTRA_RULES` (a tuple in the same shape as a `RULES` row).

`ALGORITHMS` (rule, surface, HNDL, TNFL, severity, replacement, standard):

| Algorithm | Rule | Surface | HNDL | TNFL | Sev | Replacement | Standard |
|---|---|---|---|---|---|---|---|
| `RSA signature` | `RSA_KEYGEN` | signature | no | yes | 9 | ML-DSA-65 (hybrid with RSA during transition) | FIPS 204 |
| `RSA key transport` | `RSA_KEYGEN` | key-agreement | yes | no | 10 | ML-KEM-768 (hybrid with ECDH) | FIPS 203 |
| `RSA key` | `RSA_KEYGEN` | signature | yes | yes | 9 | ML-DSA-65 (sign) / ML-KEM-768 (enc) | FIPS 204/203 |
| `ECDSA`, `EC Schnorr` | `ECDSA` | signature | no | yes | 9 | ML-DSA-65 (hybrid with ECDSA during transition) | FIPS 204 |
| `EdDSA` | `ED25519` | signature | no | yes | 8 | ML-DSA-65 (hybrid with EdDSA during transition) | FIPS 204 |
| `ECDH` | `ECDH_X25519` | key-agreement | yes | no | 10 | ML-KEM-768 (hybrid with ECDH) | FIPS 203 |
| `EC key` | `ECDSA` | signature | yes | yes | 9 | ML-DSA-65 / ML-KEM-768 hybrid | FIPS 204/203 |
| `DSA` | `DSA_DH` | signature | no | yes | 8 | ML-DSA-65 | FIPS 204 |

- [ ] **Step 1: Write the failing tests.** One per keyword group in the spec's service table, plus the following (`V(...)` as in Task 4):

```python
def test_default_needs_every_slot():
    dsg = service("CSNDDSG")
    assert decide(dsg, [V("SHA-256"), V("PKCS-1.1")]).algorithms == ("RSA signature",)   # IBM's default
    assert decide(dsg, [V("SHA-256"), V(complete=False)]).unresolved                     # could be ECDSA

def test_several_values_are_all_reported():
    d = decide(service("CSNDDSV"), [V("RSA", "ECDSA")])
    assert d.algorithms == ("ECDSA", "RSA signature") and not d.unresolved

def test_known_value_beside_an_unknown_one():
    d = decide(service("CSNDDSV"), [V("RSA", complete=False)])
    assert d.algorithms == ("RSA signature",) and d.unresolved

def test_pqc_is_not_a_finding():
    d = decide(service("CSNDDSG"), [V("CRDL-DSA"), V("MESSAGE")])
    assert d.algorithms == () and d.pqc == ("ML-DSA",) and not d.unresolved

def test_symmetric_wrap_is_nothing():
    d = decide(service("CSNDSYX"), [V("AESKW")])
    assert (d.algorithms, d.pqc, d.unresolved) == ((), (), False)

def test_blank_does_not_mean_the_default_beside_a_keyword():
    assert decide(service("CSNDDSG"), [V("", "ECDSA")]).algorithms == ("ECDSA",)   # VALUE SPACES, then a MOVE

def test_unreadable_rule_array():
    d = decide(service("CSNDDSG"), None)
    assert d.algorithms == () and d.unresolved
```

- [ ] **Step 2: Run them.** `python -m pytest tests/test_cobol_decide.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement.** The default applies only when every slot is complete and no slot can hold an algorithm keyword.
- [ ] **Step 4: Run them.** Expected: PASS. **Commit** `feat(cobol): algorithm decisions`.

### Task 6: Merge COBOL into the scan

**Files:**
- Modify: `aegis/cobol/__init__.py`, `aegis/scanner.py`, `aegis/findings.py` (`annotate`, `CONFIDENCE_POINTS`), `aegis/kex_usage.py` (`reclassify`), `aegis/cbom.py` (`build_cbom`), `aegis/planner.py` (`plan`), `aegis/suppress.py` (`validate`), `aegis/sarif.py` (`to_sarif`), `aegis/cli.py`
- Test: `tests/test_cobol_scan.py`

**Interfaces:**
- Consumes: everything above; `Unscanned` from Phase 0.
- Produces:
  - `load_estate(root) -> Estate(programs, sources, undecoded, config)`.
  - `scan_estate(estate) -> Result(findings, block, pqc, unknown_parameter_sites)`.
  - `scan_path(..., estate=None)`: uses the given estate or loads one. Phase 2 relies on this to avoid reading the source twice.
  - Inventory key `cobol`, present only when COBOL was found: `{"programs", "copybooks", "resolved_calls", "unresolved_algorithms", "unresolved_targets": ["file:line"], "missing_copybooks": [name], "other_icsf_services": {name: count}}`.
  - Finding fields: `source: "cobol"`, `language: "COBOL"`, `surface`, `service`, and all the usual ones. Evidence is `icsf_call_resolved` (0.9) or `icsf_call_unresolved` (0.4).
  - Config `modules` values: `{"BANKSIGN": {"service": "CSNDDSG", "algorithm": "RSA signature", "artifact": 2}}`. `algorithm` and `artifact` are optional; a wrapper's arguments are never read as if they were ICSF's.

- [ ] **Step 1: Write the failing tests**

| Test | Asserts |
|---|---|
| `test_signing_program` | `CSNDDSG` with `ECDSA`: one ranked finding, rule `ECDSA`, algorithm `ECDSA`, TNFL true, symbol `PAYSIGN.SIGN-IT` |
| `test_unresolved_algorithm` | rule `ICSF_UNRESOLVED`, confidence 0.4, not ranked, counted in the block |
| `test_unknown_target` | `CALL WS-PGM` from linkage is listed in `unresolved_targets` and is not a finding |
| `test_other_service` | `CSNBENC` appears in `other_icsf_services` |
| `test_commented_out` | no finding |
| `test_kex_neighbour` | a Go file doing only ECDH beside it: the COBOL signature keeps TNFL |
| `test_transport_plan` | `CSNDPKE` with `PKCSOAEP`: the CBOM and the plan both name ML-KEM, not ML-DSA |
| `test_pqc_present` | `CRDL-DSA`: `ML-DSA` in `pqc_present`, and `REPORT.md` says `ML-DSA or pre-standard Dilithium: check the key` |
| `test_cnsa_unknown` | under `cnsa-2.0` that site is in `policy.unknown_parameter_sets`, and is not a violation |
| `test_id_survives_resequencing` | new numbers in columns 1-6 and 73-80, and 10 blank lines above: same IDs |
| `test_copybook_call_once` | 3 programs include a copybook holding the call: one finding, symbol `COPY.SIGNCPY` |
| `test_no_key_label` | `MOVE 'PROD.SIGN.KEY1' TO KEY-LABEL` and a call passing `'PROD.SIGN.KEY1'`: that text is nowhere in the inventory, SARIF or `REPORT.md` |
| `test_config_module` | `BANKSIGN` mapped to `CSNDDSG`, with no source for it: `ICSF_UNRESOLVED`; with `algorithm` given, a ranked `RSA signature` |
| `test_short_call` | `CALL 'CSNDDSG' USING A B C`: `ICSF_UNRESOLVED`, never the RSA default |
| `test_partly_known_target` | a target that is `CSNDDSG` or unknown: a finding, and also in `unresolved_targets` |
| `test_suppress_by_rule` | path + `ICSF_UNRESOLVED` is accepted; SARIF gives it a `ruleIndex` |
| `test_not_patched` | `aegis.remediate` lists the finding as not eligible because of its language |
| `test_no_cobol_no_change` | a Python-only repository has no `cobol` key |
| `test_counted_as_scanned` | `.cbl` counts in `files_scanned`, not in `files_not_scanned`; an undecodable `.cbl` is the reverse |

- [ ] **Step 2: Run them.** `python -m pytest tests/test_cobol_scan.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement the changes** in the spec's table "How findings fit the existing scanner". The COBOL pass sets `id`, `symbol`, `matched_text`, `evidence`, `context_flags` and `confidence` itself, with `finding_id` over the redacted statement. `annotate` and `reclassify` skip `source == "cobol"`. Merge the findings before suppressions are applied.
- [ ] **Step 4: Add one report line** when COBOL was read: `COBOL: 12 programs, 3 calls resolved, 1 algorithm not resolved, 4 call targets not resolved.` followed by any missing copybooks (at most 10 names).
- [ ] **Step 5: Compare inventories.** `scan_path("bench/scanner-corpus")` as JSON, on the base branch and on this one, is identical.
- [ ] **Step 6: Run** `python -m pytest -q`, `python tools/measure.py --check` and `python -m aegis bench-scanner --gate`. Expected: suite passes, both exit 0.
- [ ] **Step 7: Commit** `feat(scanner): report ICSF calls in COBOL`.

### Task 7: Measure it

**Files:**
- Create: `tools/cobol_bench.py`, `bench/cobol-corpus/` and `bench/cobol-heldout/` (each with `files/`, `labels.jsonl`, `README.md`), `docs/COBOL.md`, `changes/cobol-discovery.added.md`
- Modify: `aegis/cobol/model.py` and `aegis/cobol/__init__.py` (light pass), `tools/measure.py`, `bench/measurements.json`, `docs/MEASUREMENTS.md`, `docs/ROADMAP.md`, `README.md` (languages)
- Test: `tests/test_cobol_bench.py`

**Interfaces:**
- Label line: `{"path", "line", "expect", "algorithms"}`; `expect` is `resolved`, `unresolved` or `none`.
- `bench(corpus_dir) -> dict` with `precision` (resolved findings whose algorithm is right, over all resolved findings), `resolved_recall`, and `silent_misses` (labels expecting `resolved` or `unresolved` that appear neither as a finding nor in `unresolved_targets`).

- [ ] **Step 1: Write failing tests** for `bench` on a three-label corpus: one right, one wrong algorithm, one silent miss gives precision 0.5 and one silent miss.
- [ ] **Step 2: Implement `bench`,** with `--check` exiting 1 below 0.95 precision or above zero silent misses.
- [ ] **Step 3: Write `bench/cobol-corpus`:** at least 30 programs covering every service row and every test shape in Tasks 1-5. Tune on this one only.
- [ ] **Step 4: Have the held-out set written** by a fresh agent that is given IBM's guide and the label format, and is told not to open `aegis/cobol/` or the tuning corpus. At least 30 programs. It commits before anyone runs the scanner on it.
- [ ] **Step 5: Run once** on the held-out set and record the first result in its README, whatever it is. Later fixes are allowed, but the first number stays published beside the new one.
- [ ] **Step 6: Measure speed** with a generator in `tools/cobol_bench.py --speed`: 1,000,000 lines, 1% of programs calling ICSF, 20% with dynamic calls. Expected: under 60 seconds on one core. To reach it, a program with no `CSN`, no `CSF`, no configured module name and no dynamic call, after copybook expansion, gets a light pass.
- [ ] **Step 7: Keep the light pass honest.** It still records `PROGRAM-ID` and every literal `CALL`, `LINK` and `XCTL` target, as `Program.targets: frozenset[str]` with `Program.full = False`. `Estate.full(program_id) -> list[Program]` parses fully on demand. Test: `test_light_pass_keeps_edges`, a program with only `CALL 'BANKSIGN'` has `targets == {"BANKSIGN"}`.
- [ ] **Step 8: Write `docs/COBOL.md`:** how to export source, `.aegis/cobol.json`, what is not read, and the public limit from the spec, word for word. Add COBOL numbers to `MEASUREMENTS.md` in their own section.
- [ ] **Step 9: Run** `python -m pytest -q` and `python tools/changelog.py check`, then **commit** `docs(cobol): corpora, measurements and guide`.
