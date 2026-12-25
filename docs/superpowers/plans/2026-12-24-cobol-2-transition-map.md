# COBOL Crypto Map and Transition Plan (Phase 2) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Show where an estate's cryptography is concentrated, which fields a hybrid value will not fit, and which transition pattern each crypto point needs.

**Architecture:** Three pure functions over the Phase 1 `Estate` (graph, sizes, patterns), and one writer. The result goes to `cobol-map.json`, which is not signed and stays with the customer, and to a short section of `REPORT.md`.

**Tech Stack:** Python 3.11+ standard library only, pytest.

**Spec:** `docs/superpowers/specs/2026-12-24-cobol-transition-design.md`, section "Phase 2"

## Global Constraints

- Branch `feat/cobol-transition-map`, on top of `feat/cobol-discovery`. One pull request.
- No COBOL is changed or generated. No model is called. The same input gives the same bytes.
- Patterns T0 to T5: first match wins, and every point carries its reason.
- Sizes come from `aegis/levels.py`: L3 by default, L5 under `cnsa-2.0`.
- Key labels appear only in `cobol-map.json`, never in `inventory.json`, SARIF or `REPORT.md`.
- The report makes no claim about hybrid groups in AT-TLS.

## Review Focus

- Programs that call each other in a loop: the graph finishes, and fan-in counts each program once. (Task 1)
- Two members with the same `PROGRAM-ID` (test and production copies): reported as a duplicate, not merged. (Task 1)
- A signature field reached only through a group `MOVE`: its size is still checked. (Task 2)
- An estate whose cryptography is not concentrated: the headline says so plainly. (Task 4)
- No crypto calls but many unresolved targets: the report does not read as clean. (Task 4)

---

### Task 1: Crypto points and fan-in

**Files:**
- Create: `aegis/cobol/graph.py`
- Test: `tests/test_cobol_graph.py`

**Interfaces:**
- Consumes: `Estate`, `Program`, `resolve`, `service`, `decide`.
- Produces:
  - `Graph(callers: dict[str, set[str]], duplicates: list[str])`, keyed by `PROGRAM-ID`; `build_graph(estate) -> Graph`.
  - `Point(program, file, calls: list[PointCall], direct, transitive)`; `PointCall(service, role, decision, file, line, call)`.
  - `points(estate, graph) -> list[Point]`, highest `transitive` first, then by name. A program is a point if it calls a listed service or a configured module that has no source. Programs from the light pass count through `Program.targets`; use `Estate.full` for a point's callers.

- [ ] **Step 1: Write the failing tests:** three callers of `BANKSIGN`, one through `CICS LINK` and one through a second program, give `direct == 2` and `transitive == 3`; a call loop ends and counts each program once; two files with one `PROGRAM-ID` appear in `duplicates` and both are parsed; a variable that can hold two program names gives both edges; a caller with no ICSF text at all (light pass) still counts in `transitive`.
- [ ] **Step 2: Run them.** `python -m pytest tests/test_cobol_graph.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement,** then run again. Expected: PASS.
- [ ] **Step 4: Commit** `feat(cobol): crypto points and fan-in`.

### Task 2: Size impact

**Files:**
- Create: `aegis/cobol/sizes.py`
- Test: `tests/test_cobol_sizes.py`

**Interfaces:**
- Consumes: `Point`, `Graph`, `aegis.levels.LEVELS`.
- Produces:
  - `Field(program, file, line, name, size, place, fits)`; `place` is `file`, `sql`, `linkage`, `commarea` or `working`.
  - `Impact(classical, needed, fields: list[Field], known: bool)`; `known` is false when the artifact argument or its size cannot be found; `impact(estate, graph, call: PointCall, level: str) -> Impact`.

`classical` is the largest standard size that is not larger than the declared field: RSA 128, 256, 384, 512; ECDSA and EC Schnorr 64, 96, 132; EdDSA 64, 114; DSA 40. If the field is smaller than all of them, or its size is unknown, use the smallest. `needed` is `classical` plus `dsa_sig` for signatures; for key transport and agreement it is `classical` plus `kem_ct`.

- [ ] **Step 1: Write the failing tests**

| Test | Asserts |
|---|---|
| `test_rsa_2048` | `PIC X(256)`, L3: `needed == 3565`, `fits` false |
| `test_ecdsa` | `PIC X(64)`, L3: `needed == 3373` |
| `test_l5` | `PIC X(256)`, L5: `needed == 256 + 4627` |
| `test_fits` | `PIC X(4000)`: `fits` true |
| `test_lands_in_file` | moved to a field of an `FD` record: a `Field` with place `file` |
| `test_lands_in_sql` | used as `:SIG` in `EXEC SQL INSERT`: place `sql` |
| `test_through_linkage` | signature returned to a caller, which stores it: the caller's file field is listed |
| `test_group_move` | the parent group is moved to a record: the target is checked by offset |
| `test_verify_reads_from_file` | `READ` an `FD` record, move its signature field, call `CSNDDSV`: that file field is listed |
| `test_unknown_artifact` | artifact passed as `OMITTED`, or its item is not declared: `known` is false |
| `test_cycle` | A moved to B and B to A: finishes |

- [ ] **Step 2: Run them.** Expected: FAIL.
- [ ] **Step 3: Implement** from the artifact argument: forward when the service writes it, backward when it only reads it (`CSNDDSV`, `CSFPPKV`, `CSNDPKD`, `CSNDSYI`), both when it does both. Follow item-to-item and group moves by byte range, `LINKAGE` parameters by position to every caller, `COMMAREA` by offset. Keep a visited set of (program, record, offset).
- [ ] **Step 4: Run them.** Expected: PASS. **Commit** `feat(cobol): size impact of hybrid values`.

### Task 3: Transition patterns

**Files:**
- Create: `aegis/cobol/patterns.py`
- Modify: `aegis/cobol/source.py` (validate `points` in the config)
- Test: `tests/test_cobol_patterns.py`

**Interfaces:**
- Consumes: `Point`, `Impact`, `Config.points`: `{"BANKSIGN": {"format": "internal", "stored_signatures": true}}`; `format` is `internal`, `partner` or `standard`.
- Produces: `Step(program, call, pattern, reason, programs, questions, notes, rank)`; `assign(point, call, impact, answers) -> Step`; `order(steps) -> list[Step]`.

Rules, first match wins:

| | Condition |
|---|---|
| T0 | the algorithm is unresolved, or `Impact.known` is false. The reason says which |
| T1 | role is `transport` or `agree`, or `format` is `partner` or `standard` |
| T2 | `stored_signatures` is true. The step also names the pattern that follows for new signatures |
| T3 | every field fits |
| T4 | some field does not fit, and the value lands in a `file` or `sql` field. Note: the adapter needs the record's key |
| T5 | some field does not fit, and it lands in neither. `programs` lists those that carry it |

- [ ] **Step 1: Write the failing tests:** one per rule; an unknown artifact size gives T0, never T3; T1 wins over T2; a point with no answers has questions `Does a partner or a standard fix this format?` and `Are signatures already stored and still trusted later?`; `SHA-1` or `MD5` with hash input adds the note `Held: signs a SHA-1 or MD5 hash`; `SHA-256` with hash input adds `Signs a hash: whether ML-DSA may sign that hash is not decided yet`; key exchange sorts before signatures, then by fan-in; key-only calls (`role == "key"`) get no step.
- [ ] **Step 2: Run them.** `python -m pytest tests/test_cobol_patterns.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement,** then run again. Expected: PASS.
- [ ] **Step 4: Commit** `feat(cobol): transition pattern for each crypto point`.

### Task 4: Write the map and the report

**Files:**
- Create: `aegis/cobol/report.py`, `changes/cobol-transition-map.added.md`
- Modify: `aegis/cli.py` (`main`), `docs/COBOL.md`, `docs/ROADMAP.md`
- Test: `tests/test_cobol_report.py`

**Interfaces:**
- Consumes: `load_estate`, `scan_path(..., estate=...)`, and Tasks 1-3.
- Produces: `build_map(estate, level) -> dict` with keys `schema` (1), `summary`, `points`, `steps`, `unresolved_targets`, `missing_copybooks`, `duplicates`; `report_section(map) -> list[str]`.

- [ ] **Step 1: Write the failing tests**

| Test | Asserts |
|---|---|
| `test_headline` | `2 of 40 programs call ICSF directly. 38 programs depend on them.` |
| `test_not_concentrated` | when more than 10% of programs are points: `Cryptography is not concentrated here: expect a higher cost.` |
| `test_no_points_with_unknowns` | no points and 7 unresolved targets: `No ICSF call was found, but 7 call targets could not be resolved, so some may be hidden.` |
| `test_labels_only_in_map` | a key label is in `cobol-map.json` and in no other output file |
| `test_level` | `--policy cnsa-2.0` uses the L5 sizes |
| `test_deterministic` | two runs give identical bytes |
| `test_no_cobol` | no `cobol-map.json`, and `REPORT.md` is unchanged |
| `test_hardware_note` | any T3 or T4 step: `IBM lists ML-DSA on ICSF as needing a z16 or z17 with a Crypto Express8S card.` |

- [ ] **Step 2: Run them.** `python -m pytest tests/test_cobol_report.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement.** The report lists at most 10 steps: program, algorithm, pattern, reason, fan-in, and `needs N bytes, has M`. It ends with `Network encryption (AT-TLS) is a separate workstream and is not covered here.`
- [ ] **Step 4: Try it on a made-up estate** built by the Phase 1 speed generator (1,000,000 lines). Expected: scan and map together under 90 seconds on one core.
- [ ] **Step 5: Document** the map, the `points` answers and the six patterns in `docs/COBOL.md`. State that crypto concentration is a hypothesis this report measures, and that no real estate has been measured yet.
- [ ] **Step 6: Run** `python -m pytest -q`, `python tools/measure.py --check` and `python tools/changelog.py check`, then **commit** `feat(cobol): crypto map and transition plan`.
