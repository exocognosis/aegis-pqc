# COBOL: discovery and hybrid transition

Status: phases 0-2 approved 2026-12-24. Nothing here is built yet. Phases 3 and 4 each need their own design.

## Why

There are hundreds of billions of lines of COBOL in production. The cryptography they depend on has to move to
post-quantum or hybrid algorithms, and nobody can rewrite, retest and redeploy that much code by 2030 or 2035.

Aegis does not read COBOL today. On a small signing program, main reports 0 files, 0 findings and no warning.

**Principle: change the cryptographic boundary, not the business code.** A COBOL program does not implement RSA. It
calls a service. On z/OS that is usually IBM's ICSF (`CALL 'CSNDDSG'` signs), often behind an in-house module that many
programs share. The work is proportional to the number of those *crypto points*, not to the number of lines.

That concentration is a **hypothesis**. The first job of this design is to measure it on each estate. If an estate is
not concentrated, the report says so and the plan costs more.

## What already exists

IBM covers part of this. Its Bob Premium Package for Z finds ICSF calls, rule array values and parameters in COBOL source,
and Z Crypto Discovery & Inventory reports on running systems. Finding the calls is therefore **not** what makes Aegis worth
using. These are:

- open source, and works from exported source on a laptop with no IBM tooling;
- one signed inventory across COBOL and the distributed code around it;
- the size impact and a reasoned transition pattern for each crypto point (Phase 2);
- later, tested adapters with signed evidence (Phases 3 and 4).

An estate that already has IBM's inventory should be able to import it. That is a likely follow-up, not part of this work.

## Goals

1. Find every ICSF public-key call in exported COBOL source, and name its algorithm, or say that it could not.
2. Report the crypto points: which modules call ICSF, and how many programs depend on each.
3. Report every record field that a hybrid signature, key or ciphertext will not fit.
4. Give each crypto point one transition pattern, chosen by fixed rules, with the reason.
5. Never hide a gap: report every file that was not scanned and every call that was not resolved.

## Non-goals

- Rewriting business programs, or using a model to translate COBOL.
- Running anything on the customer's mainframe, or needing access to it. Input is exported source.
- Marking a COBOL change SHIP without evidence from z/OS (see Phase 4).
- PL/I, assembler, REXX, JCL, AT-TLS policy and RACF output. They are counted as not scanned.

**It has failed if** a customer reads "no findings" and the truth is "not looked at".

## Approaches considered

**How to move an estate**

| | Trade-off |
|---|---|
| Rewrite call sites program by program (as Aegis does for Python) | Every changed program needs a full regression test and a release. Does not scale. |
| Configuration only (network encryption) | No COBOL changes, but covers traffic only. Stored signatures and wrapped keys stay exposed. |
| **Boundary first: configuration, then an adapter at each crypto point, then records only where unavoidable** | Smallest amount of changed code. Needs an accurate map first. **Chosen.** |

**How to read COBOL**

| | Trade-off |
|---|---|
| `tree-sitter-cobol` | MIT, but there is no PyPI package of that name, and a grammar alone does not resolve copybooks or values. |
| A full compiler front end (for example ProLeap, on the JVM) | The most complete, but adds a Java runtime to an offline Python tool. |
| **A small reader for the parts that matter** | We own it, and it only understands data items, `COPY`, `MOVE`, `SET` and `CALL`. Anything else it cannot follow becomes "unresolved". **Chosen.** |

## Phase 0: stop skipping files silently

- Read extensions whose language is already supported: `.tsx .jsx .mjs .cjs .mts .cts .cxx .hpp .hh .hxx`. Update
  `LANGUAGES` in `aegis/rules.py`, `LANG_OF_EXT` in `aegis/ts_detect.py` and `core/rules/rules.json` together;
  `tests/test_core_parity.py` requires the Python and Rust tables to match.
- Add `files_not_scanned` to the inventory: `{"total": n, "by_extension": {".kt": 12, ".pli": 3}}`. It counts files with
  a known source extension Aegis cannot read, files that could not be opened, and extensionless files that look like
  source. Images, archives and other data are not counted.
- The CLI and `REPORT.md` print one line when the total is not zero.
- Regenerate the OSS benchmark, since TypeScript and C++ counts will rise. The two scanner corpora contain none of these
  extensions, so the published precision and recall do not move.

## Phase 1: COBOL discovery

New package `aegis/cobol/`, run by `scan_path` as its own pass. COBOL stays out of `LANGUAGES`: the existing line rules
match words such as `RSA` anywhere, which in COBOL would flag field names. The Rust core therefore does not read COBOL
yet, and lists it as not scanned.

| Module | Does |
|---|---|
| `source.py` | Finds programs and copybooks, decodes them, returns logical lines with their original positions |
| `model.py` | Data items with size and offset, `CALL`, `MOVE`, `SET`, `COPY`, `PROGRAM-ID` |
| `values.py` | The set of literals that can reach a data item |
| `icsf.py` | Matches calls against `aegis/data/icsf-services.json` and emits findings |

**Input.**
- Extensions `.cbl .cob .cobol .cpy`. Mainframe exports often have none, so an extensionless file containing
  `IDENTIFICATION DIVISION` or `ID DIVISION` in code columns is a program. A file named by a `COPY` is a copybook.
- Fixed format (columns 1-6 and 73-80 ignored, column 7 is the indicator) and free format, detected per file.
- UTF-8 and EBCDIC (code page 037, with newline or 80-byte records). A file that decodes to neither is not scanned.
- `.aegis/cobol.json`, optional: program and copybook folders, source format, and in-house crypto modules
  (`{"modules": {"BANKSIGN": {"service": "CSNDDSG", "algorithm": "RSA signature"}}}`) for wrappers whose source is not in
  the export. A wrapper's arguments are not ICSF's, so without `algorithm` the call is unresolved.

**Resolving a call.** Names and options are rarely on the `CALL` line, so:
1. Take the program name from the literal, or from every literal that can reach the variable (`VALUE`, `MOVE`, 88-level
   `SET`, `SET pointer TO ENTRY 'name'`, and moves between items).
2. Take the algorithm from the rule array, found by **argument position**, never by field name. Split it into 8-byte
   keywords using the layout, including group items filled one part at a time.
3. Expand `COPY ... REPLACING`. A missing copybook is reported by name.
4. If several values are possible, report all of them. If none is known, report the call as unresolved. Never guess.

Commented-out calls (column 7 `*` or `/`, or `*>`) are not findings.

**Rule-array buffers are reused**, so a set that ignores order would name several algorithms per call. Use only the first
`rule_array_count` keywords (argument 4) when that is known. When the last assignment before the call is in the same
paragraph with no branch between, use it alone. Otherwise keep the whole set.

**How findings fit the existing scanner** (checked against main at `1c9a418`):

| Where | What COBOL needs |
|---|---|
| `findings.annotate` | It would score a COBOL call below the 0.8 ranking threshold, because there is no import to resolve, and the finding would vanish from the CBOM and plan. COBOL findings carry `source: "cobol"`, `annotate` skips them, and the COBOL pass sets evidence itself: `icsf_call_resolved` (0.9) or `icsf_call_unresolved` (0.4). |
| `kex_usage.reclassify` | It treats a file it has not cached as neutral and follows the rest of the repository, so an ECDSA signing call could lose its forgery risk. It must skip COBOL findings: ICSF already says which use it is. |
| `pqc_present`, `policy_profile` | They read the same cache, so the COBOL pass adds its own results. An ICSF call does not name its parameter set (the key decides), so under `cnsa-2.0` the policy block lists those sites as unknown, not as compliant. |
| `planner.plan`, `cbom.build_cbom` | They choose ML-DSA unless the algorithm name contains `ECDH` or `X25519`, so RSA key transport would get a signature algorithm. A COBOL finding carries `surface` (`signature` or `key-agreement`), used when present. |
| `suppress`, `sarif` | `ICSF_UNRESOLVED` is defined in `aegis/cobol/icsf.py` and registered with both. It stays out of `RULES`, so the line pass and the Rust core table do not change. |

Existing rule IDs are reused for filtering and suppression. The algorithm name says what the call does, because the CBOM
groups by it: `RSA signature`, `RSA key transport`, `RSA key`, `ECDSA`, `EC Schnorr`, `EdDSA`, `ECDH`, `EC key`, `DSA`.

**Stable IDs.** The symbol is `PROGRAM-ID.paragraph`. The text is the joined `CALL` statement without columns 1-6 and
73-80, so renumbering a program does not change its IDs. A call inside a copybook is one finding, at the copybook's line,
with the symbol `COPY.<name>`, however many programs include it.

### ICSF service table

Positions count from 0. The rule array is argument 5 in every one of these. Each service also has a 64-bit name (`CSNF...`)
and a `CSF...` name, treated as the same service. PKCS#11 services use a `6` suffix for 64-bit.

| Service | Role | Artifact argument | How the algorithm is decided |
|---|---|---|---|
| `CSNDDSG` | sign | 12 signature | `RSA` (**also the default when absent**), `ECDSA`, `EC-SDSA`, `EDDSA`, `CRDL-DSA` |
| `CSNDDSV` | verify | 11 signature | same as sign |
| `CSNDPKE` | encrypt a key | 13 ciphertext | `PKCS-1.2`, `PKCSOAEP`, `MRP`: RSA. `RANDOM`: Kyber/ML-KEM. `ZERO-PAD` alone: unresolved, the key decides |
| `CSNDPKD` | decrypt a key | 7 ciphertext | `PKCS-1.2`, `PKCSOAEP`, `PKOAEP2`: RSA. `ZERO-PAD`: unresolved |
| `CSNDSYX` | export a wrapped key | 11 wrapped key | `PKCS-1.2`, `PKCSOAEP`, `PKOAEP2`, `ZERO-PAD`: RSA. `AESKW`, `AESKWCV`: symmetric, not a finding |
| `CSNDSYI`, `CSNDSYG` | import, generate a wrapped key | 7, 12 wrapped key | as `CSNDSYX` |
| `CSNDEDH` | key agreement | 20 hybrid ciphertext | `ECDH` (default). `QSA-ECDH`: already hybrid |
| `CSNDPKB` | build a key token | 21 token | `RSA-*`, `ECC-PAIR`, `ECC-PUBL`, `QSA-PAIR`, `QSA-PUBL` |
| `CSNDPKG` | generate a key pair | 12 token | from the token built by `CSNDPKB` in the same program; otherwise unresolved |
| `CSFPPKS`, `CSFPPKV` | PKCS#11 sign, verify | 10 | `DSA`, `ECDSA`, `EC-SDSA`, `EDDSA`, `LI2` (Dilithium). `RSA-PKCS`, `RSA-ZERO`: RSA, but signing and decryption look the same |
| `CSFPDVK` | PKCS#11 derive a key | none | `EC-DH`. `KYBER`: second step of a hybrid. Others are not public-key |
| `CSFPWPK`, `CSFPUWK` | PKCS#11 wrap, unwrap a key | not sized | `PKCS-1.2`: RSA. `PKCS-8`: symmetric |
| `CSFPGKP` | PKCS#11 generate a key pair | none | always unresolved: the type is in a binary attribute list |

Source: IBM's ICSF Application Programmer's Guide for z/OS 2.5 (HCR77D2) and the z/OS 3.1 `CSNDDSG` page. Before Phase 1
merges, check the table against the 3.1 or 3.2 guide, which adds newer keywords. The table is data with a source per row.

**`CRDL-DSA` is not proof of ML-DSA.** IBM uses the same keyword for final ML-DSA and for pre-standard
CRYSTALS-Dilithium. Only the key tells them apart, so the report says "ML-DSA or pre-standard Dilithium: check the key".
The same applies to Kyber and ML-KEM.

**Key labels** found in source are written to `cobol-map.json`, which stays with the customer. They are left out of the
signed inventory, because they name real keys. The rule covers snippets and SARIF too: in COBOL text that Aegis stores, any
literal that is not a service name or a known keyword is replaced with `'...'`.

## Phase 2: crypto map and transition plan

`aegis scan` adds `cobol-map.json` and a report section when it finds COBOL.

**Crypto points.** Build the program graph from resolved calls. For each program that calls ICSF directly, report its
algorithms and its fan-in: how many programs reach it. `EXEC CICS LINK` and `XCTL` count as calls, since online programs
use them. The headline is the ratio, for example "14 of 9,200 programs call
ICSF". Unresolved dynamic calls are listed beside it, because they can hide more.

**Size impact.** Find the data item in the signature, key or ciphertext position and compare its `PIC` size with
`aegis/levels.py`. Then follow it through moves and report where it lands: file record, linkage, CICS communication area
or SQL host variable.

| Field sized for | Today | Hybrid needs (ML-DSA-65) |
|---|---|---|
| RSA-2048 signature | 256 bytes | 256 + 3,309 = 3,565 |
| ECDSA P-256 signature | 64 bytes | 64 + 3,309 = 3,373 |

3,309 is the FIPS 204 size. IBM's Redbook table prints 3,293, the size of the pre-standard version.

**Transition patterns.** First match wins.

| | When | Pattern | COBOL changed |
|---|---|---|---|
| T0 | Algorithm or target unresolved | Resolve first | none |
| T1 | A partner or standard fixes the format, or the call is key exchange or key transport | Hold: both sides must change together | none yet |
| T2 | Signatures already stored and still trusted later | Re-anchor them (`aegis reanchor-artifact`, exists today) | none |
| T3 | A signature, and the hybrid value fits every field it reaches | Adapter at the crypto point | the crypto point only |
| T4 | Signature does not fit its record | Adapter, with the ML-DSA signature stored beside the record under the same key | the crypto point only |
| T5 | The program itself must carry the larger value | Widen the record | listed programs |

**Key exchange is two-sided.** On ICSF, hybrid means the sender calls `CSNDPKE` with `RANDOM` and both ends call `CSNDEDH`
with `QSA-ECDH`. An adapter on one end cannot do that alone. It is also the HNDL exposure, so these points rank first in
the plan even though they need coordination.

**Many programs sign a hash.** They hash the record first and pass only the hash, so an adapter never sees the message.
ML-DSA can sign that hash as its message, but security then rests on the hash too. A point using SHA-1 or MD5 is held.
For SHA-256 and stronger, whether to accept this is an open decision for Phase 3. Aegis holds the same case in Python today.

T1 and T2 cannot be read from COBOL alone. They come from `.aegis/cobol.json`, and a point without that answer says so.
Network encryption (AT-TLS) is outside COBOL. The report names it as a separate workstream. Whether AT-TLS offers
hybrid groups on a given z/OS level is **not confirmed** (IBM's December 2026 Redbook draft recommends evaluating it but
does not say), so the report makes no claim about it.

## Phases 3 and 4: outline only

Each gets its own design.

- **Phase 3, adapter.** Generate a COBOL adapter from a fixed template. It takes the same parameters as the service it
  fronts, keeps the classical call, adds the ML-DSA or ML-KEM call, and has the three rollout modes Aegis already uses:
  classical, dual, required. ICSF requires the full message for ML-DSA, not a hash, and limits its size, so the template
  has to handle both. Test it with GnuCOBOL in the offline sandbox against a stand-in for ICSF, under the same
  100% mutation gate. The verdict is still HOLD, reason `needs_zos_run`: a stand-in is not a mainframe.
- **Phase 4, z/OS evidence.** The customer runs a generated test job on their own test system and returns its output.
  Aegis binds that output into the signed bundle. Only then can an adapter reach SHIP. Needs a partner.

## Testing

- **Unit:** each rule above, in fixed and free format, with cases taken from how public programs do it: name in a
  variable, options moved in part by part, sequence numbers, commented-out calls, non-English names.
- **Corpus:** labelled synthetic programs in `bench/cobol-corpus`, plus `bench/cobol-heldout`, written by an agent that
  cannot see the scanner. They are separate from the existing corpora so the published numbers stay comparable.
- **Targets, set before measuring:** held-out precision at least 0.95 on resolved calls, and **zero silent misses**. Every
  call to a service in the table, and every dynamic call whose target is unknown, must appear as a finding or as
  unresolved. Calls to services outside the table are listed by name.
- **Speed:** one million lines in under 60 seconds on one core, which makes a billion lines about 17 core-hours. Programs
  with no crypto call and no dynamic call get a light pass that still records which programs they call.
- **Unchanged:** finding IDs for every other language.

**Hardware the plan must mention:** IBM lists ML-DSA on ICSF as needing a z16 or z17 with a Crypto Express8S card and the
right ICSF level. A crypto point on an older machine cannot use the adapter, whatever its source says.

**Limit to state publicly:** public COBOL that calls ICSF is scarce (about five GitHub repositories, several of them
demos). Until a partner's code is measured, accuracy is for synthetic programs only.

## My calls, to check while reading

- ICSF first. OpenSSL calls from GnuCOBOL and distributed COBOL come later.
- Source only: no load modules and no runtime records.
- Phases 0, 1 and 2 are the work to approve now, as three separate pull requests.
- The CBOM lists an ICSF RSA signature separately from other RSA, because the replacement depends on the use.

## Sources

- [ICSF Application Programmer's Guide, HCR77D2](https://www.ibm.com/docs/en/SSLTBW_2.5.0/pdf/csfb400_icsf_apg_hcr77d2.pdf)
- [z/OS 3.1 Digital Signature Generate](https://www.ibm.com/docs/en/zos/3.1.0?topic=signatures-digital-signature-generate-csnddsg-csnfdsg)
- [Transitioning to Quantum-Safe Cryptography on IBM Z, SG24-8525, draft](https://www.redbooks.ibm.com/redpieces/pdfs/sg248525.pdf)
- [IBM Z Crypto Discovery & Inventory](https://www.ibm.com/products/z-crypto-discovery-inventory)
