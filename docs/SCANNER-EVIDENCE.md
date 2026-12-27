# Scanner evidence, confidence and ranking

How a match becomes a finding, what evidence it carries, and which findings rank. Source of truth:
`aegis/findings.py` (`EVIDENCE`, `FLAGS`, `CONFIDENCE_POINTS`, `CONFIDENCE_THRESHOLD`) and `aegis/rules.py`
(`RULES`, `RULE_IMPORTS`). A test fails if this page and the table in code drift.

## Detection: one regex finding per line, chosen from code first

The line pass emits at most one finding per line; the binding pass below can add findings for other rules on the
same line. Each line is lexed into code, comment and string characters (Python via `tokenize`/`ast`; C-like languages by a small
lexer; other languages are `unlexed` and use the raw line). The first rule in `RULES` order that matches wins, tried in
three tiers:

1. code characters, plus string literals passed to a call (algorithm selectors such as
   `KeyFactory.getInstance("Ed25519")`, `algorithm="RS256"`) and import paths (`import jwt from "jsonwebtoken"`).
   Arguments of log, print, format and exception calls do not count;
2. code and all string characters;
3. the raw line (comments and docstrings).

So a comment or log message on the same line can no longer claim the line from a real usage. Nothing is dropped:
tier 2 and 3 findings stay in the inventory with low confidence, because remediation companions, suppressions and
patch protection (`lost_findings`) need every finding.

## Evidence

- `syntactic_match`: the rule matched the source line
- `code`: at least one match lies in code, not in a comment, docstring or string literal
- `ast_call_resolved`: a Python AST call to the crypto API was resolved through the file's imports
- `import_resolved`: the file imports a module bound to this rule (aegis/rules.py RULE_IMPORTS)
- `call_argument`: the match is in a string literal passed to a call (an algorithm selector such as KeyFactory.getInstance("Ed25519") or algorithm="RS256"), not to a log/print/error call, or in the module path of an import statement
- `manifest_dependency`: a dependency manifest declares a package whose purpose is this primitive (aegis/noncode.py)
- `manifest_tls_feature`: a Cargo.toml dependency has TLS switched on through its features, so the build contains a TLS stack (aegis/noncode.py)
- `code_corroborated`: a confirmed code finding of the same rule exists in the manifest's language
- `pem_parsed`: a PEM certificate or key, parsed to name its key algorithm (header only when unparseable)
- `config_key`: a TLS configuration directive (nginx/Apache, HAProxy, Envoy, Kubernetes Ingress)

Non-code findings (`aegis/noncode.py`): manifests matched by exact file name (`Cargo.toml`, `go.mod`, `package.json`,
`pom.xml`, `build.gradle[.kts]`, `pyproject.toml`, `Pipfile`, `requirements*.txt`), listing only packages whose sole
purpose is a quantum-vulnerable primitive (general-purpose libraries such as `cryptography` or `ring` are found through
their use in code); TLS directives in `.conf`/`.cfg`/`.yaml`/`.yml` files; PEM certificates and keys in `.pem`, `.crt`,
`.cer`, `.cert`, `.pub`, `.key` files and PEM blocks embedded in source (embedded blocks must parse). A dependency alone
scores 0.5 (needs review); it is confirmed only when code corroborates it. In `Cargo.toml`, a dependency of any crate
with a TLS feature switched on (`tokio-tungstenite` with `native-tls`, `sqlx` with `tls-rustls`) is confirmed on its
own, and so are `reqwest` and `ureq` unless `default-features = false`: the feature compiles a TLS stack in. The same
in a dev- or build-dependency, or behind a `[features]` entry, needs review. Not covered: other crates whose default
features include TLS (such as the AWS SDK), and TLS that arrives only through a transitive dependency. All carry the `non_code` flag, so the planner
lists them as unplanned: they are inventoried and ranked, never patched.

Import binding: a finding is `import_resolved` when the file imports a module matching the rule's `RULE_IMPORTS`
pattern (Python imports, Go/JS/TS import and require paths, Java imports, Rust `use` and inline crate paths, C/C++
`#include`, C# `using`, Ruby `require`; commented-out imports do not count). Otherwise it is flagged
`unresolved_import`: a bare-name match such as `"RSA": "Republic of South Africa"` or `tlsRetryLimit`.

## Context flags

- `test`: file is a test file
- `test_like`: example, mock, benchmark or test-support code outside the test paths, or a Rust `#[cfg(test)]` module: does not rank; remediation and the re-scan treat it as ordinary code
- `name_only`: a TLS or X.509 word that only occurs inside a name or text (`tlsReady`, `TLSHandshakeTimeout`), with no library reference, API name or setting on the line; or an import of exception classes only. It loses its `code` evidence, so it scores 0.4 at most
- `comment`: every match lies in a comment or docstring: a mention, not a usage
- `string_literal`: no match in code and at least one in a string literal
- `unlexed`: the file could not be lexed for this language; code evidence unknown
- `unresolved_import`: the file imports no module bound to this rule: a bare-name match (demoted, not dropped)
- `already_hybrid`: an Ed25519/X25519 finding whose enclosing function or, failing that, file also uses ML-KEM/ML-DSA (or names a hybrid construction such as mlkem768x25519), or a rustls dependency with prefer-post-quantum enabled: already hybrid
- `external_peer`: a Rust secp256k1 key exchange reached only through public functions that nothing in the repository calls outside its tests: the other side is someone else's software
- `key_carrier`: the file holds or passes keys of a Rust secp256k1 key exchange that another file computes
- `wire_identifier`: a matched string literal is a protocol or algorithm identifier (SSH key type or KEX name, JOSE crv/alg value); rewriting it breaks interoperability
- `non_code`: dependency manifest, TLS configuration or PEM object: inventoried and ranked, never a remediation target

## Confidence

Confidence is the sum of the points of the evidence a finding carries, capped at 1.0. A `comment` finding scores 0.

| Evidence | Points |
|---|---|
| `syntactic_match` | 0.1 |
| `code` | 0.4 |
| `call_argument` | 0.4 |
| `import_resolved` | 0.3 |
| `ast_call_resolved` | 0.2 |
| `manifest_dependency` | 0.5 |
| `manifest_tls_feature` | 0.8 |
| `code_corroborated` | 0.3 |
| `pem_parsed` | 0.9 |
| `config_key` | 0.8 |

`CONFIDENCE_THRESHOLD` = 0.8. A finding is **confirmed** at or above it: code (or a call argument)
in a file that imports a bound module (0.8), or an AST-resolved call (1.0). A code match without a resolved import
scores 0.5, a plain string literal with one 0.4; both need review.

## Binding pass (tree-sitter; Python via the stdlib `ast`)

`aegis/ts_detect.py` resolves crypto API calls and types through each file's own bindings: Go imports (with
aliases), Rust `use` lists, `as` aliases and `type` aliases, TS/JS named, namespace and default imports and
`require`, Java imports (single and wildcard), Python `import`/`from ... import ... as`. Algorithm selectors are read
from literals or same-file string constants, including `X.toLowerCase()`. The catalog is written from the libraries'
public APIs (JCA `getInstance` names, `node:crypto`, WebCrypto `subtle`, Go `crypto/*`, RustCrypto, ring/openssl,
pyca/cryptography, hashlib/hmac, PyCryptodome, JWT libraries). Rules for protocol/format libraries (X509, TLS, JWT)
fire on call sites only in Rust, so a certificate library's every enum mention does not become a finding.

- C and C++ (OpenSSL, BoringSSL/LibreSSL, libsodium/NaCl) are bound through `#include`, also transitively through
  the repository's own headers (`#include "agent.h"` that includes `<openssl/evp.h>`); `.h` files are parsed as C++
  and fall back to C. C# (.NET `System.Security.Cryptography`, `X509Certificates`, `SslStream`,
  `System.IdentityModel.Tokens.Jwt` / `Microsoft.IdentityModel.Tokens`) is bound through `using`, `global using` in
  any file of the scan, aliases and fully qualified names, plus locals created from a catalogued type
  (`var rsa = RSA.Create(); rsa.SignData(..)`). X509, TLS and JWT fire on call sites only in C, C++, C# and Rust;
  HMAC-signed JWT credentials do not fire.
- The **primary** resolution of a line (the first one) is emitted only on a line without a finding, with the same
  evidence as the Python AST pass (`ast_call_resolved`, `code`, `import_resolved`) and `parser: tree-sitter`.
- On a line whose existing finding has the **same** rule (for example the regex only matched a trailing comment, as
  in `RsaPrivateKey::new(..) // RSA`), that finding's evidence is upgraded instead.
- **Multi-rule lines.** Every *other* rule that a call site or algorithm selector resolves on a line that already
  has a finding is emitted as an additional finding (`multi_rule: true`): `Signature.getInstance("SHA1withRSA")` is
  RSA and SHA-1, `KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(d))` adds ECDSA to the regex X509
  finding, `RSA_sign(NID_sha1, ..)` is RSA and SHA-1, and `#include <openssl/rsa.h>` adds RSA next to the regex
  `openssl` TLS finding. Imports and bare type mentions add nothing in the older languages (they do in C, C++ and
  C#, whose findings are all new); ECDSA and ECDH do not add each other (pyca `ec.ECDH()`); key-format helpers
  (`x509.ParsePKCS1PrivateKey`, `jwt.ParseRSAPublicKeyFromPEM`) and Go sentinel errors add nothing.
- **IDs.** Existing findings are never changed or removed, and IDs never depend on evidence. Findings that are new in
  this version (additional rules, C/C++/C#) take their ordinals after every older finding with the same (rule, path,
  symbol, text) key, so they can only add IDs; a test scans twin lines with and without the new findings. Checked on
  the development corpus and three public repositories (paramiko, golang-jwt, auth0/java-jwt): 0 IDs lost.
- The inventory records `tree_sitter_pass` (`ok`, `partial` with `missing_grammars`, or `unavailable` with the
  error); tree-sitter and the grammars are part of the base install. The Python half needs only the stdlib.

## Who consumes what

- **Inventory** (`scan_path()["findings"]`, `finding_count`): every finding, with `confidence`. Remediation planning
  and eligibility, suppressions and patch protection use all of them; remediation gates on the policy's declared
  evidence (see `docs/PILOT-SCOPE.md`), not on this threshold.
- **Ranked** (`aegis.findings.ranked`): confirmed, not in a test file and not `test_like`. Exposure counts (`hndl_exposures`,
  `tnfl_exposures`, `tnfl_long_lived`), `by_algorithm`, the dependency mapper's blast radius, call-graph hotspots, the
  CBOM and the migration planner use only these.
- The inventory also reports `confirmed_count`, `needs_review_count`, `ranked_count`, `confidence_threshold` and
  `ast_pass` (`status` `ok` or `error` with the exception; the CLI warns on `error`).

## Files not scanned

The inventory reports what the scan passed over, so that "no findings" is not read as "looked and found nothing":
`"files_not_scanned": {"total": 3, "by_extension": {".kt": 2, ".pli": 1}}`. It holds counts only, never names (the
inventory is signed). Keys are sorted; extensions are lower case, with `(none)` for no extension and `(folder)` for
a folder. Counted (`aegis/unscanned.py`):

- a file in a source language Aegis cannot read, by extension (`KNOWN_SOURCE_EXT`);
- an extensionless file that, in its first 65,536 bytes read as UTF-8 or EBCDIC cp037, starts with `#!` or holds a
  COBOL `IDENTIFICATION DIVISION`, a JCL statement (`//NAME JOB`, `EXEC`, `DD`, `PROC`), a first comment naming
  `REXX`, a copybook data line with a `PIC` clause, PL/I `PROC OPTIONS(MAIN)`, or an assembler `CSECT`/`DSECT`;
- a file that cannot be opened: code, manifest, TLS configuration, PEM, or extensionless;
- a manifest, TLS configuration or PEM file over 1,000,000 bytes;
- a file that was read but not examined: one with a UTF-16 byte order mark or NUL bytes, and one over the parser's
  size limit (1,000,000 characters) that has a line over 2,000 characters, which the pattern pass skips. It is still
  scanned as before, so it appears in both `files_scanned` and this count;
- a folder that cannot be listed, once, whatever it holds.

Not counted:

- a file Aegis reads and examines; other data (images, `LICENSE`, `Makefile`); anything that is not a regular file
  (a named pipe);
- a file with an unknown suffix, including dataset-style names such as `PROD.PAY.ACME` (by decision: the suffix says
  nothing, and sniffing every data file would not be reliable);
- symlinked folders, which are not followed;
- EBCDIC text under an extension Aegis reads (for example `.c`): it is read as UTF-8, and nothing is reported unless
  it also holds NUL bytes;
- an extensionless COBOL member with neither a division header nor a data line;
- JavaScript inside `.html`;
- anything under a `SKIP_DIRS` folder (`.git`, `node_modules`, `target`, `vendor`, `__pycache__`, `.venv`, `dist`,
  `build`, `.aegis`), which the line pass never enters. The Python AST pass still reads `.py` files there.

`aegis-core check` does not report unsupported languages: it reads only the extensions in its rule table, says nothing
about other source, and refuses only when a tree has no supported file at all (or a path cannot be read).

When the total is not zero, `REPORT.md` and the `aegis scan` output say so in their own paragraph after the `Repo:`
line. When no file was read, they say that too and name the folders never entered, whatever the count. The dashboard
shows the same two lines, the CBOM has `aegis:files-not-scanned` metadata properties and the SARIF run has a
`files_not_scanned` property, and the MCP `scan` summary carries the block. An inventory written before the count
existed shows no count anywhere.


## Measured on the labelled corpus (`bench/scanner-corpus`, 251 positives, 123 labelled negatives)

| Scanner | Findings | TP | FP | Precision | Recall |
|---|---|---|---|---|---|
| Inventory before P0 (`scan_path`) | 195 | 100 | 95 | 0.51 | 0.40 |
| Inventory after P0 (`scan_path`) | 195 | 100 | 95 | 0.51 | 0.40 |
| Confirmed after P0 (`aegis.scanner:scan_confirmed`) | 115 | 99 | 16 | **0.86** | 0.39 |
| Inventory + manifests/config/PEM (`scan_path`) | 222 | 127 | 95 | 0.57 | 0.51 |
| Confirmed + manifests/config/PEM (`scan_confirmed`) | 138 | 122 | 16 | **0.88** | 0.49 |
| Inventory + binding pass (`scan_path`) | 304 | 209 | 95 | 0.69 | 0.83 |
| Confirmed + binding pass (`scan_confirmed`) | 224 | 208 | 16 | **0.93** | 0.83 |
| Confirmed + multi-rule lines, same 251 positives (`scan_confirmed`) | 226 | 210 | 16 | **0.93** | 0.84 |

With the C, C++ and C# buckets the corpus has 355 positives and 167 labelled negatives:

| Scanner (355 positives) | Findings | TP | FP | Precision | Recall |
|---|---|---|---|---|---|
| Inventory before (`scan_path`, line regex only for C/C++/C#) | 379 | 249 | 130 | 0.66 | 0.70 |
| Confirmed before (`scan_confirmed`) | 278 | 245 | 33 | **0.88** | 0.69 |
| Inventory + multi-rule + C/C++/C# binding (`scan_path`) | 441 | 311 | 130 | 0.71 | 0.88 |
| Confirmed + multi-rule + C/C++/C# binding (`scan_confirmed`) | 343 | 310 | 33 | **0.90** | 0.87 |
| Confirmed + `name_only` check (`scan_confirmed`) | 333 | 309 | 24 | **0.93** | 0.87 |

The binding pass adds no false positive on the corpus; the 17 confirmed FPs in the new buckets are line-regex
findings (see Known gaps).

On the independent held-out corpus (`bench/scanner-heldout`, 337 positives) the confirmed view moves from precision
0.89 / recall 0.38 (before) to 0.91 / 0.48 (manifests/config/PEM) to **0.94 / 0.82** (binding pass), unchanged by
multi-rule lines (it has no C, C++ or C# code); see
`docs/MEASUREMENTS.md`. The `name_only` check moves it to 0.96 / 0.82, but that step is **not independent**: held-out lines and labels were
visible when the check was written and informed its rules. The last independent result is 0.94 / 0.83. The development-corpus rows above, which the non-code catalogs were written alongside; treat them as
tuned. Independent numbers, up to the `name_only` check, come from the held-out corpus (see `docs/MEASUREMENTS.md`).

Reproduce: `python -m aegis bench-scanner --scanner aegis.scanner:scan_confirmed`. The recall gate
(`--gate`, label-level against `bench/scanner-baseline.json`) passes unchanged for the inventory.

Known gaps: one-hop local wrappers (`keys.NewEd25519()` calling `crypto/ed25519` in another file) are not resolved, so
such a call is `unresolved_import` (the one positive the confirmed view loses). Recall is bounded by the rule regexes
(for example `RsaPrivateKey::new` is not an RSA pattern, so a trailing `// RSA` comment is all that matches). A
second rule on a line is found only when the binding pass resolves it; two rules that only the regexes see still
give one finding. In C, C++ and C# the regex claims lines the binding pass knows better (`#include
<openssl/x509.h>` and `tls_*` identifiers as TLS, `ECDiffieHellman` and `ML-DSA` as DSA_DH): those findings stay,
because changing the regexes would change existing IDs. Manifest dependencies that no code corroborates stay below the confirmed threshold (the
confirmed view loses them by design).

## Call context (blast radius)

Every confirmed finding inside a function also carries `call_context` (`aegis/context.py`): the containing function
(the stable-ID symbol), `same_file_callers`, `same_module_callers` (`path::symbol`, same directory) and `fan_in`. An
edge is a code line (not a comment or string) that calls the function by name, attributed to that line's enclosing
symbol; constructors are called through their class name. It is lexical and per module: cheap and language-agnostic,
but it misses dynamic dispatch and cross-module calls and can over-connect common names, so it is a ranking signal,
not a correctness claim. The dependency mapper adds `call_fan_in` (distinct callers of a module's crypto-bearing
functions) to each module and `2 x call_fan_in` to its `blast_radius_score`.
