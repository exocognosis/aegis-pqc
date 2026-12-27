"""Stable finding identity and per-finding evidence.

The stable ID (scanner framework amendment 5, like SARIF partialFingerprints):

    id = "F1-" + hex(SHA3-256(canonical_json(["aegis-finding-id/1", rule_id, path, symbol, text, ordinal])))[:32]

- path: repository-relative POSIX path.
- symbol: dotted name of the innermost enclosing function/class/impl ("<module>" at top level).
- text: the code part of the matched line (comments and trailing whitespace removed), whitespace collapsed;
  the whole line, normalized, when the line has no code part.
- ordinal: 0 for the first finding with the same (rule_id, path, symbol, text) in line order, 1 for the next, ...

So the ID survives lines inserted or removed elsewhere in the file, and changes when the enclosing symbol or the
matched code changes. `annotate` adds `id`, `symbol`, `matched_text`, `evidence` and `context_flags` to findings without changing
which findings exist (detection stays in scanner.py / ast_scan.py)."""
from __future__ import annotations

import ast
import hashlib
import io
import json
import os
import re
import tokenize

ID_DOMAIN = "aegis-finding-id/1"

# Evidence a finding can carry (policies require a subset; see aegis/remediate/workitems.py).
EVIDENCE = {
    "syntactic_match": "the rule matched the source line",
    "code": "at least one match lies in code, not in a comment, docstring or string literal",
    "ast_call_resolved": "a Python AST call to the crypto API was resolved through the file's imports",
    "import_resolved": "the file imports a module bound to this rule (aegis/rules.py RULE_IMPORTS)",
    "call_argument": "the match is in a string literal passed to a call (an algorithm selector such as "
                     "KeyFactory.getInstance(\"Ed25519\") or algorithm=\"RS256\"), not to a log/print/error call, "
                     "or in the module path of an import statement",
    "manifest_dependency": "a dependency manifest declares a package whose purpose is this primitive (aegis/noncode.py)",
    "manifest_tls_feature": "a Cargo.toml dependency has TLS switched on through its features, so the build contains a "
                            "TLS stack (aegis/noncode.py)",
    "code_corroborated": "a confirmed code finding of the same rule exists in the manifest's language",
    "pem_parsed": "a PEM certificate or key, parsed to name its key algorithm (header only when unparseable)",
    "config_key": "a TLS configuration directive (nginx/Apache, HAProxy, Envoy, Kubernetes Ingress)",
}
# Context flags (classification, never a reason to drop a finding from the inventory).
FLAGS = {
    "test": "file is a test file",
    "test_like": "example, mock, benchmark or test-support code outside the test paths, or a Rust `#[cfg(test)]` module: "
                 "does not rank; remediation and the re-scan treat it as ordinary code",
    "name_only": "a TLS or X.509 word that only occurs inside a name or text (`tlsReady`, `TLSHandshakeTimeout`), with no "
                 "library reference, API name or setting on the line; or an import of exception classes only",
    "comment": "every match lies in a comment or docstring: a mention, not a usage",
    "string_literal": "no match in code and at least one in a string literal",
    "unlexed": "the file could not be lexed for this language; code evidence unknown",
    "unresolved_import": "the file imports no module bound to this rule: a bare-name match (demoted, not dropped)",
    "already_hybrid": "an Ed25519/X25519 finding whose enclosing function or, failing that, file also uses "
                      "ML-KEM/ML-DSA (or names a hybrid construction such as mlkem768x25519), or a rustls dependency with "
                      "prefer-post-quantum enabled: already hybrid",
    "external_peer": "a Rust secp256k1 key exchange reached only through public functions that nothing in the repository calls "
                     "outside its tests: the other side is someone else's software",
    "key_carrier": "the file holds or passes keys of a Rust secp256k1 key exchange that another file computes",
    "wire_identifier": "a matched string literal is a protocol or algorithm identifier (SSH key type or KEX name, "
                       "JOSE crv/alg value); rewriting it breaks interoperability",
    "non_code": "dependency manifest, TLS configuration or PEM object: inventoried and ranked, never a remediation "
                "target (migrated through code and deployment changes)",
}

# Confidence (scanner P0 item 4): a published, reproducible points table over the evidence, capped at 1.0. A
# `comment` finding scores 0. Consumers that rank or score (exposure counts, blast radius, call-graph hotspots, CBOM,
# migration planner) use only `ranked(findings)`: confidence >= CONFIDENCE_THRESHOLD and not a test file. Every finding
# stays in the inventory (remediation, suppression and patch protection need all of them).
CONFIDENCE_POINTS = {
    "syntactic_match": 0.1,
    "code": 0.4,
    "call_argument": 0.4,
    "import_resolved": 0.3,
    "ast_call_resolved": 0.2,
    "manifest_dependency": 0.5,
    "manifest_tls_feature": 0.8,
    "code_corroborated": 0.3,
    "pem_parsed": 0.9,
    "config_key": 0.8,
}
CONFIDENCE_THRESHOLD = 0.8


def confidence(evidence, flags=()) -> float:
    if "comment" in flags:
        return 0.0
    return round(min(1.0, sum(CONFIDENCE_POINTS.get(e, 0.0) for e in set(evidence))), 2)


def is_confirmed(f) -> bool:
    return f.get("confidence", 0.0) >= CONFIDENCE_THRESHOLD


def ranked(findings) -> list:
    """The findings that rank, score and feed topology: confirmed, not in a test file or test-like code, not suppressed and not in
    the baseline (aegis/suppress.py)."""
    return [f for f in findings if is_confirmed(f) and not {"test", "test_like"} & set(f.get("context_flags", ()))
            and not f.get("suppression") and not f.get("baseline")]


# ------------------------------------------------------------------ string literals passed to calls

_LOG_FN = re.compile(r"(?i)log|logf|print|printf|println|sprintf|format|warn|warning|warnf|error|errorf|info|infof|"
                     r"debug|debugf|trace|fatal|fatalf|panic|panicf|exception|raise|assert\w*|fail|skip")
_LOG_HEAD = {"log", "logger", "logging", "console", "fmt", "t", "slog", "lg", "logs"}


def _is_log_call(callee: str) -> bool:
    parts = callee.split(".")
    return bool(_LOG_FN.fullmatch(parts[-1])) or parts[0].lower() in _LOG_HEAD or parts[-1].endswith(("Exception", "Error"))


def call_arg_mask(lines, cls) -> list:
    """Per line, a set of column indexes of string characters that are arguments of a (non-logging) call, or the
    module path of an import statement. Paren depth is tracked over code characters across lines; the callee is the
    dotted name before the `(` (a Go `import (` block counts as a call to `import`)."""
    out, stack = [], []  # stack of callee names for open parens
    for r, line in enumerate(lines):
        row = cls[r] if r < len(cls) else []
        code_part = "".join(c if (j < len(row) and row[j] == "c") else " " for j, c in enumerate(line))
        # `import x from "lib"`, `import "crypto/ed25519"`, `export ... from "lib"`: the path is the import itself
        import_line = bool(re.match(r"\s*(?:import|export)\b", code_part))
        cols, i = set(), 0
        while i < len(line):
            k = row[i] if i < len(row) else "c"
            ch = line[i]
            if k == "c":
                if ch == "(":
                    before = "".join(c if (j < len(row) and row[j] == "c") else " " for j, c in enumerate(line[:i]))
                    m = re.search(r"([\w.]+)\s*$", before)
                    stack.append(m.group(1) if m else "")
                elif ch == ")" and stack:
                    stack.pop()
            elif k == "s" and ((stack and stack[-1] and not _is_log_call(stack[-1])) or import_line):
                cols.add(i)
            i += 1
        out.append(cols)
    return out


# ------------------------------------------------------------------ import / module binding

_PY_IMPORT_LINE = re.compile(r"^\s*(?:from\s+(\S+)\s+import\s+(.+)|import\s+(.+))")
_QUOTED_PATH = re.compile(r"[\"'`]([^\"'`]+)[\"'`]")
_RUST_PATH = re.compile(r"\b([A-Za-z_][\w]*)::")


def import_modules(text: str, language: str, cls=None) -> list[str]:
    """The modules a file imports (best effort, per language). Comments are ignored."""
    lines = text.splitlines()
    code = ["".join(ch if (cls is None or i >= len(cls[r]) or cls[r][i] != "#") else " " for i, ch in enumerate(l))
            for r, l in enumerate(lines)] if cls is not None else lines
    out = []
    if language == "Python":
        try:
            for node in ast.walk(ast.parse(text)):
                if isinstance(node, ast.Import):
                    out += [a.name for a in node.names]
                elif isinstance(node, ast.ImportFrom):
                    out += [f"{node.module or ''}.{a.name}" for a in node.names]
            return out
        except (SyntaxError, ValueError):
            for l in code:
                m = _PY_IMPORT_LINE.match(l)
                if m:
                    out += [x.strip() for x in re.split(r"[ ,()]+", " ".join(g for g in m.groups() if g)) if x.strip()]
            return out
    in_go_block = False
    for l in code:
        t = l.strip()
        if language == "Go":
            if t.startswith("import ("):
                out += _QUOTED_PATH.findall(t)
                in_go_block = ")" not in t; continue
            if in_go_block:
                if t.startswith(")"):
                    in_go_block = False
                out += _QUOTED_PATH.findall(t); continue
            if t.startswith("import "):
                out += _QUOTED_PATH.findall(t)
        elif language in ("JavaScript", "TypeScript"):
            if re.search(r"^\s*import\b|\brequire\s*\(|\bimport\s*\(|\bfrom\s+[\"'`]", l):
                out += _QUOTED_PATH.findall(l)
        elif language == "Java":
            m = re.match(r"\s*import\s+(?:static\s+)?([\w.*]+)", l)
            if m:
                out.append(m.group(1))
        elif language == "Rust":
            m = re.match(r"\s*(?:pub\s+)?(?:use|extern\s+crate)\s+([^;{]+)", l)
            if m:
                out.append(m.group(1).strip())
            out += _RUST_PATH.findall(l)  # fully qualified inline paths: ed25519_dalek::SigningKey
        elif language in ("C", "C++", "C/C++ header"):
            m = re.match(r"\s*#\s*include\s*[<\"]([^>\"]+)", l)
            if m:
                out.append(m.group(1))
        elif language == "C#":
            m = re.match(r"\s*using\s+(?:static\s+)?([\w.]+)\s*;", l)
            if m:
                out.append(m.group(1))
        elif language == "Ruby":
            m = re.match(r"\s*require(?:_relative)?\s+[\"']([^\"']+)", l)
            if m:
                out.append(m.group(1))
    return out


def import_resolved(rule: str, modules: list[str]) -> bool:
    from .rules import RULE_IMPORTS
    rx = RULE_IMPORTS.get(rule)
    return rx is not None and any(re.search(rx, m, re.I) for m in modules)


# ------------------------------------------------------------------ context: already-hybrid and wire identifiers

HYBRID_RULES = ("ED25519", "ECDH_X25519", "RSA_KEYGEN", "ECDSA")
# ML-KEM / ML-DSA use (and their pre-standard names), matched on code and string characters only (not comments).
PQ_USE = re.compile(r"(?i)(?<![a-z])ml[-_]?(?:kem|dsa)|kyber|dilithium")
# A name for a hybrid (composite) construction: mlkem768x25519, X25519MLKEM768, ML-DSA-65-Ed25519, Ed25519-ML-DSA ...
HYBRID_MARK = re.compile(r"(?i)(?:ml[-_]?kem|kyber)[-_]?\d*[-_]?x25519|x25519[-_]?(?:ml[-_]?kem|kyber)"
                         r"|ml[-_]?dsa[-_]?\d*[-_]?ed25519|ed25519[-_]?ml[-_]?dsa")

_WIRE_EXACT = re.compile(
    r"(?:sk-)?ssh-(?:ed25519|ed448|rsa|dss)(?:-cert-v0\d@openssh\.com|@openssh\.com)?"  # SSH key / cert types
    r"|(?:sk-)?ecdsa-sha2-nistp\d+(?:-cert-v0\d@openssh\.com|@openssh\.com)?"
    r"|rsa-sha2-(?:256|512)(?:-cert-v0\d@openssh\.com)?"
    r"|curve(?:25519|448)-sha\d+(?:@libssh\.org)?"  # SSH KEX names
    r"|(?:sntrup761|mlkem\d+)x25519-sha\d+(?:@openssh\.com)?"
    r"|[\w.-]+@openssh\.com")
# SSH wire key encoding: "ssh-ed25519 AAAA..." (authorized_keys / known_hosts lines).
_WIRE_PREFIX = re.compile(r"(?:sk-)?ssh-(?:ed25519|ed448)(?:-cert-v0\d@openssh\.com)?\s")
# JOSE / COSE values are wire identifiers only where the line is about JOSE (crv/alg/kty/curve or an OKP key type).
_JOSE_VALUE = re.compile(r"Ed25519|Ed448|X25519|X448|EdDSA")
_JOSE_CONTEXT = re.compile(r"\b(?:crv|alg|kty|curve)\b|\bOKP\b")
_QUOTED = re.compile(r"^[rRbBuUfF]{0,2}(\"\"\"|'''|\"|'|`)?(.*?)(\"\"\"|'''|\"|'|`)?$", re.S)


def literal_value(raw: str) -> str:
    """The text of a string literal token (prefix and quotes removed)."""
    return _QUOTED.match(raw.strip()).group(2)


def is_wire_identifier(value: str, line: str = "") -> bool:
    return bool(_WIRE_EXACT.fullmatch(value) or _WIRE_PREFIX.match(value)
                or (_JOSE_VALUE.fullmatch(value) and _JOSE_CONTEXT.search(line)))


def _string_spans(row) -> list[tuple[int, int]]:
    spans, i = [], 0
    while i < len(row):
        if row[i] == "s":
            j = i
            while j < len(row) and row[j] == "s":
                j += 1
            spans.append((i, j)); i = j
        else:
            i += 1
    return spans


def _wire_match(line: str, row, rx) -> bool:
    """Does any match of the rule lie in a string literal whose value is a protocol/algorithm identifier?"""
    if row is None or rx is None:
        return False
    spans = _string_spans(row)
    for m in rx.finditer(line):
        for a, b in spans:
            if a <= m.start() < b and is_wire_identifier(literal_value(line[a:b]), line):
                return True
    return False


def _pq_scopes(lines, cls, syms) -> dict:
    """Per file: the enclosing symbols of lines that use ML-KEM/ML-DSA or name a hybrid construction, and whether any
    line does ("file"). Comments and docstrings are ignored."""
    pq = set()
    for r, line in enumerate(lines):
        row = cls[r]
        code = "".join(ch if row[i] != "#" else " " for i, ch in enumerate(line))
        if PQ_USE.search(code) or HYBRID_MARK.search(code):
            pq.add(syms[r + 1] if r + 1 < len(syms) else "<module>")
    return {"pq": pq, "file": bool(pq)}


# Repo level: which post-quantum algorithms non-test code already uses (FIPS 203/204/205 and pre-standard names).
PQ_NAMES = (("ML-KEM", re.compile(r"(?i)(?<![a-z])ml[-_]?kem|kyber")),
            ("ML-DSA", re.compile(r"(?i)(?<![a-z])ml[-_]?dsa|dilithium")),
            ("SLH-DSA", re.compile(r"(?i)(?<![a-z])slh[-_]?dsa|sphincs")))


def pqc_present(cache: dict) -> dict:
    """Post-quantum algorithms used in code (not comments) outside test files, and the files using them.

    A scan of a codebase that already offers ML-DSA or ML-KEM must say so: its plan is to make post-quantum the
    default and retire the classical path, not to add post-quantum."""
    algs, files = set(), set()
    for rel, (text, cls) in cache.items():
        path = rel.replace("\\", "/")
        if is_test_path(path) or cls is None:
            continue
        for line, row in zip(text.splitlines(), cls):
            code = "".join(ch if i >= len(row) or row[i] != "#" else " " for i, ch in enumerate(line))
            hit = [name for name, rx in PQ_NAMES if rx.search(code)]
            if hit:
                algs.update(hit); files.add(path)
    return {"algorithms": [n for n, _ in PQ_NAMES if n in algs], "files": sorted(files)}


def is_already_hybrid(symbol: str, scopes: dict) -> bool:
    """The enclosing function uses ML-KEM/ML-DSA or, failing that, the file does.

    File scope is needed: in a migrated module the classical half often sits in its own helper (a key loader,
    `_x25519_exchange`) that never mentions ML-KEM/ML-DSA, and planning it would re-migrate hybrid code. The cost
    is recall in files that offer ML-DSA only as an alternative scheme next to classical code (securesystemslib):
    those findings are flagged too, stay inventoried with the reason, and are never patched."""
    return bool(scopes) and (symbol in scopes["pq"] or scopes["file"])


def normalize_text(s: str) -> str:
    return " ".join(s.split())


def finding_id(rule_id: str, path: str, symbol: str, text: str, ordinal: int = 0) -> str:
    payload = json.dumps([ID_DOMAIN, rule_id, path.replace("\\", "/"), symbol, normalize_text(text), int(ordinal)],
                         sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return "F1-" + hashlib.sha3_256(payload).hexdigest()[:32]


def is_test_path(path: str) -> bool:
    parts = path.replace("\\", "/").split("/")
    name = parts[-1]
    # Directory conventions: tests/, test/ (incl. Java src/test/), Go testdata/ (ignored by the go tool),
    # JS __tests__/; file conventions: test_*.py, *_test.py, *_test.go, *.test.* / *.spec.* (JS/TS).
    return (bool({"tests", "test", "testdata", "__tests__"} & set(parts[:-1])) or name.startswith("test_")
            or name.endswith(("_test.py", "_test.go"))
            or re.search(r"\.(test|spec)\.(ts|tsx|js|jsx|mjs|cjs|mts|cts)$", name) is not None)


_TEST_LIKE_DIRS = {"example", "examples", "mock", "mocks", "fake", "fakes", "fixture", "fixtures", "testutil", "testutils",
                   "testing", "testhelpers", "bench", "benches", "benchmark", "benchmarks"}  # not e2e/ (end-to-end encryption) or tap/ (network taps)
_TEST_LIKE_DIR = re.compile(r"^(?:tests?[-_].+|.+[-_](?:tests?|bench)|.+(?:mock|mocks|testdata))$")
_GO_TEST_PKG = re.compile(r"^(?!.*(?:at|la|con|pro|grea|de)test$).+test$")  # httptest, caddytest; not attest, latest
_TEST_LIKE_FILE = re.compile(r"(?:^|[._-])(?:mock|mocks|fake|fakes)\.\w+$|^(?:tests?|conftest)\.\w+$|_tests?\.(?:rs|c|cc|cpp|cxx)$|"
                             r"\.test-d\.[mc]?ts$")


def is_test_like_path(path: str) -> bool:
    """Examples, mocks, benchmarks and test support outside is_test_path. For ranking only: is_test_path also decides
    where a model may write tests and which files the re-scan skips, so it must not be widened with these."""
    if is_test_path(path):
        return False
    *dirs, name = path.replace("\\", "/").split("/")
    return bool(_TEST_LIKE_DIRS & set(dirs) or any(_TEST_LIKE_DIR.match(d) for d in dirs) or _TEST_LIKE_FILE.search(name)
                or (name.endswith((".go", ".pem", ".crt", ".key")) and any(_GO_TEST_PKG.match(d) for d in dirs)))


# ------------------------------------------------------------------ names that only contain a rule's word

NAME_RULES = {"TLS_CLASSICAL", "X509"}
_IMPORT_LINE = re.compile(r"^\s*(?:import\b|from\s+\S+\s+import\b|(?:pub(?:\([^)]*\))?\s+)?use\b|extern\s+crate\b|using\b|"
                          r"#\s*include\b|export\b.*\bfrom\b|(?:[\w.]+\s+)?\"[^\"]+\"\s*$)|\brequire\(|\bimport\(")
_ERROR_IMPORT = re.compile(r"^\s*from\s+[\w.]*\.(?:errors?|exceptions?)\s+import\b")
_IDENT = re.compile(r"[A-Za-z_]\w*")
_NAME_WORD = re.compile(r"(?i)tls|ssl|x509|asn1")
_WORDS = re.compile(r"X509|x509|[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
_LIB = re.compile(r"^(?:tls|ssl|x509|\w*asn1|x509util|(?:py)?openssl|OpenSSL|boring|boringssl|webpki|\w*rustls\w*|\w*native_tls\w*|hyper_tls|x509_\w+|jsonwebtoken)$")
_PROTOCOL = re.compile(r"(?i)\bTLS_?v?1(?:[._]\d)?\b|PROTOCOL_TLS|OP_NO_TLS|\bTLS(?:1[23])?_(?:ECDHE|DHE|RSA|AES|CHACHA20)_")
_C_TYPES = re.compile(r"\bSSL(?:_CTX|_METHOD|_SESSION)?\b")
_SETTING = {"config", "cfg", "authority", "authorities", "pool", "chain", "configs", "conf", "context", "ctx", "options", "opts", "version", "versions", "cert", "certs",
            "certificate", "certificates", "key", "keys", "ca", "cipher", "ciphers", "suite", "suites", "verify", "insecure",
            "connect", "connector", "accept", "acceptor", "listen", "dial", "serve", "handshake", "wrap", "start", "socket",
            "stream", "min", "max", "provider", "curve", "curves"}
_NOT_SETTING = {"timeout", "budget", "error", "errors", "err", "limit", "count", "hits", "duration", "retry", "retries",
                "metric", "metrics", "interval", "delay", "label", "labels"}


def _names_library(line: str, row) -> bool:
    """The line has a library reference, a public API or protocol name, or a TLS/X.509 setting, not just a name that
    happens to contain the word."""
    if _IMPORT_LINE.search(line) or _PROTOCOL.search(line) or _C_TYPES.search(line):
        return True
    for m in _IDENT.finditer(line):
        if row is not None and m.start() < len(row) and row[m.start()] != "c":
            continue
        ident, rest = m.group(0), line[m.end():]
        if _LIB.match(ident) and re.match(r"\s*(?:\.|::)\s*\w", rest):
            return True
        if ident.endswith("Certificate") and rest.startswith("::"):
            return True
        if not _NAME_WORD.search(ident):
            continue
        if ident.startswith("X509") or re.fullmatch(r"(?:Jca|parse_|load_\w*?)X?x?509\w*", ident):
            return True
        words = {w.lower() for w in _WORDS.findall(ident)}
        if words & _SETTING and not words & _NOT_SETTING:
            return True
        if ident.endswith(("TLS", "X509")) and ident != "TLS" and rest.startswith("("):  # ListenAndServeTLS(, importX509(
            return True
    return False


# ------------------------------------------------------------------ lexing: per-char class c(ode) #(comment) s(tring)

C_LIKE = {"Go", "Rust", "TypeScript", "JavaScript", "Java", "C++", "C", "C/C++ header", "C#"}


def _mark(cls, start, end, ch):
    (sr, sc), (er, ec) = start, end
    for r in range(sr, er + 1):
        if r - 1 >= len(cls):
            break
        row = cls[r - 1]
        a = sc if r == sr else 0
        b = ec if r == er else len(row)
        for i in range(a, min(b, len(row))):
            row[i] = ch


def _classify_python(text: str, lines: list[str]):
    cls = [["c"] * len(l) for l in lines]
    try:
        toks = list(tokenize.generate_tokens(io.StringIO(text).readline))
        tree = ast.parse(text)
    except (SyntaxError, tokenize.TokenError, ValueError):
        return None
    string_types = {tokenize.STRING} | {getattr(tokenize, n) for n in ("FSTRING_MIDDLE",) if hasattr(tokenize, n)}
    for t in toks:
        if t.type == tokenize.COMMENT:
            _mark(cls, t.start, t.end, "#")
        elif t.type in string_types:
            _mark(cls, t.start, t.end, "s")
    for node in ast.walk(tree):  # bare string statements (docstrings) are comments
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            _mark(cls, (node.lineno, node.col_offset), (node.end_lineno, node.end_col_offset), "#")
    return cls


def _classify_c_like(text: str, lines: list[str], language: str):
    cls = [["c"] * len(l) for l in lines]
    quotes = {'"'} | ({"`"} if language in ("Go", "JavaScript", "TypeScript") else set()) \
        | ({"'"} if language in ("JavaScript", "TypeScript") else set())
    state, q = "code", ""
    for r, line in enumerate(lines):
        i = 0
        if state == "line":
            state = "code"
        while i < len(line):
            ch, nxt = line[i], line[i + 1:i + 2]
            if state == "code":
                if ch == "/" and nxt == "/":
                    for j in range(i, len(line)):
                        cls[r][j] = "#"
                    break
                if ch == "/" and nxt == "*":
                    state = "block"; cls[r][i] = cls[r][i + 1] = "#"; i += 2; continue
                if ch in quotes:
                    state, q = "str", ch; cls[r][i] = "s"; i += 1; continue
                i += 1; continue
            if state == "block":
                cls[r][i] = "#"
                if ch == "*" and nxt == "/":
                    cls[r][i + 1] = "#"; state = "code"; i += 2; continue
                i += 1; continue
            # string
            cls[r][i] = "s"
            if ch == "\\" and q != "`":
                if i + 1 < len(line):
                    cls[r][i + 1] = "s"
                i += 2; continue
            if ch == q:
                state = "code"
            i += 1
        if state == "str" and q != "`":
            state = "code"  # unterminated ordinary string: do not carry over lines
    if language == "Go":  # an import path is a module binding, i.e. code, not a string literal
        in_block = False
        for r, line in enumerate(lines):
            head = line.strip()
            is_import = in_block or head.startswith("import ")
            if head.startswith("import ("):
                in_block = True
            elif in_block and head.startswith(")"):
                in_block = False
            if is_import:
                cls[r] = ["c" if ch == "s" else ch for ch in cls[r]]
    return cls


def classify(text: str, language: str):
    """Per-line lists of 'c' / '#' / 's', or None if the language cannot be lexed."""
    lines = text.splitlines()
    if language == "Python":
        return _classify_python(text, lines)
    if language in C_LIKE:
        return _classify_c_like(text, lines, language)
    return None


# ------------------------------------------------------------------ enclosing symbol per line

def _symbols_python(text: str, n: int):
    syms = ["<module>"] * (n + 2)
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return None

    def visit(node, prefix):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                name = f"{prefix}.{child.name}" if prefix else child.name
                start = min([child.lineno] + [d.lineno for d in child.decorator_list])
                for ln in range(start, (child.end_lineno or child.lineno) + 1):
                    if ln < len(syms):
                        syms[ln] = name
                visit(child, name)
            else:
                visit(child, prefix)

    visit(tree, "")
    return syms


_KEYWORDS = {"if", "for", "while", "switch", "catch", "return", "else", "do", "try", "match", "loop", "unsafe",
             "function", "new", "sizeof", "synchronized", "using", "lock", "foreach", "elif"}
_DECL = {
    "Go": [re.compile(r"\bfunc\s+(?:\(\s*\w*\s*\*?\s*(\w+)[^)]*\)\s*)?(\w+)\s*[\[(]"),
           re.compile(r"\btype\s+(\w+)\s+(?:struct|interface)\b")],
    "Rust": [re.compile(r"\bimpl\b(?:\s*<[^>]*>)?\s+(?:[\w:<>, ]+\s+for\s+)?([\w:]+)"),
             re.compile(r"\b(?:fn|trait|mod)\s+(\w+)")],
    "_default": [re.compile(r"\b(?:class|interface|struct|enum|namespace|function)\s*\*?\s+(\w+)"),
                 re.compile(r"(\w+)\s*\([^;{}]*\)\s*(?::\s*[\w<>\[\], |.]+\s*)?(?:throws [\w., ]+)?\s*\{")],
}


def _symbols_c_like(lines, cls, language):
    decls = _DECL.get(language, _DECL["_default"])
    stack, depth, pending = [], 0, None
    out = ["<module>"] * (len(lines) + 2)
    for r, line in enumerate(lines):
        code = "".join(ch if cls[r][i] == "c" else " " for i, ch in enumerate(line))
        start_sym = ".".join(s for s, _ in stack) or "<module>"
        pushed = None
        for rx in decls:
            m = rx.search(code)
            if m:
                groups = [g for g in m.groups() if g]
                name = ".".join(groups) if language == "Go" else (groups[-1] if groups else None)
                if name and name not in _KEYWORDS:
                    pending = name
                    break
        for ch in code:
            if ch == "{":
                depth += 1
                if pending:
                    stack.append((pending, depth)); pushed = pending; pending = None
            elif ch == "}":
                if stack and stack[-1][1] == depth:
                    stack.pop()
                depth = max(0, depth - 1)
            elif ch == ";":
                pending = None
        out[r + 1] = ".".join(s for s, _ in stack) if pushed else start_sym
        if pushed and not stack:
            out[r + 1] = pushed
    return out


def enclosing_symbols(text: str, language: str, cls=None):
    lines = text.splitlines()
    if language == "Python":
        return _symbols_python(text, len(lines)) or ["<module>"] * (len(lines) + 2)
    if language in C_LIKE and cls is not None:
        return _symbols_c_like(lines, cls, language)
    return ["<module>"] * (len(lines) + 2)


# ------------------------------------------------------------------ annotate an inventory's findings

def _line_evidence(f, line, row, rx, args=frozenset()):
    if f.get("source") == "ast":
        return ["ast_call_resolved", "code", "syntactic_match"], []
    if row is None:
        return ["syntactic_match"], ["unlexed"]
    kinds = {row[m.start()] if m.start() < len(row) else "c" for m in rx.finditer(line)} if rx else {"c"}
    if "c" in kinds or not kinds:
        return ["code", "syntactic_match"], []
    if "s" in kinds:
        ev = ["syntactic_match"] + (["call_argument"] if rx and any(m.start() in args for m in rx.finditer(line)) else [])
        return ev, ["string_literal"]
    return ["syntactic_match"], ["comment"]


def annotate(root: str, findings: list, rule_regex: dict, cache: dict | None = None) -> list:
    """Add id, symbol, evidence, context_flags to each finding (in place). Detection is unchanged."""
    from .rules import LANGUAGES
    from .ts_detect import SIG_FLAG_RULES, python_sig_flags
    by_file: dict[str, list] = {}
    for f in findings:
        if f.get("source") in ("manifest", "config", "pem"):
            continue  # annotated by aegis/noncode.annotate_non_code
        by_file.setdefault(f["file"], []).append(f)
    for rel, fs in by_file.items():
        language = fs[0].get("language") or LANGUAGES.get(os.path.splitext(rel)[1].lower(), "")
        if cache and rel in cache:
            text, cls = cache[rel]
        else:
            try:
                with open(os.path.join(root, rel), encoding="utf-8", errors="ignore") as fh:
                    text = fh.read()
            except OSError:
                text = ""
            cls = classify(text, language)
        lines = text.splitlines()
        modules = import_modules(text, language, cls)
        argmask = call_arg_mask(lines, cls) if cls is not None else None
        syms = enclosing_symbols(text, language, cls)
        pq = _pq_scopes(lines, cls, syms) if cls is not None else {}
        cfg_test = language == "Rust" and "#[cfg(test)]" in text
        sig_file, sig_lines = {}, {}
        if language == "Python" and any(f["rule"] in SIG_FLAG_RULES for f in fs):
            sig_file, sig_lines = python_sig_flags(text)
        seen: dict[tuple, int] = {}
        # Findings that are new in this scanner version (`_id_late`: additional rules on a line, newly covered
        # languages) take their ordinals after every older finding, so they can only add IDs, never shift one.
        for f in sorted(fs, key=lambda x: (bool(x.get("_id_late")), x["line"], x["rule"], x.get("source", ""))):
            f.pop("_id_late", None)
            ln = f["line"]
            line = lines[ln - 1] if 0 < ln <= len(lines) else f.get("snippet", "")
            row = cls[ln - 1] if cls is not None and 0 < ln <= len(cls) else None
            code_part = "".join(ch for i, ch in enumerate(line) if row is None or row[i] != "#")
            text_key = normalize_text(code_part) or normalize_text(line)
            symbol = syms[ln] if ln < len(syms) else "<module>"
            path = rel.replace("\\", "/")
            key = (f["rule"], path, symbol, text_key)
            ordinal = seen.get(key, 0); seen[key] = ordinal + 1
            args = argmask[ln - 1] if argmask is not None and 0 < ln <= len(argmask) else frozenset()
            evidence, flags = _line_evidence(f, line, row, rule_regex.get(f["rule"]), args)
            if f.get("ts_resolved"):  # the binding pass resolved this rule's API in code on this line
                evidence = sorted(set(evidence) | {"ast_call_resolved", "code"})
                flags = [x for x in flags if x not in ("comment", "string_literal", "unresolved_import")]
            if is_test_path(path):
                flags = flags + ["test"]
            elif is_test_like_path(path) or (cfg_test and {"test", "tests"} & set(symbol.split("."))):
                flags = flags + ["test_like"]
            if _ERROR_IMPORT.match(line) and f["rule"] in NAME_RULES | {"JWT_CLASSICAL"}:  # only exception classes
                flags = flags + ["name_only"]
                evidence = ["syntactic_match"]
            elif f["rule"] in NAME_RULES and "comment" not in flags and f.get("source") != "ast" and rule_regex.get(f["rule"]):
                if not (f.get("ts_resolved") or _names_library(line, row)):
                    flags = flags + ["name_only"]
                    evidence = [e for e in evidence if e not in ("code", "call_argument", "ast_call_resolved")]
            if f["rule"] in HYBRID_RULES and "comment" not in flags and is_already_hybrid(symbol, pq):
                flags = flags + ["already_hybrid"]
            if f["rule"] in SIG_FLAG_RULES and "comment" not in flags:  # pyca: what keeps it out of the policies
                sig = sig_file.get(f["rule"], set()) | sig_lines.get(ln, set())
                flags = flags + sorted(sig if f["rule"] == "ECDSA" else sig - {"curve_secp256k1"})
            if _wire_match(line, row, rule_regex.get(f["rule"])):
                flags = flags + ["wire_identifier"]
            if f.get("source") == "ast" or f.get("ts_resolved") or import_resolved(f["rule"], modules):
                evidence = sorted(set(evidence) | {"import_resolved"})
            elif "comment" not in flags:
                flags = flags + ["unresolved_import"]
            f["id"] = finding_id(f["rule"], path, symbol, text_key, ordinal)
            f["symbol"] = symbol
            f["matched_text"] = text_key
            f["evidence"] = evidence
            f["context_flags"] = sorted(flags)
            f["confidence"] = confidence(evidence, flags)
        if language == "Python":
            _mark_mixed_signature(fs)
    return findings


# A file that signs with more than one scheme: its RSA/ECDSA findings HOLD the RSA/ECDSA items before any model call
# (ledger ruling 15). Only code findings count: not comments, string literals or test files.
MIXED_SIGNATURE_RULES = ("ED25519", "RSA_KEYGEN", "ECDSA", "DSA_DH")


def _mark_mixed_signature(fs: list) -> None:
    from .ts_detect import SIG_FLAG_RULES
    code = {f["rule"] for f in fs if f["rule"] in MIXED_SIGNATURE_RULES
            and not set(f["context_flags"]) & {"comment", "string_literal", "test"}}
    for f in fs:
        if f["rule"] in SIG_FLAG_RULES and "comment" not in f["context_flags"] and code - {f["rule"]}:
            f["context_flags"] = sorted(f["context_flags"] + ["mixed_signature"])
