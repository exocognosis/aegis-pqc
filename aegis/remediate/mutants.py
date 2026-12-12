"""Mutants derived from an applied patch (remediation v1 spec §5).

Only code the patch added is mutated. Each operator targets a way a PQC
migration can be silently defeated; the gate requires the tests to kill all of
them. Python uses `ast` (this module); Go and Rust use tree-sitter
(`mutants_ts.py`, same operators and contract). Other languages, or Go/Rust
without the tree-sitter grammars installed, yield no mutants, and a patch with
zero mutants is a HOLD (the gate cannot judge it).

Operators:
  strip-pqc-verify        a PQC verify call becomes `pass` / its result `True`
  accept-all              an added verify function returns True immediately
  drop-pqc-from-combiner  a KEM/PQC operand is dropped from a hash/concat combiner
  slice-off-by-one        a slice bound on signature/ciphertext buffers moves by one
  skip-length-check       a guard (`if <cond>: return/raise`) on length/header never fires
  pin-mode                a helper `mode()` call becomes each mode literal, one mutant per mode (staged rollout)
  drop-pqc-sign           a PQC-named sign call becomes `b""` (staged rollout). The call name needs a PQC token
                          (`ml_dsa_65.sign`, `self._mldsa.sign`, `pqc_sign`); a receiver without one
                          (`signer = oqs.Signature(...); signer.sign(m)`) is not matched.
  weaken-combiner         an `and` joining two or more verify results becomes `or` (weak-link hybrid
                          verification: one valid half would be enough).
  const-rng               an entropy call (`os.urandom(n)`, `secrets.token_bytes(n)`, `random.randbytes(n)`,
                          `get_random_bytes(n)`) becomes `bytes(n)`, n zero bytes. Killing it takes a test that
                          two fresh nonces/seeds/keys differ; Python only (Go/Rust: not covered yet).
"""
from __future__ import annotations

import ast
import hashlib
import os
import re
from dataclasses import dataclass

from . import rollout_shape, wire_contract

PQC_NAME = re.compile(r"ml_dsa|mldsa|slh_dsa|slhdsa|ml_kem|mlkem|kyber|dilithium|sphincs", re.IGNORECASE)
KEM_OPERAND = re.compile(r"ml_ss|kem|pq_|pqc|ml_secret|mlkem", re.IGNORECASE)
BUFFER_NAME = re.compile(r"sig|signature|body|ct|cipher|transcript|blob|token|payload|parts", re.IGNORECASE)
MAX_MUTANTS = 40
ROLLOUT_MODES = ("classical", "accept-both", "sign-hybrid", "hybrid-only")
# Never dropped by the cap: pin-mode proves each mode is told apart at each site, so every one must be judged.
UNCAPPED_OPS = frozenset({"pin-mode", "drop-pqc-sign"})
# Admitted after the original operators when the cap applies (see generate).
LATE_OPS = frozenset({"weaken-combiner", "const-rng"})
VERIFY_WORD = re.compile(r"verif", re.IGNORECASE)
RNG_CALL = re.compile(r"^(os\.urandom|urandom|secrets\.token_bytes|token_bytes|random\.randbytes|randbytes|"
                      r"(\w+\.)*get_random_bytes)$")


@dataclass(frozen=True)
class Mutant:
    id: str
    operator: str
    path: str
    line: int
    source: str      # the full mutated file content
    description: str

    @property
    def fingerprint(self) -> str:
        """Stable id for human review (survives renumbering): operator, location and description."""
        return hashlib.sha3_256(f"{self.operator}|{self.path}|{self.line}|{self.description}".encode()).hexdigest()[:12]


def added_lines(diff: str) -> dict[str, set[int]]:
    """Map new-file path -> set of added line numbers (1-based) from a unified diff."""
    out: dict[str, set[int]] = {}
    path, new_ln = None, 0
    for line in diff.splitlines():
        if line.startswith("+++ "):
            p = line[4:].strip()
            path = None if p == "/dev/null" else (p.removeprefix("b/"))
            if path:
                out.setdefault(path, set())
            continue
        if line.startswith("--- "):
            continue
        m = re.match(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@", line)
        if m:
            new_ln = int(m.group(1)); continue
        if path is None or not new_ln:
            continue
        if line.startswith("+"):
            out[path].add(new_ln); new_ln += 1
        elif line.startswith("-"):
            pass
        else:
            new_ln += 1
    return out


def _replace(text: str, node, new: str) -> str:
    lines = text.splitlines(True)
    start = sum(len(lines[i]) for i in range(node.lineno - 1)) + _byte_to_char(lines[node.lineno - 1], node.col_offset)
    end = sum(len(lines[i]) for i in range(node.end_lineno - 1)) + _byte_to_char(lines[node.end_lineno - 1], node.end_col_offset)
    return text[:start] + new + text[end:]


def _byte_to_char(line: str, byte_offset: int) -> int:
    return len(line.encode()[:byte_offset].decode(errors="ignore"))


def _touches(node, lines: set[int]) -> bool:
    return any(ln in lines for ln in range(node.lineno, (node.end_lineno or node.lineno) + 1))


def _call_name(call: ast.Call) -> str:
    try:
        return ast.unparse(call.func)
    except (ValueError, TypeError, AttributeError):
        return ""


_SIGN_WORD = re.compile(r"^(sign|sign_\w+|\w+_sign)$")  # case-sensitive: `Signature` is a constructor


def _signs(name: str) -> bool:
    """The called function itself (last dotted segment) is a sign word: `ml_dsa_65.sign`, `pqc_sign`,
    `sign_detached`; not `export_signing_key`, `designate`, `oqs.Signature` or a `signer` receiver."""
    last = name.rsplit(".", 1)[-1]
    return bool(_SIGN_WORD.match(last)) and "verify" not in last.lower()


def _python_mutants(path: str, text: str, lines: set[int]) -> list[tuple[str, int, str, str]]:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []
    out = []
    refs = rollout_shape.helper_aliases(tree)

    def add(op, node, new_text, desc):
        try:
            ast.parse(new_text)
        except SyntaxError:
            return
        if new_text != text:
            out.append((op, node.lineno, new_text, desc))

    for node in ast.walk(tree):
        # strip-pqc-verify: statement-level call, or a call used as a value
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call) and _touches(node, lines):
            name = _call_name(node.value)
            if name.endswith("verify") and PQC_NAME.search(name):
                add("strip-pqc-verify", node, _replace(text, node, "pass"), f"remove `{name}(...)`")
        if isinstance(node, ast.Call) and _touches(node, lines):
            name = _call_name(node)
            if rollout_shape.helper_target(node, refs) == "mode" and not node.args and not node.keywords:
                for m in ROLLOUT_MODES:   # all four: a mode() call has no fixed value, so each literal differs
                    add("pin-mode", node, _replace(text, node, f'"{m}"'), f'pin `mode()` to "{m}"')
            elif _signs(name) and wire_contract.PQC_NAME.search(name):
                add("drop-pqc-sign", node, _replace(text, node, 'b""'), f'replace `{name}(...)` with b""')
            if name.endswith("verify") and PQC_NAME.search(name) and not _is_stmt_call(tree, node):
                add("strip-pqc-verify", node, _replace(text, node, "True"), f"replace `{name}(...)` with True")
        if isinstance(node, ast.Call) and _touches(node, lines) and RNG_CALL.match(_call_name(node)) \
                and not node.keywords and len(node.args) <= 1:
            n = ast.unparse(node.args[0]) if node.args else ("32" if _call_name(node).endswith("token_bytes") else None)
            if n is not None:
                add("const-rng", node, _replace(text, node, f"bytes({n})"),
                    f"`{_call_name(node)}(...)` returns {n} zero bytes")
        # weaken-combiner: `verify_a(...) and verify_b(...)` -> `or`
        if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.And) and _touches(node, lines) \
                and sum(bool(VERIFY_WORD.search(ast.unparse(v))) for v in node.values) >= 2:
            weak = ast.unparse(ast.BoolOp(op=ast.Or(), values=node.values))
            add("weaken-combiner", node, _replace(text, node, f"({weak})"),
                f"`{ast.unparse(node)[:60]}`: `and` becomes `or`")
        # accept-all: added verify function returns True first
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and "verify" in node.name.lower() \
                and _touches(node, lines) and node.body:
            first = node.body[0]
            indent = " " * first.col_offset
            mutated = _insert_before(text, first.lineno, f"{indent}return True  # MUTANT accept-all\n")
            add("accept-all", node, mutated, f"`{node.name}` returns True unconditionally")
        # drop-pqc-from-combiner
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add) and _touches(node, lines):
            for side, other in ((node.left, node.right), (node.right, node.left)):
                seg, rest = ast.unparse(side), ast.unparse(other)
                if KEM_OPERAND.search(seg) and not KEM_OPERAND.search(rest):
                    add("drop-pqc-from-combiner", node, _replace(text, node, rest),
                        f"drop `{seg}` from `{ast.unparse(node)[:60]}`")
        # slice-off-by-one
        if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice) and _touches(node, lines) \
                and BUFFER_NAME.search(ast.unparse(node.value)):
            sl = node.slice
            for attr in ("lower", "upper"):
                b = getattr(sl, attr)
                if b is not None:
                    add("slice-off-by-one", node, _replace(text, b, f"({ast.unparse(b)}) + 1"),
                        f"shift {attr} bound of `{ast.unparse(node)[:60]}` by one")
        # skip-length-check
        if isinstance(node, ast.If) and _touches(node, lines) and node.body \
                and isinstance(node.body[0], (ast.Return, ast.Raise)):
            cond = ast.unparse(node.test)
            if re.search(r"len\(|startswith|!=|==|<|>|not ", cond):
                add("skip-length-check", node, _replace(text, node.test, "False"), f"guard `if {cond[:60]}` never fires")
    return out


def _is_stmt_call(tree, call) -> bool:
    return any(isinstance(n, ast.Expr) and n.value is call for n in ast.walk(tree))


def _insert_before(text: str, lineno: int, new_line: str) -> str:
    lines = text.splitlines(True)
    return "".join(lines[:lineno - 1] + [new_line] + lines[lineno - 1:])


LANG_BY_EXT = {".py": "python", ".go": "go", ".rs": "rust"}


def _ts_mutants(lang: str, text: str, lines: set[int]):
    from . import mutants_ts
    return mutants_ts.mutants(lang, text, lines)


def generate(tree: str, diff: str) -> list[Mutant]:
    """Mutants for the patched tree, derived from the code the diff added. Deterministic order, capped."""
    muts: list[Mutant] = []
    for path, lines in sorted(added_lines(diff).items()):
        lang = LANG_BY_EXT.get(os.path.splitext(path)[1])
        if lang is None or not lines:
            continue
        full = os.path.join(tree, path)
        if not os.path.exists(full):
            continue
        with open(full, encoding="utf-8") as f:
            text = f.read()
        seen = set()
        found = _python_mutants(path, text, lines) if lang == "python" else _ts_mutants(lang, text, lines)
        for op, line, new_text, desc in found:
            if new_text in seen:
                continue
            seen.add(new_text)
            muts.append(Mutant(f"m{len(muts) + 1:02d}-{op}", op, path, line, new_text, desc))
    keep = set()
    kept = 0
    # The cap counts only the other operators; ids were assigned before capping. Newer operators
    # are admitted last, so they never push an original operator's mutant past the cap.
    for m in sorted(muts, key=lambda m: m.operator in LATE_OPS):
        if m.operator in UNCAPPED_OPS:
            keep.add(m.id)
        elif kept < MAX_MUTANTS:
            keep.add(m.id); kept += 1
    return [m for m in muts if m.id in keep]
