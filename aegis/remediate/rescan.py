"""Post-patch re-scan: find classical sign/verify call sites a patch left without a PQC companion.

The mutation gate derives mutants only from added code, so a classical-only path the patch never touched (a
`check()` that still verifies Ed25519 alone while `issue()` was migrated) is invisible to it. This pass closes that
gap for Python work items:

1. Classical key bindings: names assigned on a line the scanner flags with a signature rule
   (`self._sk = Ed25519PrivateKey.generate()` binds `self._sk`).
2. Call sites: `.sign(...)` / `.verify(...)` calls whose receiver roots in such a binding
   (`self._sk.public_key().verify(...)`) or is itself a flagged expression (`Ed25519PublicKey.from_...(pk).verify`).
3. Companion: the enclosing function uses ML-DSA/ML-KEM (or names a hybrid construction) in code, or a function in
   the same file that calls it directly does. Function scope, not the scanner's file-scope `already_hybrid`
   fallback: once a patch adds ML-DSA anywhere in a file, that flag marks every finding there as hybrid.

A site that existed before the patch (same file, function and sign/verify kind) and still has no companion after
it is reported. Go and Rust work items are not analysed (returns no sites), and neither are key-agreement items
(`applies`): their files' signature sites belong to signature work items.
"""
from __future__ import annotations

import ast
import os
from dataclasses import dataclass

from ..findings import HYBRID_MARK, PQ_USE, is_test_path
from ..ts_detect import SIG_FLAG_RULES, is_sig_site_finding

SIGNATURE_RULES = {"ED25519", "ECDSA", "RSA_KEYGEN", "DSA_DH"}
CALLS = {"sign": "sign", "verify": "verify"}


@dataclass(frozen=True)
class Site:
    file: str
    symbol: str
    kind: str  # "sign" | "verify"
    line: int
    call: str

    @property
    def key(self) -> tuple:
        return (self.file, self.symbol, self.kind)


def _dotted(node) -> str | None:
    """`self._sk.public_key().verify` receiver -> "self._sk.public_key" (calls stripped); None if not a name chain."""
    parts = []
    while True:
        if isinstance(node, ast.Call):
            node = node.func
        elif isinstance(node, ast.Attribute):
            parts.append(node.attr); node = node.value
        elif isinstance(node, ast.Name):
            parts.append(node.id); return ".".join(reversed(parts))
        else:
            return None


def _code_text(fn) -> str:
    """Function source without comments or its docstring (ast.unparse drops comments)."""
    body = fn.body
    if body and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], "value", None), ast.Constant) \
            and isinstance(body[0].value.value, str):
        body = body[1:]
    return "\n".join(ast.unparse(s) for s in body)


def _functions(tree) -> list[tuple[str, ast.AST]]:
    out = []

    def walk(node, prefix):
        for ch in ast.iter_child_nodes(node):
            if isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef)):
                q = f"{prefix}{ch.name}"
                out.append((q, ch)); walk(ch, q + ".")
            elif isinstance(ch, ast.ClassDef):
                walk(ch, f"{prefix}{ch.name}.")
            else:
                walk(ch, prefix)
    walk(tree, "")
    return out


def _calls_name(fn, name: str) -> bool:
    for n in ast.walk(fn):
        if isinstance(n, ast.Call):
            f = n.func
            if (isinstance(f, ast.Attribute) and f.attr == name) or (isinstance(f, ast.Name) and f.id == name):
                return True
    return False


def file_sites(path: str, rel: str, flagged_lines: set[int]) -> list[tuple[Site, bool]]:
    """[(site, has_companion)] for one Python file. flagged_lines: lines the scanner flags with a signature rule."""
    try:
        with open(path, encoding="utf-8", errors="ignore") as fh:
            src = fh.read()
        tree = ast.parse(src)
    except (OSError, SyntaxError, ValueError):
        return []
    lines = src.splitlines()
    keys = set()
    for n in ast.walk(tree):
        if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None:
            span = range(n.value.lineno, (n.value.end_lineno or n.value.lineno) + 1)
            if any(ln in flagged_lines for ln in span):
                for t in (n.targets if isinstance(n, ast.Assign) else [n.target]):
                    for el in (t.elts if isinstance(t, (ast.Tuple, ast.List)) else [t]):
                        if (d := _dotted(el)) is not None:
                            keys.add(d)
    funcs = _functions(tree)
    pq = {q: bool(PQ_USE.search(t := _code_text(fn)) or HYBRID_MARK.search(t)) for q, fn in funcs}
    short = {q: q.rsplit(".", 1)[-1] for q, _ in funcs}

    def companioned(q: str, fn) -> bool:
        if pq[q]:
            return True
        return any(pq[cq] and cq != q and _calls_name(cfn, short[q]) for cq, cfn in funcs)

    out, seen = [], set()
    for q, fn in funcs:
        for n in ast.walk(fn):
            if not (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in CALLS):
                continue
            # A call inside a nested function belongs to that function.
            if any(n in ast.walk(inner) for iq, inner in funcs if iq.startswith(q + ".")):
                continue
            recv = n.func.value
            root = _dotted(recv)
            via_key = root is not None and any(root == k or root.startswith(k + ".") for k in keys)
            rspan = range(recv.lineno, (recv.end_lineno or recv.lineno) + 1)
            via_flag = any(ln in flagged_lines for ln in rspan)
            if not (via_key or via_flag) or (n.lineno, n.col_offset) in seen:
                continue
            seen.add((n.lineno, n.col_offset))
            text = " ".join(lines[n.lineno - 1].split()) if 0 < n.lineno <= len(lines) else ast.unparse(n)
            out.append((Site(rel, q, CALLS[n.func.attr], n.lineno, text), companioned(q, fn)))
    return out


def _judged(f: dict, rules) -> bool:
    """Does finding f flag its line for an item accepting `rules` (None: the pre-RSA/ECDSA behaviour)?

    RSA/ECDSA items (rules within SIG_FLAG_RULES) judge their own rules only, never `non_signature` findings (design
    section 6: encryption and key agreement are not their sites). Every other item judges every signature rule, as
    before the pyca signature-site findings existed, so those findings are left out (ledger ruling 15)."""
    flags = f.get("context_flags", [])
    if f["rule"] not in SIGNATURE_RULES or "comment" in flags:
        return False
    if rules is not None and set(rules) <= set(SIG_FLAG_RULES):
        return f["rule"] in rules and "non_signature" not in flags
    return not is_sig_site_finding(f)


def sites(root: str, inventory: dict, files, rules=None) -> list[tuple[Site, bool]]:
    """Classical sign/verify sites in the given work-item files (Python only, tests excluded). rules: the item's
    policy's accepted rules (None: as for an Ed25519 item)."""
    flagged: dict[str, set[int]] = {}
    for f in inventory.get("findings", []):
        if _judged(f, rules):
            flagged.setdefault(f["file"], set()).add(f["line"])
    out = []
    for rel in sorted(files):
        if not rel.endswith(".py") or is_test_path(rel):
            continue
        p = os.path.join(root, rel)
        if os.path.isfile(p):
            out += file_sites(p, rel, flagged.get(rel, set()))
    return out


def applies(policy_rule: str) -> bool:
    """The re-scan judges signature work items only. A key-agreement item (ECDH_X25519) cannot migrate, and must not be
    held on, signature sites that belong to another work item in the same file; signature items are unchanged."""
    return policy_rule in SIGNATURE_RULES


def uncovered(pre_root: str, pre_inv: dict, post_root: str, post_inv: dict, files, rules=None) -> list[Site]:
    """Classical sign/verify sites present before the patch that remain, after it, with no PQC companion. rules: the
    item's policy's accepted rules (see `sites`)."""
    before = {s.key for s, _ in sites(pre_root, pre_inv, files, rules)}
    return [s for s, ok in sites(post_root, post_inv, files, rules) if s.key in before and not ok]


def hold_reason(left: list[Site]) -> str:
    shown = "; ".join(f"classical {s.kind} at {s.file}:{s.line} in {s.symbol} (`{s.call[:80]}`)" for s in left[:3])
    more = f"; and {len(left) - 3} more" if len(left) > 3 else ""
    return f"post-patch re-scan: {shown}{more} has no PQC companion in the same code path"
