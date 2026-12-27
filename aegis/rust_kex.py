"""Rust secp256k1 key exchange: which files compute it, which only carry its keys, and is its other side in this repository?

Read from the syntax tree. Functions are matched by name, not by resolved path, so a common name can hide an external
peer: the model's refusal and the human review of the pull request remain."""
from __future__ import annotations

import re

from .findings import is_test_path

EXCHANGE = re.compile(r"\bSharedSecret::new\b|\bshared_secret_point\b")
_CFG_TEST = re.compile(rb"cfg\s*\(\s*(?:all\s*\(\s*)?test\b")
_TEST_ATTR = re.compile(r"^#\[\s*(?:\w+::)*test\b")
# Any exchange, whichever crate computes it: such a file is never a mere carrier of keys.
_ANY_EXCHANGE = re.compile(r"\bSharedSecret\b|\bdiffie_hellman\b|\becdh\b|\bshared_secret(?:_point)?\b")


def _parse(text: str):
    from .ts_detect import _parsers
    return _parsers()["Rust"].parse(text.encode()).root_node


def _walk(node, skip_tests: bool):
    """(node, attributes directly above it) in source order; with skip_tests, `#[cfg(test)]` items are left out."""
    todo = [(node, ())]
    while todo:
        n, attrs = todo.pop()
        yield n, attrs
        kids, above = [], []
        for c in n.children:
            if c.type == "attribute_item":
                above.append(c.text.decode())
                continue
            if c.type in ("line_comment", "block_comment"):
                continue
            if not (skip_tests and any(_CFG_TEST.search(a.encode()) or _TEST_ATTR.match(a) for a in above)):
                kids.append((c, tuple(above)))
            above = []
        todo += reversed(kids)


def _function(node):
    while node is not None and node.type != "function_item":
        node = node.parent
    return node


def _name(fn) -> str:
    return fn.child_by_field_name("name").text.decode()


def _exported(fn) -> bool:
    return any(c.type == "visibility_modifier" and c.text == b"pub" for c in fn.children)


def _in_use(node) -> bool:
    while node is not None:
        if node.type == "use_declaration":
            return True
        node = node.parent
    return False


def _called(node) -> bool:
    """`node` names what a call expression calls: `f(..)`, `a::f(..)`, `x.f(..)`."""
    while node.parent is not None and node.parent.type in ("scoped_identifier", "field_expression", "generic_function"):
        node = node.parent
    call = node.parent
    return call is not None and call.type == "call_expression" and call.child_by_field_name("function") == node


def _binds(fn, name: str) -> bool:
    """`fn` has a parameter, `let` or match binding called `name`."""
    for n, _ in _walk(fn, skip_tests=False):
        if n.type == "shorthand_field_identifier" and n.text.decode() == name:
            return True
        if n.type in ("parameter", "let_declaration", "let_condition", "match_arm", "for_expression", "closure_parameters"):
            pattern = n if n.type == "closure_parameters" else n.child_by_field_name("pattern")
            if pattern is not None and any(i.type == "identifier" and i.text.decode() == name for i, _ in _walk(pattern, skip_tests=False)):
                return True
    return False


class _Repo:
    def __init__(self, texts: dict):
        self.texts = {rel: t for rel, t in texts.items() if rel.endswith(".rs") and not is_test_path(rel)}
        self.trees: dict = {}

    def nodes(self, rel: str):
        if rel not in self.trees:
            self.trees[rel] = [n for n, _ in _walk(_parse(self.texts[rel]), skip_tests=True)]
        return self.trees[rel]

    def uses(self, name: str):
        """Non-test functions (None: module level) that name `name`; its definitions, imports and own body left out."""
        for rel, text in self.texts.items():
            if not re.search(rf"\b{re.escape(name)}\b", text):
                continue
            for n in self.nodes(rel):
                if n.type not in ("identifier", "field_identifier") or n.text.decode() != name or _in_use(n):
                    continue
                if n.parent.type in ("function_item", "function_signature_item"):
                    continue
                fn = _function(n)
                if not _called(n) and (n.type == "field_identifier" or (fn is not None and _binds(fn, name))):
                    continue  # a field or a local value that shares the function's name
                if fn is None or _name(fn) != name:
                    yield fn

    def external(self, fn, seen: frozenset = frozenset()) -> bool:
        """True when every way into `fn` starts at a public function that nothing here uses."""
        name = _name(fn)
        if name in seen:
            return True  # a cycle adds no way in
        users = list(self.uses(name))
        if not users:
            return _exported(fn)
        return all(u is not None and self.external(u, seen | {name}) for u in users)


def external_peers(texts: dict) -> set:
    """Files with a secp256k1 exchange whose other side is outside the repository. texts: {path: source}."""
    repo = _Repo(texts)
    out = set()
    for rel, text in repo.texts.items():
        if "secp256k1" not in text or not EXCHANGE.search(text):
            continue
        for n in repo.nodes(rel):
            if n.type != "call_expression" or not EXCHANGE.search(n.child_by_field_name("function").text.decode()):
                continue
            fn = _function(n)
            if fn is not None and repo.external(fn):
                out.add(rel)
                break
    return out


def annotate(findings: list, cache: dict) -> None:
    """Flag the Rust key-agreement findings of a scan: `external_peer` and `key_carrier`. cache: {path: (text, cls)}."""
    mine = [f for f in findings if f.get("language") == "Rust" and f.get("rule") == "ECDSA"
            and f.get("usage") == "key-agreement"]
    texts = {rel: v[0] for rel, v in cache.items() if rel.endswith(".rs")}
    computes = {rel for rel, t in texts.items() if "secp256k1" in t and EXCHANGE.search(t)}
    if not mine or not computes & {f["file"] for f in mine}:
        return
    external = external_peers(texts)
    for f in mine:
        flag = ("external_peer" if f["file"] in external else
                "key_carrier" if not _ANY_EXCHANGE.search(texts.get(f["file"], "ecdh")) else None)
        if flag:
            f["context_flags"] = sorted({*f.get("context_flags", ()), flag})
