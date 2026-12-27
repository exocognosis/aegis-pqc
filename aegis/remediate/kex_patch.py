"""What a patch to a Rust secp256k1 key exchange must keep and must add, checked before its tests run.

- Unit tests in Rust live in the source files the patch edits: every existing test and assertion must survive.
  An assertion may change in one way: a call or struct in it gains an ML-KEM argument.
- The new key must come from both secrets, with no secp256k1-only path left in use.
- Code that hashes or signs an ephemeral EC key must cover an ML-KEM value too, or an attacker could strip or swap it.
- Code in use must pass real ML-KEM values to it, not an empty or unrelated one.

These go by names (`eph`, `kem`), which the task text prescribes. The mutation gate then drops each ML-KEM value
from the hash, and the new tests must notice."""
from __future__ import annotations

import os
import re
from collections import Counter

from ..rust_kex import EXCHANGE, _TEST_ATTR, _Repo, _function, _name, _parse, _walk
from ..rules import SKIP_DIRS

_ASSERT = re.compile(r"^(?:debug_|prop_)?assert\w*$|^(?:panic|unreachable)$")
_KEM = re.compile(r"kem", re.I)
_KEM_SECRET = re.compile(r"kem\w*(?:ss|secret|shared)", re.I)
_EPH = re.compile(r"\b\w*eph(?:emeral)?(?:_\w+)?\b", re.I)
_ABSORB = re.compile(r"(?:^|[.:])(?:update|chain\w*|extend\w*|concat|input|digest\w*|hash\w*|sign\w*|kdf\w*|hkdf\w*|"
                     r"extract|expand|derive\w*|combine\w*|new)$", re.I)


_TOKEN = re.compile(r'''//[^\n]*|/\*.*?\*/|b?r(#*)".*?"\1|b?"(?:\\.|[^"\\])*"|b?'(?:\\.|[^'\\])'|\w+|[^\w\s]''', re.S)
_CLOSE = {"(": ")", "[": "]", "{": "}"}
# A plain value: a path or field, borrowed, cloned or converted, or a struct field holding one.
_PLAIN = re.compile(r"(?:\w+:)?&?(?:mut )?\w+(?:(?:\.|::)\w+(?:\(\))?)*")


def _squash(text: str) -> str:
    return re.sub(r",(?=[)\]}])", "", re.sub(r"\s+", "", text))


def _groups(text: str) -> list:
    """Tokens of `text`; a bracketed part is (bracket, [its comma-separated elements, each such a list])."""
    top: list = []
    stack = [("", [top])]
    for m in _TOKEN.finditer(text):
        t = m.group(0)
        if t.startswith(("//", "/*")):
            continue
        if t in _CLOSE:
            stack.append((t, [[]]))
        elif len(stack) > 1 and t == _CLOSE[stack[-1][0]]:
            bracket, elements = stack.pop()
            stack[-1][1][-1].append((bracket, elements if elements[-1] else elements[:-1]))
        elif t == "," and len(stack) > 1:
            stack[-1][1].append([])
        else:
            stack[-1][1][-1].append(t)
    return top


def _flat(element: list) -> str:
    return "".join(t if isinstance(t, str) else t[0] + ",".join(map(_flat, t[1])) + _CLOSE[t[0]] for t in element)


def _same(old: list, new: list) -> bool:
    """Equal, except that a call or struct literal may have gained ML-KEM values."""
    if len(old) != len(new):
        return False
    for i, (a, b) in enumerate(zip(old, new)):
        if isinstance(a, str) or isinstance(b, str):
            if a != b:
                return False
            continue
        if a[0] != b[0]:
            return False
        named = a[0] in "({" and i > 0 and isinstance(old[i - 1], str) and re.fullmatch(r"\w+", old[i - 1]) is not None
        left = list(a[1])
        for element in b[1]:
            if left and _same(left[0], element):
                left.pop(0)
            elif not (named and _KEM.search(flat := _flat(element)) and _PLAIN.fullmatch(flat)):
                return False
        if left:
            return False
    return True


def _missing(old: Counter, new: Counter) -> list:
    """Assertions of `old` that `new` no longer makes."""
    spare = list((new - old).elements())
    out = []
    for a in (old - new).elements():
        hit = next((b for b in spare if _same(_groups(a), _groups(b))), None)
        if hit is None:
            out.append(a)
        else:
            spare.remove(hit)
    return out


def inline_tests(text: str) -> dict:
    """{test function: (attributes that change what it proves, Counter of its assertions)} for one source file."""
    out: dict = {}
    for n, attrs in _walk(_parse(text), skip_tests=False):
        if n.type != "function_item" or not any(_TEST_ATTR.match(a) for a in attrs):
            continue
        marks = {_squash(a) for a in attrs if re.match(r"#\[\s*(?:ignore|should_panic|cfg)", a)}
        asserts = Counter(m.text.decode() for m, _ in _walk(n, skip_tests=False) if m.type == "macro_invocation"
                          and _ASSERT.match(m.child_by_field_name("macro").text.decode().rsplit("::", 1)[-1]))
        squashed: Counter = Counter()
        for a, k in asserts.items():
            squashed[_squash(a)] += k
        old = out.get(_name(n))
        out[_name(n)] = (marks | old[0], squashed + old[1]) if old else (marks, squashed)
    return out


def weakened_tests(before: str, after: str) -> list:
    """What an edit took away from the unit tests of one file: a test, an assertion, or its unconditional run."""
    if not re.search(r"#\[\s*(?:\w+::)*test\b", before):
        return []
    new, out = inline_tests(after), []
    for name, (marks, asserts) in inline_tests(before).items():
        if name not in new:
            out.append(f"test `{name}` was removed or renamed")
        elif new[name][0] != marks:
            out.append(f"test `{name}` changed its attributes: {', '.join(sorted(new[name][0] ^ marks))}")
        elif gone := _missing(asserts, new[name][1]):
            out.append(f"test `{name}` lost or changed: {'; '.join(sorted(gone))[:200]}")
    return out


# ------------------------------------------------------------------ the exchange after the patch

def _absorbed(node) -> str:
    """What a call feeds into a hash, KDF or signature, or ""."""
    if node.type != "call_expression":
        return ""
    fn = node.child_by_field_name("function").text.decode()
    if not _ABSORB.search(fn):
        return ""
    return node.child_by_field_name("arguments").text.decode() + (fn if fn.endswith("concat") else "")


class _Patched:
    def __init__(self, before: dict, after: dict):
        self.before, self.after = _Repo(before), _Repo(after)

    def superseded(self, fn) -> bool:
        """Code outside the tests used `fn` before the patch and no longer does."""
        name = _name(fn)
        return not any(True for _ in self.after.uses(name)) and any(True for _ in self.before.uses(name))

    def live(self, fn, seen: frozenset = frozenset()) -> bool:
        name = _name(fn)
        if name in seen or self.superseded(fn):
            return False
        users = list(self.after.uses(name))
        return not users or any(u is None or self.live(u, seen | {name}) for u in users)

    def covered(self, fn, seen: frozenset = frozenset()) -> bool:
        """`fn` handles the ML-KEM shared secret itself, or everything still in use that calls it does."""
        name = _name(fn)
        if name in seen or any(n.type in ("identifier", "field_identifier") and _KEM_SECRET.search(n.text.decode())
                               for n, _ in _walk(fn, skip_tests=True)):
            return True
        users = [u for u in self.after.uses(name) if u is None or self.live(u)]
        if not users:
            return not self.live(fn)
        return all(u is not None and self.covered(u, seen | {name}) for u in users)


# A value that carries nothing: an empty or constant array, vector or default.
_CONSTANT = re.compile(r"&?(?:mut)?(?:vec!)?\[(?:\w+(?:[;,]\w+)*,?)?\]|(?:\w+::)*(?:new|default)\(\)|b?\"[^\"]*\"")


def _parameters(fn) -> list:
    """Parameter names of a function, `self` left out."""
    out = []
    for q in fn.child_by_field_name("parameters").named_children:
        if q.type == "parameter":
            out.append(q.child_by_field_name("pattern").text.decode())
    return out


def _dropped(p: _Patched) -> list:
    """Code in use that names an ML-KEM value but puts something else in its place: the binding would still look complete
    where it is computed, and cover nothing."""
    defs: dict = {}
    for rel in p.after.texts:
        for n in p.after.nodes(rel):
            if n.type == "function_item":
                defs.setdefault(_name(n), []).append(_parameters(n))
    out = []

    def report(rel, fn, what):
        if fn is None or p.live(fn):
            out.append(f"{rel}: `{_name(fn) if fn is not None else 'module'}` {what}")

    for rel in p.after.texts:
        for n in p.after.nodes(rel):
            if n.type == "call_expression":
                callee = n.child_by_field_name("function")
                if callee.type == "generic_function":
                    callee = callee.child_by_field_name("function")
                name = re.split(r"::|\.", callee.text.decode())[-1].strip()
                args = [x.text.decode() for x in n.child_by_field_name("arguments").named_children if "comment" not in x.type]
                same = [d for d in defs.get(name, ()) if len(d) == len(args)]
                for i, arg in enumerate(args):
                    if same and all(_KEM.search(d[i]) for d in same) and not _KEM.search(arg):
                        report(rel, _function(n), f"passes `{_squash(arg)[:60]}` to `{name}` as `{same[0][i]}`; pass the ML-KEM "
                                                  "value of this exchange, under a name that says so")
            elif n.type in ("field_initializer", "let_declaration"):
                field = n.child_by_field_name("field" if n.type == "field_initializer" else "pattern")
                value = n.child_by_field_name("value")
                filled_later = any(x.type == "mutable_specifier" for x in n.children)
                if (field is not None and value is not None and not filled_later and _KEM.search(field.text.decode())
                        and not _KEM.search(value.text.decode())
                        and _CONSTANT.fullmatch(_squash(value.text.decode()))):
                    report(rel, _function(n), f"sets `{field.text.decode()}` to a constant; use the ML-KEM value of this exchange")
    return out


def shape_errors(before: dict, after: dict, files=()) -> list:
    """before / after: {path: source} of the workspace's Rust files. files: the item's files."""
    p, out, derives = _Patched(before, after), [], False
    for rel, text in p.after.texts.items():
        if not _KEM.search(text) and not _EPH.search(text) and rel not in files:
            continue
        eph, kem = {}, set()
        for n in p.after.nodes(rel):
            fn = _function(n)
            fed = _absorbed(n)
            derives = derives or bool(_KEM_SECRET.search(fed))
            if fn is not None and fed:
                if _KEM.search(fed):
                    kem.add(fn.id)
                elif _EPH.search(fed):
                    eph.setdefault(fn.id, fn)
            if (rel in files and fn is not None and n.type == "call_expression"
                    and EXCHANGE.search(n.child_by_field_name("function").text.decode())
                    and p.live(fn) and not p.covered(fn)):
                out.append(f"{rel}: `{_name(fn)}` still derives a key from secp256k1 alone")
        for i, fn in eph.items():
            if i not in kem and p.live(fn):
                out.append(f"{rel}: `{_name(fn)}` hashes or signs an ephemeral EC key without the ML-KEM key or ciphertext "
                           "that travels with it. Leave it as it is, add a function with its own label that covers both, "
                           "and call that one instead")
    if not derives:
        out.insert(0, "no hash or KDF call takes the ML-KEM shared secret; name it ml_kem_ss and derive the key from both "
                      "secrets")
    out += _dropped(p)
    return sorted(set(out), key=out.index)


def sources(root: str, directory: str = "") -> dict:
    out = {}
    for d, dirs, names in os.walk(os.path.join(root, directory)):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS and x not in ("target", "vendor") and not x.startswith("."))
        for n in sorted(names):
            path = os.path.join(d, n)
            if n.endswith(".rs") and not os.path.islink(path):
                with open(path, encoding="utf-8", errors="replace") as fh:
                    out[os.path.relpath(path, root).replace(os.sep, "/")] = fh.read()
    return out


def check(before_root: str, after_root: str, directory: str, paths, files) -> list:
    before, after = sources(before_root, directory), sources(after_root, directory)
    lost = [f"{p}: {m}" for p in paths if p in before for m in weakened_tests(before[p], after.get(p, ""))]
    return lost + shape_errors(before, after, files)
