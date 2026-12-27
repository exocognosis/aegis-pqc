"""Tree-sitter backend for patch-derived mutants: Go and Rust (remediation v1 spec §5).

Same contract as the Python `ast` backend in `mutants.py`: given a file's text and the
line numbers the patch added, return `(operator, line, mutated_text, description)` for
every operator site that touches an added line. Nothing here is a fixed string search:
sites are syntax nodes found in the added code.

Every mutation is built to stay well-typed, because a mutant that does not compile is
"killed" by the build, not by a test (the gate also refuses such mutants, see
`orchestrator._build_failed`). Hence `(true || CALL)` rather than `true`, `false && (COND)`
rather than `false`, and `x[:0]` rather than deleting `x`: Go rejects unused variables, and
keeping the original expression in the mutant keeps every variable used.

Operators (Go / Rust):
  strip-pqc-verify        a PQC verify call's result becomes success.
                          bool context:   `(true || CALL)`; Rust `.is_ok()`/`.is_err()` chains likewise.
                          Go error ctx:   `func() error { _ = CALL; return nil }()`.
                          Rust Result ctx (`?`, `.unwrap()`, `.map_err(..)`, ...):
                                          `CALL.or_else(|e| if true { Ok(Default::default()) } else { Err(e) })`.
                          A call is PQC when the callee text, or the declared type / initializer of
                          an identifier in its receiver (fields, params, locals, `use .. as` and
                          Go import aliases), or of its first argument for free/UFCS calls, names
                          ML-DSA/SLH-DSA/ML-KEM. The result type comes from context (`!`, `&&`, `if`,
                          `.is_ok()`, `?`, `!= nil`, Go multi-value returns, later uses of a bound name);
                          a site whose type cannot be inferred is skipped rather than risk a stillborn mutant.
  accept-all              an added function whose name contains "verify" returns success first:
                          `bool` -> true, `error` -> nil, `(bool, error)` -> true, nil,
                          Rust `Result<(), _>` -> Ok(()). Other result types are skipped.
  drop-pqc-from-combiner  a KEM operand of a combiner call (append, Write, update, Sum*, extend_from_slice,
                          concat, hkdf/kdf/derive/combine ...) is emptied: Go `x[:0]`, Rust `&(x)[..0]`.
  slice-off-by-one        a slice bound on a signature/ciphertext buffer, or a Rust `split_at(n)` point on
                          one, is shifted by +1.
  skip-length-check       `if COND { return/panic }` where COND tests a length, prefix or header becomes
                          `if false && (COND)`. Bare `err != nil` guards are excluded: disabling one is
                          usually an equivalent mutant (the error never happens on valid input).

  weaken-combiner         `A && B` where both sides are verify results becomes `A || B` (weak-link hybrid
                          verification).

Not covered (see spec §12): `const-rng` (Python only for now); `classical-fallback` (no backend implements it yet); Rust
`let PAT = EXPR else { return .. }` guards (pattern refutability, not a boolean we can force);
statement-level verify calls whose result is discarded (stripping them changes nothing);
verify calls inside macro arguments (`assert!`, `ensure!`, `matches!`), which tree-sitter keeps as
unparsed token trees.
"""
from __future__ import annotations

import re

from .mutants import BUFFER_NAME, KEM_OPERAND, PQC_NAME

VERIFY = re.compile(r"verify", re.IGNORECASE)
KEM_EXTRA = re.compile(r"ml_?s(s|ecret|hared)\b|\bpq[A-Z_]|\bpqSS", re.IGNORECASE)
KEM_SECRET = re.compile(r"(?:kem|ml|pq)\w*?_?(?:ss|secret|shared)\b", re.IGNORECASE)
COMBINER = re.compile(r"(^|[.:])(append|write|sum\w*|update|chain\w*|extend_from_slice|extend|concat|join|"
                      r"hkdf\w*|kdf\w*|extract|expand|derive\w*|combine\w*|new_with_prefix)$", re.IGNORECASE)
GUARD = re.compile(r"len\(|\.len\(\)|HasPrefix|HasSuffix|starts_with|ends_with|\bEqual\b|hdr|header|magic|"
                   r"prefix|version|size|SIZE|LEN|<|>")
ERR_ONLY = re.compile(r"^\s*!?\s*\(?\s*\w+\s*(!=|==)\s*nil\s*\)?\s*$|\.is_err\(\)\s*$|\.is_none\(\)\s*$")

_LANGS: dict = {}


def available() -> bool:
    try:
        _language("go"); _language("rust")
        return True
    except ImportError:
        return False


def _language(lang: str):
    if lang not in _LANGS:
        import tree_sitter as ts  # lazy: an install without the grammars yields zero mutants -> HOLD
        if lang == "go":
            import tree_sitter_go as grammar
        else:
            import tree_sitter_rust as grammar
        _LANGS[lang] = ts.Parser(ts.Language(grammar.language()))
    return _LANGS[lang]


def parse(lang: str, src: bytes):
    return _language(lang).parse(src)


def mutants(lang: str, text: str, lines: set[int]) -> list[tuple[str, int, str, str]]:
    """lang: 'go' or 'rust'. lines: 1-based added line numbers."""
    try:
        src = text.encode()
        tree = parse(lang, src)
    except ImportError:
        return []
    if tree.root_node.has_error:
        return []
    return _Gen(lang, src, tree, lines).run()


def _t(node) -> str:
    return node.text.decode(errors="replace") if node is not None else ""


def _walk(node):
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(reversed(n.children))


class _Gen:
    def __init__(self, lang, src: bytes, tree, lines):
        self.lang, self.src, self.tree, self.lines = lang, src, tree, lines
        self.out: list[tuple[str, int, str, str]] = []
        self.aliases: dict[str, str] = {}
        self.globals: dict[str, str] = {}
        self._collect_aliases()
        self._collect_defs(tree.root_node, self.globals, top=True)
        self._local_cache: dict[int, dict[str, str]] = {}

    # ------------------------------------------------------------------ plumbing
    def touches(self, node) -> bool:
        return any(r + 1 in self.lines for r in range(node.start_point[0], node.end_point[0] + 1))

    def add(self, op: str, node, start: int, end: int, new: str, desc: str):
        mutated = self.src[:start] + new.encode() + self.src[end:]
        if mutated == self.src or parse(self.lang, mutated).root_node.has_error:
            return
        self.out.append((op, node.start_point[0] + 1, mutated.decode(), desc))

    def replace(self, op, node, new, desc):
        self.add(op, node, node.start_byte, node.end_byte, new, desc)

    # ------------------------------------------------------------------ name -> type text
    def _collect_aliases(self):
        for n in _walk(self.tree.root_node):
            if self.lang == "go" and n.type == "import_spec":
                path = _t(n.child_by_field_name("path")).strip('"`')
                name = n.child_by_field_name("name")
                self.aliases[_t(name) if name is not None else path.rsplit("/", 1)[-1]] = path
            elif self.lang == "rust" and n.type == "use_as_clause":
                alias, path = n.child_by_field_name("alias"), n.child_by_field_name("path")
                prefix = _use_prefix(n)
                self.aliases[_t(alias)] = f"{prefix}::{_t(path)}" if prefix else _t(path)

    def _collect_defs(self, root, table: dict, top: bool):
        fn_types = ("function_declaration", "method_declaration", "func_literal", "function_item", "closure_expression")
        stack = [root]
        while stack:
            n = stack.pop()
            if top and n is not root and n.type in fn_types:
                continue  # locals are collected per function (_locals)
            self._def(n, table)
            stack.extend(n.children)
        return table

    def _def(self, n, table):
        f = n.child_by_field_name
        if n.type in ("field_declaration", "parameter_declaration", "var_spec", "const_spec"):
            typ = _t(f("type")) + " " + _t(f("value"))
            for c in n.children_by_field_name("name"):
                table[_t(c)] = typ
        elif n.type in ("short_var_declaration", "assignment_statement"):
            left, right = f("left"), f("right")
            ls = [c for c in left.named_children] if left is not None else []
            rs = [c for c in right.named_children] if right is not None else []
            for i, c in enumerate(ls):
                table.setdefault(_t(c), _t(rs[i] if i < len(rs) else (rs[0] if rs else None)))
        elif n.type in ("parameter", "let_declaration", "static_item", "const_item"):
            pat = f("pattern") or f("name")
            typ = _t(f("type")) + " " + _t(f("value"))
            for c in _walk(pat) if pat is not None else ():
                if c.type == "identifier":
                    table[_t(c)] = typ
        elif n.type == "field_declaration_list":
            pass

    def _locals(self, node) -> dict:
        fn = node
        while fn is not None and fn.type not in ("function_declaration", "method_declaration", "function_item"):
            fn = fn.parent
        if fn is None:
            return {}
        if fn.id not in self._local_cache:
            table: dict = {}
            for n in _walk(fn):
                self._def(n, table)
            self._local_cache[fn.id] = table
        return self._local_cache[fn.id]

    def _expand(self, text: str) -> str:
        return text + " " + " ".join(self.aliases.get(w, "") for w in re.findall(r"[A-Za-z_]\w*", text))

    def resolved(self, node) -> str:
        """Callee/receiver text plus the declared type or initializer of every identifier in it."""
        local = self._locals(node)
        parts = [_t(node)]
        for c in _walk(node):
            if c.type in ("identifier", "field_identifier", "package_identifier", "type_identifier"):
                name = _t(c)
                parts.append(self._expand(local.get(name, "") + " " + self.globals.get(name, "")))
                parts.append(self.aliases.get(name, ""))
        return " ".join(parts)

    def is_pqc(self, node) -> bool:
        return bool(PQC_NAME.search(self.resolved(node)))

    # ------------------------------------------------------------------ driver
    def run(self):
        for n in _walk(self.tree.root_node):
            if n.type == "call_expression" and self.touches(n):
                self.strip_verify(n)
                self.combiner(n)
                if self.lang == "rust":
                    self.split_at(n)
            elif n.type in ("function_declaration", "method_declaration", "function_item") and self.touches(n):
                self.accept_all(n)
            elif n.type in ("slice_expression", "index_expression") and self.touches(n):
                self.slice(n)
            elif n.type in ("if_statement", "if_expression") and self.touches(n):
                self.skip_guard(n)
            elif n.type == "binary_expression" and self.touches(n):
                self.weaken_combiner(n)
        return self.out

    # ------------------------------------------------------------------ strip-pqc-verify
    def _callee_parts(self, call):
        fn = call.child_by_field_name("function")
        if fn is None:
            return None, "", None
        if fn.type == "generic_function":
            fn = fn.child_by_field_name("function") or fn
        if fn.type == "selector_expression":
            return fn, _t(fn.child_by_field_name("field")), fn.child_by_field_name("operand")
        if fn.type == "field_expression":
            return fn, _t(fn.child_by_field_name("field")), fn.child_by_field_name("value")
        if fn.type == "scoped_identifier":
            return fn, _t(fn.child_by_field_name("name")), fn.child_by_field_name("path")
        return fn, _t(fn), None

    def strip_verify(self, call):
        fn, name, recv = self._callee_parts(call)
        if fn is None or not VERIFY.search(name):
            return
        args = call.child_by_field_name("arguments")
        first = args.named_children[0] if args is not None and args.named_children else None
        if not (PQC_NAME.search(_t(fn)) or (recv is not None and self.is_pqc(recv))
                or (recv is None and PQC_NAME.search(self.resolved(fn)))
                # free/UFCS form: `Verifier::verify(&self.ml_pk, ..)`, `verify(mlPk, ..)`
                or (fn.type in ("identifier", "scoped_identifier") and first is not None and self.is_pqc(first))):
            return
        label = _t(fn)
        site, ctx = self._verify_context(call)
        if ctx == "bool":
            self.replace("strip-pqc-verify", site, f"(true || {_t(site)})", f"`{label}(...)` treated as verified")
        elif ctx == "not-ok":
            self.replace("strip-pqc-verify", site, f"(false && {_t(site)})", f"`{label}(...)` never reports failure")
        elif ctx == "go-error":
            self.replace("strip-pqc-verify", site, f"func() error {{ _ = {_t(site)}; return nil }}()",
                         f"`{label}(...)` error discarded")
        elif ctx == "rust-result":
            self.replace("strip-pqc-verify", site,
                         f"{_t(site)}.or_else(|e| if true {{ Ok(Default::default()) }} else {{ Err(e) }})",
                         f"`{label}(...)` error replaced with Ok")

    def _verify_context(self, call):
        p = call.parent
        if self.lang == "rust":
            # `CALL.is_ok()` / `.is_err()` -> operate on the boolean chain
            if p is not None and p.type == "field_expression" and p.parent is not None \
                    and p.parent.type == "call_expression":
                method = _t(p.child_by_field_name("field"))
                if method == "is_ok":
                    return p.parent, "bool"
                if method == "is_err":
                    return p.parent, "not-ok"
                return call, "rust-result"
            if p is not None and p.type == "try_expression":
                return call, "rust-result"
            if self._bool_position(call):
                return call, "bool"
            if p is not None and p.type == "let_declaration" and p.child_by_field_name("value") == call:
                pat = p.child_by_field_name("pattern")
                if pat is not None and pat.type == "identifier":
                    return call, self._usage(call, _t(pat))
            return call, None
        # Go
        if p is not None and p.type == "binary_expression" and _t(p.child_by_field_name("operator")) in ("!=", "==") \
                and "nil" in (_t(p.child_by_field_name("left")), _t(p.child_by_field_name("right"))):
            return call, "go-error"
        if p is not None and p.type == "expression_list" and p.parent is not None \
                and p.parent.type in ("short_var_declaration", "assignment_statement") \
                and len(p.named_children) == 1:
            left = p.parent.child_by_field_name("left")
            names = [_t(c) for c in left.named_children] if left is not None else []
            if len(names) == 1 and re.match(r"err", names[0], re.IGNORECASE):
                return call, "go-error"
            if len(names) == 1 and re.match(r"(ok|valid|good|verified)", names[0], re.IGNORECASE):
                return call, "bool"
            if len(names) == 1:
                return call, self._usage(call, names[0])
            return call, None
        if p is not None and p.type == "expression_list" and p.parent is not None \
                and p.parent.type == "return_statement" and len(p.named_children) > 1:
            # `return mldsa65.Verify(..), nil` in a `(bool, error)` function: type by position
            fn = self._enclosing_fn(p)
            types = self._go_result_types(fn) if fn is not None else []
            i = [c.id for c in p.named_children].index(call.id)
            kind = types[i] if i < len(types) else None
            return call, {"bool": "bool", "error": "go-error"}.get(kind)
        if self._bool_position(call):
            return call, "bool"
        return call, None

    @staticmethod
    def _enclosing_fn(node):
        while node is not None and node.type not in ("function_declaration", "method_declaration", "function_item",
                                                     "func_literal", "closure_expression"):
            node = node.parent
        return node

    def _go_result_types(self, fn) -> list[str]:
        res = fn.child_by_field_name("result")
        if res is None:
            return []
        if res.type != "parameter_list":
            return [_t(res)]
        out = []
        for d in res.named_children:
            typ = _t(d.child_by_field_name("type"))
            out += [typ] * max(1, len(d.children_by_field_name("name")))
        return out

    def _usage(self, call, name: str) -> str | None:
        """Type of a verify result bound to `name`, inferred from how the function uses it afterwards."""
        fn = self._enclosing_fn(call)
        if fn is None:
            return None
        for n in _walk(fn):
            if n.type != "identifier" or n.start_byte <= call.end_byte or _t(n) != name:
                continue
            p = n.parent
            if self.lang == "go" and p is not None and p.type == "binary_expression" \
                    and _t(p.child_by_field_name("operator")) in ("!=", "==") \
                    and "nil" in (_t(p.child_by_field_name("left")), _t(p.child_by_field_name("right"))):
                return "go-error"
            if self.lang == "rust" and p is not None and (p.type == "try_expression" or (
                    p.type == "field_expression" and p.child_by_field_name("value") == n)):
                return "rust-result"
            if self._bool_position(n):
                return "bool"
        return None

    def _bool_position(self, node) -> bool:
        p = node.parent
        while p is not None and p.type == "parenthesized_expression":
            node, p = p, p.parent
        if p is None:
            return False
        if p.type == "unary_expression" and _t(p).lstrip().startswith("!"):
            return True
        if p.type == "binary_expression" and _t(p.child_by_field_name("operator")) in ("&&", "||"):
            return True
        if p.type in ("if_statement", "if_expression") and p.child_by_field_name("condition") == node:
            return True
        # returned (Go `return X`, Rust tail expression / `return X`) from a bool function
        q = p
        if q.type == "expression_list":
            if len(q.named_children) != 1:
                return False
            q = q.parent
        if q.type in ("return_statement", "return_expression") or (q.type == "block" and q.parent is not None
                                                                    and q.named_children and q.named_children[-1] == node):
            fn = q
            while fn is not None and fn.type not in ("function_declaration", "method_declaration", "function_item",
                                                     "func_literal", "closure_expression"):
                fn = fn.parent
            return fn is not None and self._result_kind(fn) == "bool"
        return False

    # ------------------------------------------------------------------ accept-all
    def _result_kind(self, fn) -> str | None:
        res = fn.child_by_field_name("result" if self.lang == "go" else "return_type")
        t = re.sub(r"\s+", "", _t(res))
        if self.lang == "go":
            t = re.sub(r"\b\w+(?=bool|error)", "", t.replace("(", "").replace(")", ""))  # drop result names
            return {"bool": "bool", "error": "error", "bool,error": "bool,error"}.get(t)
        if t == "bool":
            return "bool"
        if re.fullmatch(r"(\w+::)*Result<\(\)(,.*)?>", t):
            return "result"
        return None

    def accept_all(self, fn):
        name = _t(fn.child_by_field_name("name"))
        body = fn.child_by_field_name("body")
        if not VERIFY.search(name) or body is None or not body.named_children:
            return
        stmt = {"bool": "return true", "error": "return nil", "bool,error": "return true, nil",
                "result": "return Ok(())"}.get(self._result_kind(fn) or "")
        if stmt is None:
            return
        brace = body.start_byte + 1
        self.add("accept-all", fn, brace, brace, f" {stmt}; /* MUTANT accept-all */",
                 f"`{name}` returns success unconditionally")

    # ------------------------------------------------------------------ drop-pqc-from-combiner
    def _unjudgeable(self, call, operand, seg: str) -> bool:
        """No behaviour changes when a constant label is dropped (both sides drop it), or an ML-KEM key or ciphertext that
        is hashed next to the ML-KEM secret: the secret already depends on it."""
        if operand.type in ("string_literal", "raw_string_literal"):
            return True
        if KEM_SECRET.search(seg):
            return False
        fn = self._enclosing_fn(call)
        for n in _walk(fn) if fn is not None else ():
            if n.type == "call_expression" and n.child_by_field_name("arguments") is not None:
                callee = self._callee_parts(n)[0]
                if callee is not None and COMBINER.search(_t(callee)) and KEM_SECRET.search(_t(n.child_by_field_name("arguments"))):
                    return True
        return False

    def combiner(self, call):
        fn, name, _ = self._callee_parts(call)
        args = call.child_by_field_name("arguments")
        if fn is None or args is None or not COMBINER.search(_t(fn)):
            return
        for a in args.named_children:
            inner = a.named_children[0] if a.type == "variadic_argument" and a.named_children else a
            seg = _t(inner)
            if not (KEM_OPERAND.search(seg) or KEM_EXTRA.search(seg)):
                continue
            if self.lang == "rust" and self._unjudgeable(call, inner, seg):
                continue
            new = f"{seg}[:0]" if self.lang == "go" else f"&({seg})[..0]"
            self.replace("drop-pqc-from-combiner", inner, new, f"drop `{seg}` from `{_t(call)[:60]}`")

    # ------------------------------------------------------------------ slice-off-by-one
    def slice(self, n):
        if self.lang == "go":
            if n.type != "slice_expression" or not BUFFER_NAME.search(_t(n.child_by_field_name("operand"))):
                return
            for field in ("start", "end"):
                b = n.child_by_field_name(field)
                if b is not None:
                    self.replace("slice-off-by-one", b, f"({_t(b)}) + 1",
                                 f"shift {field} bound of `{_t(n)[:60]}` by one")
            return
        if n.type != "index_expression" or len(n.named_children) != 2:
            return
        base, rng = n.named_children
        if rng.type != "range_expression" or not BUFFER_NAME.search(_t(base)):
            return
        op = next((c for c in rng.children if not c.is_named), None)
        for b in rng.named_children:
            which = "lower" if op is None or b.end_byte <= op.start_byte else "upper"
            self.replace("slice-off-by-one", b, f"({_t(b)}) + 1", f"shift {which} bound of `{_t(n)[:60]}` by one")

    def split_at(self, call):
        fn, name, recv = self._callee_parts(call)
        args = call.child_by_field_name("arguments")
        if name not in ("split_at", "split_at_checked") or recv is None or args is None \
                or len(args.named_children) != 1 or not BUFFER_NAME.search(_t(recv)):
            return
        (b,) = args.named_children
        self.replace("slice-off-by-one", b, f"({_t(b)}) + 1", f"shift split point of `{_t(call)[:60]}` by one")

    # ------------------------------------------------------------------ skip-length-check
    def weaken_combiner(self, n):
        op = n.child_by_field_name("operator")
        left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
        if op is None or _t(op) != "&&" or not (VERIFY.search(_t(left)) and VERIFY.search(_t(right))):
            return
        self.add("weaken-combiner", n, op.start_byte, op.end_byte, "||",
                 f"`{_t(n)[:60]}`: `&&` becomes `||`")

    def skip_guard(self, n):
        cond = n.child_by_field_name("condition")
        body = n.child_by_field_name("consequence")
        if cond is None or body is None or cond.type in ("let_condition", "let_chain"):
            return
        stmts = body.named_children
        if self.lang == "go" and stmts and stmts[0].type == "statement_list":
            stmts = stmts[0].named_children
        if not stmts or not self._exits(stmts[0]):
            return
        c = _t(cond)
        if not GUARD.search(c) or ERR_ONLY.search(c):
            return
        self.replace("skip-length-check", cond, f"false && ({c})", f"guard `if {c[:60]}` never fires")

    def _exits(self, s) -> bool:
        if s.type == "expression_statement" and s.named_children:
            s = s.named_children[0]
        if s.type in ("return_statement", "return_expression"):
            return True
        if s.type == "call_expression" and _t(s.child_by_field_name("function")) == "panic":
            return True
        if s.type == "macro_invocation" and _t(s.child_by_field_name("macro")) in ("panic", "bail", "unreachable"):
            return True
        return False


def _use_prefix(node) -> str:
    """For `use a::b::{X as Y}`, the `a::b` part of the enclosing scoped use list."""
    parts = []
    p = node.parent
    while p is not None and p.type != "use_declaration":
        if p.type == "scoped_use_list":
            parts.append(_t(p.child_by_field_name("path")))
        p = p.parent
    return "::".join(reversed([x for x in parts if x]))
