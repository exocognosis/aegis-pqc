"""Layer 2 static check: taint analysis and structural-constraint checking of cryptographic outputs.

A migration can swap every crypto call site correctly and still break the code around it, because that code
treats a public key, ciphertext or signature as an ordinary value. This check runs before migration and gating.
It traces values that come from key generation, encapsulation and signing call sites. It reports each place
where one of them stops being an opaque input to `verify` / `decaps` / a KDF, and instead reaches:

- an **equality sink**: `==` / `!=` / `in`, `hmac.compare_digest`, `memcmp` (via ctypes), list `.index`/`.count`.
  ML-DSA signing is hedged (randomized) by default and ML-KEM encapsulation is always randomized, so equal inputs
  no longer give equal bytes. Code that relies on Ed25519 being deterministic (`sign(m) == stored`) breaks.
- a **map-key sink**: `d[x]`, `{x: ...}`, `{x}`, `.get/.setdefault/.pop/.add/.discard(x)`. This is the same
  equality assumption, used for dedupe, caches or identities.
- a **hash sink**: `hashlib.<algo>(x)`, `hashlib.new(name, x)`, `.update(x)` on a hash object, `hash(x)`, CRC
  and xxhash. Hashing a randomized artifact to derive an id, or hashing a public key that changes bytes and
  length on migration, changes every derived identity. A hash whose result only feeds a KDF (transcript binding
  into HKDF `info`) is a sanctioned opaque use, listed under `sanctioned`, not a finding; so is a hash that mixes the
  artifact with an operand named as a shared secret (a KEM/DH combiner such as X-Wing's SHA3-256(ss_kem || ss_dh ||
  ct || pk || label), which binds the transcript).
- a **size / structural sink**: a fixed-width `struct` field (`"64s"`), a slice write into a fixed buffer, a
  truncation (`sig[:64]`), `ctypes` fixed arrays, a `len(x)` pinned to a constant, an ORM column declared in the
  same module with a width, and, only when configured, transport caps (cookie, header, token, datagram). Each
  reports the size the hybrid artifact needs (FIPS 203/204 sizes from `size_budget.HYBRID_BYTES`, base64 for
  text sinks, 2x for hex) against the limit. A constraint the hybrid artifact fits goes to `constraints_ok`.

Sources: the pqcrypto flat API (`keygen` -> public_key, `encaps` -> ciphertext, `sign` -> signature) and object
API, liboqs-python (`generate_keypair`, `encap_secret`, `sign`), functions named `hybrid_*sign` / `*keygen` /
`*encap*`, and classical `cryptography` outputs (`.sign(...)`, `.public_bytes(...)`). Classical sources are
included on purpose: before migration that is the only code there is, and it is the code that breaks after the
swap. Each finding is labelled `origin: classical | pqc | hybrid`. Secret keys and shared secrets are not
sources: hashing a shared secret is how a KDF starts.

How it works (Python only): a flow-insensitive taint pass per function. Tuples are positional, so
`pk, sk = keygen()` taints only `pk`; unpacking a value whose positions are unknown taints nothing. Taint follows local names, `self.x` attributes across methods of a class,
concatenation, slicing, f-strings, `bytes()` / `.hex()` / base64 / `.decode()`, same-module helper return
values, and arguments into same-module function parameters, to a module-wide fixed point. Any other call
(`len`, `verify`, `decaps`, hashes, unknown functions) ends the taint.

Out of reach (not checked, never a finding from here): Go (`bytes.Equal`), Rust, C (`memcmp`), TypeScript and
Java, which are counted under `not_checked`; flows through other modules' functions, containers mutated in place,
`**kwargs`, globals written from functions; SQL DDL widths (see `aegis/size_budget.py`). A Python file that does
not parse is listed under `files_unparsed`. If it imports a crypto library, the result is not clean.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import re
import sys
from dataclasses import asdict, dataclass, field

from .size_budget import _ORM_BIN, _ORM_TEXT, HYBRID_BYTES, UDP_PAYLOAD_MTU, b64_len

SCHEMA = "aegis/taint-sinks/v1"
ARTIFACTS = ("signature", "ciphertext", "public_key")
RECOMMENDED_CAPS = {"cookie": 4096, "header": 8192, "token": 8192, "datagram": UDP_PAYLOAD_MTU}
SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules", "target", ".aegis", ".tox", "build", "dist"}
NOT_CHECKED_EXT = {".go": "go", ".rs": "rust", ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".hpp": "cpp",
                   ".ts": "typescript", ".js": "javascript", ".java": "java", ".kt": "kotlin", ".swift": "swift",
                   ".tsx": "typescript", ".mts": "typescript", ".cts": "typescript", ".jsx": "javascript",
                   ".mjs": "javascript", ".cjs": "javascript", ".cxx": "cpp", ".hh": "cpp", ".hxx": "cpp"}
_CRYPTO_IMPORT = re.compile(r"\b(pqcrypto|oqs|cryptography\.hazmat|hybrid)\b")
_KEMISH = re.compile(r"x25519|x448|ecdh|kem|kex|kyber|encap", re.I)
_PQCISH = re.compile(r"ml_?dsa|mldsa|dilithium|slh_?dsa|sphincs|falcon|ml_?kem|mlkem|kyber|oqs|pqcrypto", re.I)
_KDF = re.compile(r"^(hkdf\w*|\w*kdf\w*|derive\w*|concatkdf\w*|x963kdf|scrypt|pbkdf2\w*)$", re.I)
_HASH_FUNCS = {"sha1", "sha224", "sha256", "sha384", "sha512", "sha512_224", "sha512_256", "md5", "blake2b",
               "blake2s", "sha3_224", "sha3_256", "sha3_384", "sha3_512", "shake_128", "shake_256"}
# Operands named as a shared secret: a hash that mixes one with a public key or ciphertext is a KEM/DH combiner
# (X-Wing style: SHA3-256(ml_kem_ss || x25519_ss || eph_pk || recipient_pk || label)), i.e. transcript binding.
# Name-based (the combiner usually takes the secrets as parameters, so intra-function flow cannot see the KEM);
# salt/pepper/label/id-like names are excluded so `sha256(pk + secret_salt)` stays an identity finding.
_SECRETISH = re.compile(r"(secret|shared|^ss$|_ss$|^ss_|ikm)", re.I)
_NOT_SECRET = re.compile(r"(salt|pepper|label|nonce|kid|key_id|_id$|^id_)", re.I)
_HASH_MODULES = {"hashlib", "xxhash", "mmh3", "blake3", "zlib"}
_HASH_OTHER = {("zlib", "crc32"), ("zlib", "adler32"), ("binascii", "crc32")}
_EQ_FUNCS = {"compare_digest", "memcmp", "eq"}
_KEY_METHODS = {"get", "setdefault", "pop", "add", "discard"}
_SEQ_EQ_METHODS = {"index", "count"}
_SOCKISH = re.compile(r"sock|udp|socket|transport|conn|tx", re.I)
_HEADER_SETTERS = {"add_header", "putheader", "set_header", "append_header", "header"}
_STRUCT_TOKEN = re.compile(r"(\d*)([xcbB?hHiIlLqQnNefdspP])")


# --------------------------------------------------------------------------------------------- taint values
@dataclass(frozen=True, order=True)
class Tag:
    kind: str        # signature | ciphertext | public_key | pqc_obj (a pqc key/kem object, never a sink)
    family: str      # sign | kem
    origin: str      # classical | pqc | hybrid
    enc: str         # raw | base64 | hex
    line: int        # source call line


@dataclass(frozen=True)
class Tup:
    """Positional taint of a tuple-valued expression (keygen/encaps results, `return a, b`)."""
    items: tuple

    def flat(self) -> frozenset:
        out = frozenset()
        for i in self.items:
            out |= flat(i)
        return out


EMPTY: frozenset = frozenset()


def flat(v) -> frozenset:
    return v.flat() if isinstance(v, Tup) else (v or EMPTY)


def join(a, b):
    if not a:
        return b
    if not b:
        return a
    if isinstance(a, Tup) and isinstance(b, Tup) and len(a.items) == len(b.items):
        return Tup(tuple(join(x, y) for x, y in zip(a.items, b.items)))
    return flat(a) | flat(b)


def _reenc(v, enc: str) -> frozenset:
    return frozenset(Tag(t.kind, t.family, t.origin, enc, t.line) for t in flat(v))


def _artifact_tags(v) -> list[Tag]:
    return sorted(t for t in flat(v) if t.kind in ARTIFACTS)


def needed(tag: Tag, text: bool) -> int:
    rule = "ECDH_X25519" if tag.family == "kem" else "ED25519"
    n = HYBRID_BYTES[rule].get(tag.kind) or HYBRID_BYTES["ED25519"]["signature"]
    if tag.enc == "hex":
        return 2 * n
    if tag.enc == "base64" or text:
        return b64_len(n)
    return n


def origin_of(tags) -> str:
    origins = {t.origin for t in tags}
    if "hybrid" in origins or {"pqc", "classical"} <= origins:
        return "hybrid"
    return "pqc" if "pqc" in origins else "classical"


# --------------------------------------------------------------------------------------------- findings
@dataclass(frozen=True)
class Finding:
    file: str
    line: int
    function: str
    sink_kind: str          # equality | map_key | hash | size
    sink: str
    artifact: str
    origin: str
    source_lines: tuple
    message: str
    encoding: str = "raw"
    needed: int | None = None
    cap: int | None = None
    unit: str | None = None
    id: str = ""

    def with_id(self) -> "Finding":
        h = hashlib.sha256(f"{self.file}|{self.function}|{self.line}|{self.sink_kind}|{self.sink}|{self.artifact}"
                           .encode()).hexdigest()[:16]
        return Finding(**{**asdict(self), "id": f"TS-{h}"})


_WHY = {
    "equality": {"signature": "hedged ML-DSA signatures are not reproducible: byte equality on a signature breaks",
                 "ciphertext": "ML-KEM encapsulation is randomized: equal inputs never give equal ciphertexts",
                 "public_key": "a hybrid public key changes bytes and length: equality-derived identity changes"},
    "map_key": {"signature": "a randomized signature as a map/set key never matches again (dedupe/cache breaks)",
                "ciphertext": "a randomized ciphertext as a map/set key never matches again",
                "public_key": "a hybrid public key as a map key re-keys every identity on migration"},
    "hash": {"signature": "an id derived by hashing a randomized signature is not stable",
             "ciphertext": "an id derived by hashing a randomized ciphertext is not stable",
             "public_key": "a fingerprint of the raw public key changes on migration (key ids, pinning)"},
}


@dataclass
class FileResult:
    findings: list = field(default_factory=list)
    constraints_ok: list = field(default_factory=list)
    sanctioned: list = field(default_factory=list)
    sources: list = field(default_factory=list)


# --------------------------------------------------------------------------------------------- analysis
class _Fn:
    def __init__(self, q: str, node, cls: str | None, stmts=None):
        self.q, self.node, self.cls = q, node, cls
        self.stmts = stmts                      # module pseudo-function: top-level statements
        if node is not None:
            a = node.args
            self.params = [x.arg for x in a.posonlyargs + a.args + a.kwonlyargs]
        else:
            self.params = []

    def walk(self):
        if self.stmts is not None:
            for s in self.stmts:
                yield from ast.walk(s)
        else:
            yield from ast.walk(self.node)


class _Module:
    def __init__(self, tree: ast.Module, rel: str, src: str, caps: dict):
        self.rel, self.caps = rel, caps
        self.pqc_mods: dict[str, str] = {}             # alias -> family
        self.pqc_names: dict[str, tuple] = {}          # imported name -> (family, original name)
        self.oqs: set[str] = set()
        self.hash_mods: dict[str, str] = {}            # alias -> module
        self.hash_names: set[str] = set()              # bare imported hash ctors (sha256, blake2b)
        self.struct_mods: set[str] = set()
        self.struct_names: dict[str, str] = {}         # pack / pack_into imported bare
        self.int_consts: dict[str, int] = {}
        self.fns: dict[str, _Fn] = {}
        self.by_name: dict[str, str] = {}
        self.columns: dict[str, tuple] = {}            # ORM field -> (limit, unit)
        top = []
        for n in tree.body:
            self._imports(n)
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._add_fn(n.name, n, None)
            elif isinstance(n, ast.ClassDef):
                self._add_class(n, "")
            else:
                top.append(n)
                if isinstance(n, ast.Assign) and isinstance(n.value, ast.Constant) and type(n.value.value) is int:
                    for t in n.targets:
                        if isinstance(t, ast.Name):
                            self.int_consts.setdefault(t.id, n.value.value)
        for n in ast.walk(tree):
            if isinstance(n, (ast.Import, ast.ImportFrom)):
                self._imports(n)
        self.fns["<module>"] = _Fn("<module>", None, None, top)
        for line in src.splitlines():
            for rx, unit in ((_ORM_TEXT, "chars"), (_ORM_BIN, "bytes")):
                m = rx.match(line)
                if m:
                    self.columns.setdefault(m.group(1), (int(m.group(2)), unit))
        self.param_in: dict[str, dict[str, frozenset]] = {q: {} for q in self.fns}
        self.cls_attrs: dict[str, dict[str, frozenset]] = {}
        self.ret: dict[str, object] = {q: EMPTY for q in self.fns}

    # ---- collection
    def _add_fn(self, name, node, cls):
        q = f"{cls}.{name}" if cls else name
        self.fns[q] = _Fn(q, node, cls)
        self.by_name.setdefault(name, q)

    def _add_class(self, node: ast.ClassDef, prefix: str):
        cq = prefix + node.name
        for n in node.body:
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._add_fn(n.name, n, cq)
            elif isinstance(n, ast.ClassDef):
                self._add_class(n, cq + ".")
            elif isinstance(n, ast.Assign) and isinstance(n.value, ast.Constant) and type(n.value.value) is int:
                for t in n.targets:
                    if isinstance(t, ast.Name):
                        self.int_consts.setdefault(t.id, n.value.value)

    def _imports(self, n):
        if isinstance(n, ast.Import):
            for a in n.names:
                parts = a.name.split(".")
                alias = a.asname or parts[0]
                if len(parts) == 3 and parts[0] == "pqcrypto" and parts[1] in ("sign", "kem") and a.asname:
                    self.pqc_mods[alias] = parts[1]
                elif parts[0] == "oqs":
                    self.oqs.add(alias)
                elif parts[0] in _HASH_MODULES or parts[0] == "binascii":
                    self.hash_mods[alias] = parts[0]
                elif parts[0] == "struct":
                    self.struct_mods.add(alias)
        elif isinstance(n, ast.ImportFrom):
            mod = n.module or ""
            parts = mod.split(".")
            for a in n.names:
                alias = a.asname or a.name
                if parts[:1] == ["pqcrypto"] and len(parts) == 2 and parts[1] in ("sign", "kem"):
                    self.pqc_mods[alias] = parts[1]            # from pqcrypto.sign import ml_dsa_65
                elif parts[:1] == ["pqcrypto"] and len(parts) == 3 and parts[1] in ("sign", "kem"):
                    self.pqc_names[alias] = (parts[1], a.name)  # from pqcrypto.sign.ml_dsa_65 import sign
                elif parts[:1] == ["oqs"]:
                    self.oqs.add(alias)
                elif mod == "hashlib" and a.name in _HASH_FUNCS | {"new"}:
                    self.hash_names.add(alias)
                elif mod == "struct" and a.name in ("pack", "pack_into", "Struct"):
                    self.struct_names[alias] = a.name

    # ---- sources
    def _src(self, kind, family, origin, line) -> frozenset:
        return frozenset({Tag(kind, family, origin, "raw", line)})

    def _pqc_api(self, family: str, fn: str, line: int):
        if fn == "keygen":
            return Tup((self._src("public_key", family, "pqc", line), EMPTY))
        if fn == "encaps" and family == "kem":
            return Tup((self._src("ciphertext", "kem", "pqc", line), EMPTY))
        if fn == "sign" and family == "sign":
            return self._src("signature", "sign", "pqc", line)
        if fn in ("PublicKey", "SecretKey"):
            return self._src("pqc_obj", family, "pqc", line)
        return EMPTY

    def _is_pqc_ref(self, node) -> bool:
        for sub in ast.walk(node):
            name = sub.id if isinstance(sub, ast.Name) else sub.attr if isinstance(sub, ast.Attribute) else None
            if name and (name in self.pqc_mods or name in self.pqc_names or name in self.oqs or _PQCISH.search(name)):
                return True
        return False

    def source(self, call: ast.Call, env, cls) -> object:
        """Taint a call introduces by itself (its result), or EMPTY."""
        f, line = call.func, call.lineno
        if isinstance(f, ast.Name):
            if f.id in self.pqc_names:
                fam, orig = self.pqc_names[f.id]
                return self._pqc_api(fam, orig, line)
            name = f.id
        elif isinstance(f, ast.Attribute):
            name = f.attr
            recv = f.value
            if isinstance(recv, ast.Name) and recv.id in self.pqc_mods:
                return self._pqc_api(self.pqc_mods[recv.id], f.attr, line)
            if isinstance(recv, ast.Name) and recv.id in self.oqs and f.attr in ("Signature", "KeyEncapsulation"):
                return self._src("pqc_obj", "kem" if f.attr == "KeyEncapsulation" else "sign", "pqc", line)
            rt = flat(self.taint(recv, env, cls))
            objs = [t for t in rt if t.kind == "pqc_obj"]
            if objs:
                fam = objs[0].family
                if f.attr in ("generate_keypair", "keygen"):
                    return self._src("public_key", fam, "pqc", line)
                if f.attr in ("encaps", "encap_secret") and fam == "kem":
                    return Tup((self._src("ciphertext", "kem", "pqc", line), EMPTY))
                if f.attr == "sign" and fam == "sign":
                    return self._src("signature", "sign", "pqc", line)
                return EMPTY
            if f.attr == "sign" and not (isinstance(recv, ast.Name) and recv.id in ("self", "cls")
                                         and self._callee(call, cls)[0]):
                return self._src("signature", "sign", "pqc" if self._is_pqc_ref(recv) else "classical", line)
            if f.attr in ("public_bytes", "public_bytes_raw"):
                fam = "kem" if _KEMISH.search(ast.unparse(recv)) else "sign"
                return self._src("public_key", fam, "classical", line)
        else:
            return EMPTY
        low = name.lower()
        if "hybrid" in low:
            if low.endswith("sign"):
                return self._src("signature", "sign", "hybrid", line)
            if "keygen" in low or "generate_keypair" in low:
                fam = "kem" if _KEMISH.search(low) else "sign"
                return Tup((self._src("public_key", fam, "hybrid", line), EMPTY))
            if "encap" in low:
                return Tup((self._src("ciphertext", "kem", "hybrid", line), EMPTY))
        return EMPTY

    # ---- propagation
    def _callee(self, call: ast.Call, cls) -> tuple[str | None, int]:
        """(same-module qualname, positional offset for bound `self.` calls) or (None, 0)."""
        f = call.func
        if isinstance(f, ast.Name) and f.id in self.fns and f.id not in self.pqc_names:
            return f.id, 0                      # a top-level function of this module
        if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and f.value.id in ("self", "cls"):
            q = f"{cls}.{f.attr}" if cls and f"{cls}.{f.attr}" in self.fns else self.by_name.get(f.attr)
            return q, 1
        return None, 0

    def _call_taint(self, call: ast.Call, env, cls):
        s = self.source(call, env, cls)
        if s:
            return s
        q, _ = self._callee(call, cls)
        if q:
            return self.ret.get(q, EMPTY)
        f = call.func
        args = call.args
        if isinstance(f, ast.Name):
            if f.id in ("bytes", "bytearray", "memoryview", "str") and args:
                return flat(self.taint(args[0], env, cls))
            return EMPTY
        if isinstance(f, ast.Attribute):
            base = ast.unparse(f.value)
            if base in ("base64",) and f.attr.endswith("encode") and args:
                return _reenc(self.taint(args[0], env, cls), "hex" if "16" in f.attr else "base64")
            if base == "binascii" and args:
                if f.attr in ("hexlify", "b2a_hex"):
                    return _reenc(self.taint(args[0], env, cls), "hex")
                if f.attr == "b2a_base64":
                    return _reenc(self.taint(args[0], env, cls), "base64")
                return EMPTY
            if f.attr == "hex":
                return _reenc(self.taint(f.value, env, cls), "hex")
            if f.attr in ("decode", "encode", "tobytes", "strip", "rstrip", "lstrip", "format"):
                t = flat(self.taint(f.value, env, cls))
                if f.attr == "format":
                    for a in list(args) + [k.value for k in call.keywords]:
                        t |= flat(self.taint(a, env, cls))
                return t
            if f.attr == "join" and args:
                return flat(self.taint(args[0], env, cls))
        return EMPTY

    def taint(self, node, env, cls):
        if node is None:
            return EMPTY
        if isinstance(node, ast.Call):
            return self._call_taint(node, env, cls)
        if isinstance(node, (ast.Name, ast.Attribute)):
            key = _dotted(node)
            if key is None:
                return EMPTY
            v = env.get(key, EMPTY)
            if not v and cls and key.startswith("self."):
                v = self.cls_attrs.get(cls, {}).get(key, EMPTY)
            return v
        if isinstance(node, ast.Subscript):
            base = self.taint(node.value, env, cls)
            if isinstance(base, Tup):
                idx = node.slice
                if isinstance(idx, ast.Constant) and isinstance(idx.value, int) and -len(base.items) <= idx.value < len(base.items):
                    return base.items[idx.value]
            return flat(base)
        if isinstance(node, ast.Tuple):
            return Tup(tuple(self.taint(e, env, cls) for e in node.elts))
        if isinstance(node, ast.BinOp):
            return flat(self.taint(node.left, env, cls)) | flat(self.taint(node.right, env, cls))
        if isinstance(node, (ast.JoinedStr, ast.List, ast.BoolOp)):
            vals = node.values if isinstance(node, (ast.JoinedStr, ast.BoolOp)) else node.elts
            out = EMPTY
            for e in vals:
                out |= flat(self.taint(e, env, cls))
            return out
        if isinstance(node, ast.FormattedValue):
            return flat(self.taint(node.value, env, cls))
        if isinstance(node, ast.IfExp):
            return join(self.taint(node.body, env, cls), self.taint(node.orelse, env, cls))
        if isinstance(node, (ast.NamedExpr, ast.Await, ast.Starred)):
            return self.taint(node.value, env, cls)
        return EMPTY

    def _bind(self, env, tgt, val) -> bool:
        changed = False
        if isinstance(tgt, (ast.Tuple, ast.List)):
            if isinstance(val, Tup) and len(val.items) == len(tgt.elts):
                for e, v in zip(tgt.elts, val.items):
                    changed |= self._bind(env, e, v)
            # else: positions unknown (e.g. a wrapper's `.sign()` returning (fingerprint, sig)): bind nothing
            # rather than taint every element
            return changed
        if isinstance(tgt, ast.Starred):
            return self._bind(env, tgt.value, flat(val))
        key = _dotted(tgt)
        if key is None or not val:
            return False
        new = join(env.get(key, EMPTY), val)
        if new != env.get(key, EMPTY):
            env[key] = new
            changed = True
        return changed

    def env_of(self, fn: _Fn) -> dict:
        env: dict = dict(self.param_in.get(fn.q, {}))
        nodes = [n for n in fn.walk() if isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.NamedExpr,
                                                        ast.For, ast.AsyncFor, ast.withitem, ast.comprehension))]
        for _ in range(12):
            changed = False
            for n in nodes:
                if isinstance(n, ast.Assign):
                    v = self.taint(n.value, env, fn.cls)
                    for t in n.targets:
                        changed |= self._bind(env, t, v)
                elif isinstance(n, (ast.AnnAssign, ast.AugAssign)) and n.value is not None:
                    changed |= self._bind(env, n.target, self.taint(n.value, env, fn.cls))
                elif isinstance(n, ast.NamedExpr):
                    changed |= self._bind(env, n.target, self.taint(n.value, env, fn.cls))
                elif isinstance(n, (ast.For, ast.AsyncFor, ast.comprehension)):
                    changed |= self._bind(env, n.target, flat(self.taint(n.iter, env, fn.cls)))
                elif isinstance(n, ast.withitem) and n.optional_vars is not None:
                    changed |= self._bind(env, n.optional_vars, self.taint(n.context_expr, env, fn.cls))
            if not changed:
                break
        return env

    def solve(self) -> dict:
        """Module-wide fixed point over helper returns, parameters and `self.x` attributes."""
        envs: dict = {}
        for _ in range(12):
            changed = False
            for q, fn in self.fns.items():
                env = self.env_of(fn)
                envs[q] = env
                r = EMPTY
                if fn.node is not None:
                    for n in fn.walk():
                        if isinstance(n, (ast.Return, ast.Yield)) and n.value is not None:
                            r = join(r, self.taint(n.value, env, fn.cls))
                if r != self.ret[q]:
                    self.ret[q], changed = join(self.ret[q], r), True
                if fn.cls:
                    attrs = self.cls_attrs.setdefault(fn.cls, {})
                    for k, v in env.items():
                        if k.startswith("self.") and flat(v) - attrs.get(k, EMPTY):
                            attrs[k] = attrs.get(k, EMPTY) | flat(v)
                            changed = True
                for n in fn.walk():
                    if not isinstance(n, ast.Call):
                        continue
                    callee, off = self._callee(n, fn.cls)
                    if not callee or callee not in self.fns:
                        continue
                    params = self.fns[callee].params
                    pin = self.param_in.setdefault(callee, {})
                    pairs = [(params[i + off], a) for i, a in enumerate(n.args) if i + off < len(params)
                             and not isinstance(a, ast.Starred)]
                    pairs += [(k.arg, k.value) for k in n.keywords if k.arg in params]
                    for p, a in pairs:
                        t = flat(self.taint(a, env, fn.cls))
                        if t - pin.get(p, EMPTY):
                            pin[p] = pin.get(p, EMPTY) | t
                            changed = True
            if not changed:
                break
        return envs

    # ---- sinks
    def _kdf_bound(self, fn: _Fn) -> set:
        """ids of nodes whose value only feeds a KDF (HKDF info/salt, .derive)."""
        exprs, names = [], set()
        for n in fn.walk():
            if isinstance(n, ast.Call):
                nm = n.func.attr if isinstance(n.func, ast.Attribute) else n.func.id if isinstance(n.func, ast.Name) else ""
                if _KDF.match(nm):
                    exprs += list(n.args) + [k.value for k in n.keywords]
        assigns = [n for n in fn.walk() if isinstance(n, ast.Assign)]
        for _ in range(8):
            before = len(names)
            for e in exprs:
                names |= {x.id for x in ast.walk(e) if isinstance(x, ast.Name)}
            for a in assigns:
                if any(isinstance(t, ast.Name) and t.id in names for t in a.targets) and a.value not in exprs:
                    exprs.append(a.value)
            if len(names) == before:
                break
        return {id(x) for e in exprs for x in ast.walk(e)}

    def _int(self, node) -> int | None:
        if isinstance(node, ast.Constant) and type(node.value) is int:
            return node.value
        if isinstance(node, ast.Name):
            return self.int_consts.get(node.id)
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in ("self", "cls"):
            return self.int_consts.get(node.attr)
        return None

    def _is_hash_call(self, call: ast.Call) -> tuple[str, ast.expr | None] | None:
        f = call.func
        data = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg in ("data", "string")), None)
        if isinstance(f, ast.Name):
            if f.id == "hash":
                return "hash()", data
            if f.id in self.hash_names:
                if f.id == "new":
                    return "hashlib.new", call.args[1] if len(call.args) > 1 else None
                return f.id, data
            return None
        if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and f.value.id in self.hash_mods:
            mod = self.hash_mods[f.value.id]
            if mod == "hashlib" and f.attr == "new":
                return "hashlib.new", call.args[1] if len(call.args) > 1 else next(
                    (k.value for k in call.keywords if k.arg == "data"), None)
            if mod == "hashlib" and f.attr in _HASH_FUNCS or mod in ("xxhash", "mmh3", "blake3") or \
                    (mod, f.attr) in _HASH_OTHER:
                return f"{mod}.{f.attr}", data
        return None

    def _struct_fields(self, fmt: str) -> list[tuple[str, int]]:
        fmt = fmt.lstrip("@=<>!")
        out = []
        for count, code in _STRUCT_TOKEN.findall(fmt):
            n = int(count) if count else 1
            if code == "x":
                continue
            if code in "sp":
                out.append((code, n))
            else:
                out += [(code, 0)] * n
        return out

    def check(self, envs: dict, res: FileResult):
        for q, fn in self.fns.items():
            env, cls = envs.get(q, {}), fn.cls
            kdf = self._kdf_bound(fn)
            hashers, structs = set(), {}
            for n in fn.walk():
                if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call):
                    if self._is_hash_call(n.value):
                        hashers |= {_dotted(t) for t in n.targets if _dotted(t)}
                    f = n.value.func
                    is_struct = (isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and
                                 f.value.id in self.struct_mods and f.attr == "Struct") or \
                                (isinstance(f, ast.Name) and self.struct_names.get(f.id) == "Struct")
                    if is_struct and n.value.args and isinstance(n.value.args[0], ast.Constant) \
                            and isinstance(n.value.args[0].value, str):
                        for t in n.targets:
                            if _dotted(t):
                                structs[_dotted(t)] = n.value.args[0].value
            for scope in (self.fns["<module>"],) if q != "<module>" else ():
                for n in scope.walk():
                    if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call) and n.value.args and \
                            isinstance(n.value.args[0], ast.Constant) and isinstance(n.value.args[0].value, str):
                        f = n.value.func
                        if (isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and
                                f.value.id in self.struct_mods and f.attr == "Struct") or \
                                (isinstance(f, ast.Name) and self.struct_names.get(f.id) == "Struct"):
                            for t in n.targets:
                                if _dotted(t):
                                    structs.setdefault(_dotted(t), n.value.args[0].value)

            def T(node):
                return _artifact_tags(self.taint(node, env, cls))

            def emit(node, sink_kind, sink, tags, text=False, cap=None, ok_if_fits=True):
                tags = [t for t in tags if t.kind in ARTIFACTS]
                if not tags:
                    return
                top = max(tags, key=lambda t: (needed(t, text), t.kind))
                kind = top.kind
                f = dict(file=self.rel, line=node.lineno, function=q, sink_kind=sink_kind, sink=sink,
                         artifact=kind, origin=origin_of(tags), source_lines=tuple(sorted({t.line for t in tags})),
                         encoding=top.enc, message="")
                if sink_kind == "size":
                    need = needed(top, text)
                    unit = "chars" if text else "bytes"
                    f.update(needed=need, cap=cap, unit=unit)
                    fits = cap is not None and need <= cap and ok_if_fits
                    f["message"] = (f"{sink} holds {cap} {unit}; the hybrid {kind} needs {need}" if cap is not None
                                    else f"{sink} assumes a fixed {kind} size")
                    (res.constraints_ok if fits else res.findings).append(Finding(**f).with_id())
                else:
                    f["message"] = _WHY[sink_kind][kind]
                    res.findings.append(Finding(**f).with_id())

            for n in fn.walk():
                # -------- equality / membership
                if isinstance(n, ast.Compare):
                    left = n.left
                    for op, right in zip(n.ops, n.comparators):
                        lt, rt = T(left), T(right)
                        none_cmp = any(isinstance(x, ast.Constant) and x.value in (None, True, False)
                                       for x in (left, right))
                        if isinstance(op, (ast.Eq, ast.NotEq, ast.Is, ast.IsNot)) and (lt or rt) and not none_cmp:
                            emit(n, "equality", {ast.Eq: "==", ast.NotEq: "!=", ast.Is: "is",
                                                 ast.IsNot: "is not"}[type(op)], lt + rt)
                        elif isinstance(op, (ast.In, ast.NotIn)) and lt:
                            emit(n, "map_key", "in", lt)
                        # len(x) <op> N
                        for a, b in ((left, right), (right, left)):
                            if isinstance(a, ast.Call) and isinstance(a.func, ast.Name) and a.func.id == "len" \
                                    and a.args and (N := self._int(b)) is not None:
                                tags = T(a.args[0])
                                if not tags:
                                    continue
                                exact = isinstance(op, (ast.Eq, ast.NotEq))
                                top = max(tags, key=lambda t: needed(t, False))
                                emit(n, "size", "len() == N" if exact else "len() bound", tags, cap=N,
                                     ok_if_fits=(needed(top, False) == N) if exact else True)
                        left = right
                elif isinstance(n, ast.Call):
                    f = n.func
                    fname = f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else ""
                    recv_tainted = isinstance(f, ast.Attribute) and T(f.value)
                    if fname in _EQ_FUNCS and (fname != "eq" or ast.unparse(f).startswith("operator")):
                        tags = [t for a in n.args for t in T(a)]
                        emit(n, "equality", fname, tags)
                    elif fname in _KEY_METHODS and n.args and not recv_tainted:
                        emit(n, "map_key", f".{fname}()", T(n.args[0]))
                    elif fname in _SEQ_EQ_METHODS and n.args and not recv_tainted:
                        emit(n, "equality", f".{fname}()", T(n.args[0]))
                    h = self._is_hash_call(n)
                    if h and h[1] is not None:
                        tags = T(h[1])
                        if tags and id(n) in kdf:
                            res.sanctioned.append({"file": self.rel, "line": n.lineno, "function": q,
                                                   "use": "kdf_transcript", "sink": h[0],
                                                   "artifact": tags[0].kind})
                        elif tags and _mixes_secret(h[1]):
                            res.sanctioned.append({"file": self.rel, "line": n.lineno, "function": q,
                                                   "use": "kem_combiner", "sink": h[0],
                                                   "artifact": tags[0].kind})
                        else:
                            emit(n, "hash", h[0], tags)
                    if fname == "update" and n.args and isinstance(f, ast.Attribute) and \
                            (_dotted(f.value) in hashers or (isinstance(f.value, ast.Call) and
                                                             self._is_hash_call(f.value))):
                        tags = T(n.args[0])
                        if tags and id(n) in kdf:
                            res.sanctioned.append({"file": self.rel, "line": n.lineno, "function": q,
                                                   "use": "kdf_transcript", "sink": ".update()",
                                                   "artifact": tags[0].kind})
                        else:
                            emit(n, "hash", ".update()", tags)
                    # struct
                    fmt, values = None, []
                    if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and \
                            f.value.id in self.struct_mods and f.attr in ("pack", "pack_into") and n.args:
                        fmt, values = n.args[0], n.args[1:] if f.attr == "pack" else n.args[3:]
                    elif isinstance(f, ast.Name) and self.struct_names.get(f.id) in ("pack", "pack_into") and n.args:
                        fmt, values = n.args[0], n.args[1:] if self.struct_names[f.id] == "pack" else n.args[3:]
                    elif isinstance(f, ast.Attribute) and f.attr in ("pack", "pack_into") and \
                            _dotted(f.value) in structs:
                        fmt = ast.Constant(structs[_dotted(f.value)])
                        values = n.args if f.attr == "pack" else n.args[2:]
                    if isinstance(fmt, ast.Constant) and isinstance(fmt.value, str):
                        for (code, width), v in zip(self._struct_fields(fmt.value), values):
                            if code in "sp" and isinstance(v, ast.expr):
                                emit(n, "size", f"struct '{width}{code}'", T(v), cap=width)
                    # ctypes fixed arrays / memmove
                    if fname == "from_buffer_copy" and isinstance(f, ast.Attribute) and isinstance(f.value, ast.BinOp) \
                            and (N := self._int(f.value.right)) is not None and n.args:
                        emit(n, "size", f"ctypes array[{N}]", T(n.args[0]), cap=N)
                    if fname == "memmove" and len(n.args) == 3 and (N := self._int(n.args[2])) is not None:
                        emit(n, "size", "memmove(n)", T(n.args[1]), cap=N)
                    # ORM column widths declared in this module
                    for k in n.keywords:
                        if k.arg in self.columns:
                            lim, unit = self.columns[k.arg]
                            emit(n, "size", f"column {k.arg}", T(k.value), text=unit == "chars", cap=lim)
                    # transport caps (opt-in)
                    caps = self.caps
                    if "cookie" in caps and fname == "set_cookie":
                        v = n.args[1] if len(n.args) > 1 else next((k.value for k in n.keywords if k.arg == "value"), None)
                        if v is not None:
                            emit(n, "size", "cookie", T(v), text=True, cap=caps["cookie"])
                    if "header" in caps:
                        if fname in _HEADER_SETTERS and len(n.args) > 1:
                            emit(n, "size", "header", T(n.args[1]), text=True, cap=caps["header"])
                        for k in n.keywords:
                            if k.arg == "headers" and isinstance(k.value, ast.Dict):
                                for v in k.value.values:
                                    emit(n, "size", "header", T(v), text=True, cap=caps["header"])
                    if "token" in caps and fname == "encode" and isinstance(f, ast.Attribute) and \
                            ast.unparse(f.value) in ("jwt", "jws") and n.args:
                        p = n.args[0]
                        vals = p.values if isinstance(p, ast.Dict) else [p]
                        emit(n, "size", "token", [t for v in vals for t in T(v)], text=True, cap=caps["token"])
                    if "datagram" in caps and fname in ("sendto", "send", "sendall") and isinstance(f, ast.Attribute) \
                            and _SOCKISH.search(ast.unparse(f.value)) and n.args:
                        emit(n, "size", f"datagram .{fname}()", T(n.args[0]), cap=caps["datagram"])
                # -------- map keys
                if isinstance(n, ast.Subscript) and not isinstance(n.slice, ast.Slice):
                    if not T(n.value):
                        emit(n, "map_key", "[key]", T(n.slice))
                elif isinstance(n, ast.Subscript) and isinstance(n.slice, ast.Slice) and isinstance(n.ctx, ast.Load):
                    up = self._int(n.slice.upper) if n.slice.upper is not None else None
                    if up is not None and up >= 0:
                        emit(n, "size", f"truncation [:{up}]", T(n.value), cap=up - (self._int(n.slice.lower) or 0))
                if isinstance(n, ast.Dict):
                    for k in n.keys:
                        if k is not None:
                            emit(k, "map_key", "{key: ...}", T(k))
                if isinstance(n, ast.Set):
                    for e in n.elts:
                        emit(e, "map_key", "{element}", T(e))
                # -------- writes: slice into fixed buffer, header store, ORM attribute
                if isinstance(n, ast.Assign):
                    vt = T(n.value)
                    for tgt in n.targets:
                        if isinstance(tgt, ast.Subscript) and isinstance(tgt.slice, ast.Slice):
                            lo = self._int(tgt.slice.lower) if tgt.slice.lower is not None else 0
                            up = self._int(tgt.slice.upper) if tgt.slice.upper is not None else None
                            if lo is not None and up is not None:
                                emit(n, "size", f"buffer[{lo}:{up}]", vt, cap=up - lo)
                        elif isinstance(tgt, ast.Subscript) and "header" in self.caps and \
                                "header" in (ast.unparse(tgt.value).lower()):
                            emit(n, "size", "header", vt, text=True, cap=self.caps["header"])
                        elif isinstance(tgt, ast.Attribute) and tgt.attr in self.columns:
                            lim, unit = self.columns[tgt.attr]
                            emit(n, "size", f"column {tgt.attr}", vt, text=unit == "chars", cap=lim)
            # sources (counted once, in the final env)
            for n in fn.walk():
                if isinstance(n, ast.Call):
                    s = _artifact_tags(self.source(n, env, cls))
                    for t in s:
                        res.sources.append({"file": self.rel, "line": n.lineno, "function": q, "artifact": t.kind,
                                            "origin": t.origin})


def _dotted(node) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else None
    return None


# --------------------------------------------------------------------------------------------- public API
def _mixes_secret(expr) -> bool:
    """The hashed data also carries an operand named as a shared secret (a combiner, not a fingerprint)."""
    names = {x.id for x in ast.walk(expr) if isinstance(x, ast.Name)} | \
            {x.attr for x in ast.walk(expr) if isinstance(x, ast.Attribute)}
    return any(_SECRETISH.search(nm) and not _NOT_SECRET.search(nm) and "public" not in nm.lower() for nm in names)


def scan_source(src: str, rel: str = "<src>", caps: dict | None = None) -> FileResult:
    """Analyze one Python source text. Raises SyntaxError when it does not parse."""
    tree = ast.parse(src)
    m = _Module(tree, rel, src, dict(caps or {}))
    envs = m.solve()
    res = FileResult()
    m.check(envs, res)
    key = lambda f: (f.file, f.line, f.sink_kind, f.sink, f.artifact, f.function)  # noqa: E731
    res.findings = sorted(set(res.findings), key=key)
    res.constraints_ok = sorted(set(res.constraints_ok), key=key)
    res.sanctioned = sorted({json.dumps(s, sort_keys=True) for s in res.sanctioned})
    res.sanctioned = [json.loads(s) for s in res.sanctioned]
    res.sources = [json.loads(s) for s in sorted({json.dumps(s, sort_keys=True) for s in res.sources})]
    return res


def scan(root: str, caps: dict | None = None) -> dict:
    """Layer 2 report for every Python file under `root` (deterministic)."""
    findings, ok, sanctioned, sources, unparsed = [], [], [], [], []
    not_checked: dict[str, int] = {}
    files = 0
    for d, dirs, names in os.walk(root):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS and not x.startswith("."))
        for fname in sorted(names):
            path = os.path.join(d, fname)
            rel = os.path.relpath(path, root)
            ext = os.path.splitext(fname)[1]
            if ext in NOT_CHECKED_EXT:
                lang = NOT_CHECKED_EXT[ext]
                not_checked[lang] = not_checked.get(lang, 0) + 1
                continue
            if ext != ".py" or (os.path.exists(path) and not os.path.isfile(path)):  # a named pipe would block
                continue
            try:
                with open(path, encoding="utf-8-sig") as fh:  # a UTF-8 BOM is valid Python source
                    src = fh.read()
            except (OSError, UnicodeDecodeError) as e:
                unparsed.append({"file": rel, "error": type(e).__name__, "crypto_import": False})
                continue
            files += 1
            try:
                r = scan_source(src, rel, caps)
            except SyntaxError as e:
                unparsed.append({"file": rel, "error": f"SyntaxError line {e.lineno}",
                                 "crypto_import": bool(_CRYPTO_IMPORT.search(src))})
                continue
            findings += r.findings
            ok += r.constraints_ok
            sanctioned += r.sanctioned
            sources += r.sources
    blocking_unparsed = [u for u in unparsed if u["crypto_import"]]
    return {
        "schema": SCHEMA,
        "checked": True,
        "taint_sinks_clean": not findings and not blocking_unparsed,
        "files_scanned": files,
        "files_with_sources": len({s["file"] for s in sources}),
        "sources_found": len(sources),
        "files_unparsed": unparsed,
        "not_checked": dict(sorted(not_checked.items())),
        "caps": dict(sorted((caps or {}).items())),
        "counts": {k: sum(1 for f in findings if f.sink_kind == k) for k in ("equality", "map_key", "hash", "size")},
        "findings": [asdict(f) for f in findings],
        "constraints_ok": [asdict(f) for f in ok],
        "sanctioned": sanctioned,
    }


def to_json(report: dict) -> str:
    return json.dumps(report, sort_keys=True, indent=2) + "\n"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m aegis.taint_sinks", description=__doc__.splitlines()[0])
    p.add_argument("root")
    p.add_argument("--caps", default=None,
                   help="transport caps: 'recommended' or JSON, e.g. '{\"cookie\": 4096, \"datagram\": 1472}'")
    p.add_argument("--out", default=None, help="write the JSON report here (default: stdout)")
    a = p.parse_args(argv)
    caps = RECOMMENDED_CAPS if a.caps == "recommended" else json.loads(a.caps) if a.caps else None
    text = to_json(scan(a.root, caps))
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)
    return 0 if json.loads(text)["taint_sinks_clean"] else 1


if __name__ == "__main__":
    sys.exit(main())
