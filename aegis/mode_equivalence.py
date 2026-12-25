"""Layer 1: cryptographic mode equivalence. Policy rules and gate hooks for swaps that are not 1:1.

A migration can be correct at every call site and still change behaviour, when the replacement primitive
has different *mode* semantics from the one it replaces. Layer 2 (`aegis/taint_sinks.py`) finds where
crypto outputs are used as values. This layer decides what each use means for the migration, and it
HOLDs instead of assuming the swap is equivalent.

Rule 1: signing-mode equivalence (FIPS 204).
  ML-DSA signs in hedged mode by default: fresh randomness on every call, so signing one message twice
  gives two different signatures. FIPS 204 also defines a deterministic variant (rnd = 0^32). Ed25519,
  RSA PKCS#1 v1.5 and ECDSA with `deterministic_signing=True` are deterministic today, so code can hash,
  cache, key or byte-compare their signatures and it works. Under hedged ML-DSA it silently stops working.
  A signature that reaches such a sink (Layer 2 sink kinds `equality`, `map_key`, `hash`) needs an
  explicit decision, one of:
    - consumer_refactor (always available): key, hash or compare the canonical signed payload (message
      bytes plus a signer key id), never the signature bytes. Invalidate signature-keyed state at cutover:
      stored classical signatures never equal new hybrid ones, and during an accept-both rollout two
      signers produce different artifacts for the same payload.
    - deterministic_mode: only with a backend verified to expose deterministic ML-DSA, and only with a
      recorded trade-off note. Deterministic signing gives up the fault-injection and side-channel
      resistance that the hedged randomness provides. pqcrypto 1.0.0 (pinned) has no such mode:
      `ml_dsa_*.sign(sk, msg, context, hash_algorithm)` takes no rnd, and repeated signatures differ
      (tested). On the pinned stack the only resolution is consumer_refactor.
  Ciphertext sinks are the same problem for ML-KEM, which has no deterministic encapsulation at all: the
  only resolution is consumer_refactor. Public-key sinks concern key identity, not mode; they stay in
  the Layer 2 report.

Rule 2: non-isomorphic key exchange.
  Ephemeral-static Diffie-Hellman (ECIES, HPKE base mode, the generated `kex_template.py`) maps 1:1 onto
  a KEM: encapsulate to the recipient's static public key. These shapes do not, and HOLD for
  architectural review instead of a drop-in swap:
    - static-static (EC)DH: a persisted private key exchanged with a stored or configured peer public
      key. The shared secret is the same in every session and authenticates both parties implicitly.
      ML-KEM has no static-static form: every secret needs a fresh encapsulation, and authentication
      must move to signatures or a KEM-authenticated pattern.
    - multi-DH authenticated key agreement (3DH, X3DH, Noise IK/XX/KK-style handshakes): one function
      mixes a DH on a static local key with a DH on an ephemeral key. The static DH provides
      authentication, which a KEM ciphertext does not provide.
    - Noise protocol names (`Noise_<pattern>_...`) whose pattern carries a static DH token
      (es/se/ss): every pattern except NN.
  An ephemeral exchange whose DH output reaches no KDF/hash that also binds public material gets an
  advisory: a hybrid ML-KEM combiner must bind the ciphertext and public keys (transcript binding).

Gate hooks (`aegis/remediate/orchestrator.py`):
  - Key exchange: before any model call, on the pristine tree, for key-agreement work items. Verdict
    `HOLD - key exchange shape: ...` (kind architecture, action stop: no patch fixes a protocol shape).
  - Signing mode: after a patch, on the item's patched Python files. Verdict `HOLD - signing mode: ...`
    (kind patch, action retry: the model can do the consumer refactor).
  - Plan: `planner.plan(inventory, mode_equivalence=evaluate(root))` attaches the decisions to the
    matching steps (`aegis scan --mode-equivalence`). Without it the plan is byte-identical.

Decisions file (optional, `.aegis/mode-equivalence.json`, fails closed like suppressions):
    {"version": 1, "decisions": [{"path": "svc/*.py", "function": "Book.issue", "resolution":
     "deterministic_mode", "backend": "<verified backend>", "tradeoff_note": "...", "author": "...",
     "expires": "2027-06-30"}]}
  Only deterministic_mode needs recording (consumer_refactor shows up as a clean re-scan). It is accepted
  only for a backend in VERIFIED_DETERMINISTIC_BACKENDS (empty: none is verified on the pinned stack).

Out of reach: Go, Rust, C and TypeScript for rules 1 and 2. Noise names are matched in every text file.
DH on keys passed in as parameters is treated as unknown, never static; a `self.` key is classified
from its class's own assignments (static only when every one is a load or configured value). Flows across modules follow
Layer 2's limits.
"""
from __future__ import annotations

import ast
import datetime
import fnmatch
import json
import os
import re
from dataclasses import asdict, dataclass

from . import taint_sinks
from .rules import LANGUAGES

SCHEMA = "aegis/mode-equivalence/v1"
DECISIONS_FILE = os.path.join(".aegis", "mode-equivalence.json")
PINNED_BACKEND = "pqcrypto==1.0.0"
# Backends verified (by a test that signs twice and compares) to expose deterministic ML-DSA (rnd = 0^32).
# Add an entry only together with that test. pqcrypto 1.0.0 has no such mode.
VERIFIED_DETERMINISTIC_BACKENDS: dict[str, str] = {}
KEX_RULES = ("ECDH_X25519", "DSA_DH")
SIGN_RULES = ("ED25519", "ECDSA", "RSA_KEYGEN", "JWT_CLASSICAL", "X509", "DSA_DH")
MODE_SINKS = ("equality", "map_key", "hash")
SKIP_DIRS = taint_sinks.SKIP_DIRS
_NOISE = re.compile(r"Noise_([A-Z0-9]+?)((?:psk\d|hfs|fallback)(?:\+(?:psk\d|hfs|fallback))*)?_[A-Za-z0-9+]+_")
# Noise names are matched in every file the scanner reads as code, plus a few it does not.
_TEXT_EXT = (*LANGUAGES, ".kt", ".swift", ".toml", ".yaml", ".yml", ".json")
_PRIV_LOAD = re.compile(r"(^|\.)(from_private_bytes|load_pem_private_key|load_der_private_key|"
                        r"load_ssh_private_key|derive_private_key|private_key_from_bytes)$")
_PUB_LOAD = re.compile(r"(^|\.)(load_pem_public_key|load_der_public_key|load_ssh_public_key)$")
_GENERATE = re.compile(r"(^|\.)(generate|generate_private_key)$")
_PUBLICISH = re.compile(r"pub|transcript|public_bytes|peer|hello|ephemeral|eph|bundle|_pk\b|^pk\b", re.I)

_TRADEOFF = ("deterministic ML-DSA (rnd = 0^32) gives up the fault-injection and side-channel resistance that "
             "the hedged randomness provides")
_REFACTOR = ("key, hash or compare the canonical signed payload (message bytes + signer key id), never the "
             "signature bytes; invalidate signature-keyed state at cutover (stored classical signatures never "
             "equal hybrid ones, and accept-both signers produce different artifacts)")


# ------------------------------------------------------------------------------------------ data
@dataclass(frozen=True)
class SigningDecision:
    file: str
    line: int
    function: str
    artifact: str            # signature | ciphertext
    sink_kind: str           # equality | map_key | hash
    sink: str
    origin: str              # classical | pqc | hybrid (from Layer 2)
    source_mode: str         # deterministic | randomized | hedged | unknown
    effect: str              # relies_on_determinism | never_matches | already_randomized
    status: str              # requires_decision | resolved
    resolution: str | None   # consumer_refactor (required) | deterministic_mode (accepted)
    options: tuple
    finding_id: str
    note: str

    def describe(self) -> str:
        return f"{self.file}:{self.line} {self.function}() {self.artifact} -> {self.sink} ({self.effect})"


@dataclass(frozen=True)
class KexHold:
    file: str
    line: int
    function: str
    pattern: str             # static_static | multi_dh | noise_static
    detail: str

    def describe(self) -> str:
        return f"{self.file}:{self.line} {self.function} {self.pattern}: {self.detail}"


@dataclass(frozen=True)
class Advisory:
    file: str
    line: int
    function: str
    kind: str
    detail: str


# ------------------------------------------------------------------------------------------ decisions file
class DecisionsError(ValueError):
    pass


def load_decisions(root: str, path: str | None = None, today: datetime.date | None = None) -> dict:
    """{"entries": [...], "rejected": [...]}. A missing file is an empty policy; a malformed one raises."""
    p = path or os.path.join(root, DECISIONS_FILE)
    if not os.path.exists(p):
        return {"entries": [], "rejected": [], "source": None}
    with open(p, encoding="utf-8") as fh:
        doc = json.load(fh)
    return validate_decisions(doc, today, source=os.path.relpath(p, root) if path is None else p)


def validate_decisions(doc: dict, today: datetime.date | None = None, source: str | None = None) -> dict:
    today = today or datetime.date.today()
    if not isinstance(doc, dict) or doc.get("version") != 1 or not isinstance(doc.get("decisions"), list):
        raise DecisionsError('mode-equivalence decisions: need {"version": 1, "decisions": [...]}')
    allowed = {"path", "function", "resolution", "backend", "tradeoff_note", "author", "expires"}
    entries, rejected = [], []
    for i, e in enumerate(doc["decisions"]):
        if not isinstance(e, dict) or set(e) - allowed:
            raise DecisionsError(f"decision {i}: unknown keys {sorted(set(e) - allowed) if isinstance(e, dict) else e}")
        for k in ("path", "resolution", "author", "expires"):
            if not e.get(k):
                raise DecisionsError(f"decision {i}: missing {k}")
        if e["resolution"] != "deterministic_mode":
            raise DecisionsError(f"decision {i}: resolution must be deterministic_mode "
                                 "(consumer_refactor needs no record: it shows as a clean re-scan)")
        try:
            exp = datetime.date.fromisoformat(e["expires"])
        except ValueError as exc:
            raise DecisionsError(f"decision {i}: bad expires date") from exc
        why = None
        if exp < today:
            why = f"expired {e['expires']}"
        elif not (e.get("tradeoff_note") or "").strip():
            why = "deterministic_mode needs a tradeoff_note (fault-injection / side-channel exposure)"
        elif e.get("backend") not in VERIFIED_DETERMINISTIC_BACKENDS:
            why = (f"backend {e.get('backend')!r} is not verified to expose deterministic ML-DSA "
                   f"({PINNED_BACKEND} has no rnd parameter)")
        (rejected if why else entries).append({**e, **({"rejected": why} if why else {})})
    return {"entries": entries, "rejected": rejected, "source": source}


def _decision_for(decisions: dict, file: str, function: str) -> dict | None:
    for e in decisions.get("entries", ()):
        if fnmatch.fnmatch(file, e["path"]) and e.get("function", "*") in ("*", function):
            return e
    return None


# ------------------------------------------------------------------------------------------ rule 1
def _source_mode(src_lines: list[str], line: int, origin: str, text: str) -> str:
    if origin in ("pqc", "hybrid"):
        return "hedged"
    code = src_lines[line - 1] if 0 < line <= len(src_lines) else ""
    if "ECDSA(" in code:
        return "deterministic" if "deterministic_signing=True" in code else "randomized"
    if "PSS(" in code:
        return "randomized"
    if "PKCS1v15(" in code:
        return "deterministic"
    if re.search(r"ed25519|ed448", text, re.I):
        return "deterministic"
    return "unknown"


_EFFECT = {"deterministic": "relies_on_determinism", "hedged": "never_matches",
           "randomized": "already_randomized", "unknown": "relies_on_determinism"}


def signing_decisions(src: str, rel: str, decisions: dict | None = None) -> list[SigningDecision]:
    """Rule 1 for one Python file (SyntaxError propagates)."""
    res = taint_sinks.scan_source(src, rel)
    lines = src.splitlines()
    out = []
    for f in res.findings:
        if f.sink_kind not in MODE_SINKS or f.artifact not in ("signature", "ciphertext"):
            continue
        if f.artifact == "ciphertext":
            mode, effect = "randomized", "never_matches"
            options = ("consumer_refactor",)
            note = "ML-KEM encapsulation is always randomized; no mode makes ciphertexts comparable: " + _REFACTOR
        else:
            modes = {_source_mode(lines, ln, f.origin, src) for ln in f.source_lines}
            mode = "hedged" if "hedged" in modes else "deterministic" if "deterministic" in modes else sorted(modes)[0]
            effect = _EFFECT[mode]
            options = ("consumer_refactor", "deterministic_mode")
            avail = sorted(VERIFIED_DETERMINISTIC_BACKENDS) or [f"none ({PINNED_BACKEND} is hedged only)"]
            note = f"consumer_refactor: {_REFACTOR}. deterministic_mode: backends {', '.join(avail)}; {_TRADEOFF}"
        dec = _decision_for(decisions or {}, rel, f.function) if f.artifact == "signature" else None
        status, resolution = ("resolved", "deterministic_mode") if dec else ("requires_decision", None)
        if dec:
            note = f"deterministic_mode accepted ({dec['backend']}, {dec['author']}): {dec['tradeoff_note']}"
        out.append(SigningDecision(rel, f.line, f.function, f.artifact, f.sink_kind, f.sink, f.origin, mode,
                                   effect, status, resolution, options, f.id, note))
    return out


# ------------------------------------------------------------------------------------------ rule 2
def _callname(call: ast.Call) -> str:
    f = call.func
    if isinstance(f, ast.Attribute):
        base = _callname_expr(f.value)
        return f"{base}.{f.attr}" if base else f.attr
    return f.id if isinstance(f, ast.Name) else ""


def _callname_expr(node) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        b = _callname_expr(node.value)
        return f"{b}.{node.attr}" if b else node.attr
    if isinstance(node, ast.Call):
        return _callname(node)
    return ""


class _KexFile:
    """Classifies private-key and public-key expressions as static / ephemeral / unknown per scope."""

    def __init__(self, tree: ast.Module, rel: str):
        self.rel = rel
        self.module_static_priv: set[str] = set()
        self.module_static_pub: set[str] = set()
        self.module_consts: set[str] = set()
        self.attrs: dict[str, str] = {}                  # self.<attr> -> kind, for the class being checked
        for n in tree.body:
            if isinstance(n, ast.Assign):
                for t in n.targets:
                    if isinstance(t, ast.Name):
                        if isinstance(n.value, ast.Constant):
                            self.module_consts.add(t.id)
                        elif isinstance(n.value, ast.Call):
                            nm = _callname(n.value)
                            if _PRIV_LOAD.search(nm) or _GENERATE.search(nm):
                                self.module_static_priv.add(t.id)   # module-level key: lives for the process
                            elif _PUB_LOAD.search(nm) or nm.endswith("from_public_bytes"):
                                self.module_static_pub.add(t.id)
                            else:
                                self.module_consts.add(t.id)        # module-level bytes are configuration

    def class_attrs(self, cls: ast.ClassDef) -> dict[str, str]:
        """self.<attr> -> eph | static_priv | static_pub | msg from every `self.x = ...` in the class. Static only
        when every assignment is static; any ephemeral or message-derived assignment makes it per-session."""
        self.attrs = {}
        seen: dict[str, set] = {}
        for m in cls.body:
            if not isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            kinds = self._locals(m)
            for n in ast.walk(m):
                if not isinstance(n, ast.Assign):
                    continue
                for t in n.targets:
                    if isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id == "self":
                        k = self.priv_kind(n.value, kinds) if isinstance(n.value, (ast.Call, ast.Name)) else None
                        k = k or self.pub_kind(n.value, kinds)
                        seen.setdefault(t.attr, set()).add(k)
        out = {}
        for a, ks in seen.items():
            if ks & {"eph", "msg", "eph_pub"}:
                out[a] = "eph" if "eph" in ks else "msg"
            elif ks == {"static_priv"} or ks == {"static_pub"}:
                out[a] = ks.pop()
        self.attrs = out
        return out

    def scopes(self, tree):
        for n in tree.body:
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                yield n.name, n, None
            elif isinstance(n, ast.ClassDef):
                for m in n.body:
                    if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        yield f"{n.name}.{m.name}", m, n

    def _locals(self, fn) -> dict[str, str]:
        """name -> 'eph' | 'static_priv' | 'static_pub' | 'msg' for assignments in this function."""
        kinds: dict[str, str] = {}
        for _ in range(3):
            for n in ast.walk(fn):
                if not (isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)):
                    continue
                name, v = n.targets[0].id, n.value
                k = self.priv_kind(v, kinds) if isinstance(v, ast.Call) else None
                if k in ("eph", "static_priv"):
                    kinds[name] = k
                    continue
                pk = self.pub_kind(v, kinds)
                if pk:
                    kinds[name] = pk
        return kinds

    def priv_kind(self, node, kinds) -> str | None:
        if isinstance(node, ast.Name):
            if kinds.get(node.id) in ("eph", "static_priv"):
                return kinds[node.id]
            return "static_priv" if node.id in self.module_static_priv else None
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in ("self", "cls"):
            k = self.attrs.get(node.attr)   # classified from the class's own assignments; unknown is never static
            return k if k in ("eph", "static_priv") else None
        if isinstance(node, ast.Call):
            nm = _callname(node)
            if _GENERATE.search(nm):
                return "eph"
            if _PRIV_LOAD.search(nm):
                return "static_priv"
        return None

    def pub_kind(self, node, kinds) -> str | None:
        """static_pub (configured/stored/derived from a static private key), msg (from bytes of unknown or
        message origin), or None."""
        if isinstance(node, ast.Name):
            if kinds.get(node.id) in ("static_pub", "msg"):
                return kinds[node.id]
            if node.id in self.module_static_pub:
                return "static_pub"
            return None
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in ("self", "cls"):
            k = self.attrs.get(node.attr)
            return k if k in ("static_pub", "msg", "eph_pub") else None
        if isinstance(node, ast.Call):
            nm = _callname(node)
            if _PUB_LOAD.search(nm):
                return "static_pub"
            if nm.endswith("public_key") and isinstance(node.func, ast.Attribute):
                return "static_pub" if self.priv_kind(node.func.value, kinds) == "static_priv" else "eph_pub"
            if nm.endswith("from_public_bytes") and node.args:
                a = node.args[0]
                if (isinstance(a, ast.Name) and a.id in self.module_consts) or \
                        (isinstance(a, ast.Attribute) and isinstance(a.value, ast.Name) and a.value.id in ("self", "cls")) or \
                        (isinstance(a, ast.Call) and _callname(a).endswith(("read", "read_bytes", "fromhex", "b64decode"))
                         and not isinstance(a.func, ast.Name)):
                    return "static_pub"
                return "msg"
        return None

    def exchanges(self, fn, kinds):
        """[(call, receiver kind, peer kind)] for `.exchange(...)` calls (X25519/X448/ECDH/DH)."""
        out = []
        for n in ast.walk(fn):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "exchange" and n.args:
                peer = n.args[-1]           # ec: exchange(ec.ECDH(), peer); x25519/dh: exchange(peer)
                out.append((n, self.priv_kind(n.func.value, kinds), self.pub_kind(peer, kinds)))
        return out


def kex_holds_source(src: str, rel: str) -> tuple[list[KexHold], list[Advisory]]:
    """Rule 2 for one file: AST rules for Python, Noise-name rule for any text."""
    holds, adv = [], []
    for m in _NOISE.finditer(src):
        if m.group(1) != "NN":
            line = src.count("\n", 0, m.start()) + 1
            holds.append(KexHold(rel, line, "<module>", "noise_static",
                                 f"{m.group(0)}... uses static DH tokens (es/se/ss): a Noise pattern with static keys "
                                 "has no 1:1 ML-KEM form; it needs a KEM-based pattern (e.g. PQNoise) and a new "
                                 "handshake shape"))
    if not rel.endswith(".py"):
        return holds, adv
    tree = ast.parse(src)
    kf = _KexFile(tree, rel)
    attrs = {}
    for q, fn, cls in kf.scopes(tree):
        if cls is not None and cls.name not in attrs:
            attrs[cls.name] = kf.class_attrs(cls)
        kf.attrs = attrs.get(cls.name, {}) if cls is not None else {}
        kinds = kf._locals(fn)
        ex = kf.exchanges(fn, kinds)
        for call, rk, pk in ex:
            if rk == "static_priv" and pk == "static_pub":
                holds.append(KexHold(rel, call.lineno, q, "static_static",
                                     "a persisted private key is exchanged with a stored/configured peer public key: "
                                     "the shared secret repeats every session and authenticates both sides "
                                     "implicitly; ML-KEM has no static-static form (fresh encapsulation per "
                                     "secret, authentication must move to signatures or a KEM-auth pattern)"))
        rks = {rk for _, rk, _ in ex}
        if len(ex) >= 2 and "static_priv" in rks and "eph" in rks:
            holds.append(KexHold(rel, ex[0][0].lineno, q, "multi_dh",
                                 f"{len(ex)} DH operations mix a static local key with an ephemeral one (3DH/X3DH/"
                                 "Noise-style): the static DH supplies authentication, which a KEM ciphertext "
                                 "does not; a drop-in ML-KEM swap would silently drop it"))
        # advisory: DH output that reaches no KDF/hash binding public material
        shared = {t.id for n in ast.walk(fn) if isinstance(n, ast.Assign)
                  for t in n.targets if isinstance(t, ast.Name)
                  if isinstance(n.value, ast.Call) and isinstance(n.value.func, ast.Attribute)
                  and n.value.func.attr == "exchange"}
        if shared and not _bound(fn, shared):
            adv.append(Advisory(rel, ex[0][0].lineno if ex else fn.lineno, q, "transcript_binding",
                                "the DH output reaches no KDF/hash that also binds public material; a hybrid "
                                "ML-KEM combiner must bind the ciphertext and both public keys"))
    return sorted(set(holds), key=lambda h: (h.line, h.pattern)), sorted(set(adv), key=lambda a: a.line)


def _bound(fn, shared: set[str]) -> bool:
    calls = [n for n in ast.walk(fn) if isinstance(n, ast.Call)]
    for c in calls:
        nm = _callname(c).split(".")[-1]
        if not (taint_sinks._KDF.match(nm) or nm in taint_sinks._HASH_FUNCS):
            continue
        region = c
        # HKDF(..., info=transcript).derive(shared): look at the whole chain
        if isinstance(c.func, ast.Attribute) and isinstance(c.func.value, ast.Call):
            region = c
        names = {x.id for x in ast.walk(region) if isinstance(x, ast.Name)} | \
                {x.attr for x in ast.walk(region) if isinstance(x, ast.Attribute)}
        if names & shared and any(_PUBLICISH.search(n) for n in names - shared):
            return True
    # a same-function helper call that takes the shared secret and public material, e.g. _derive(shared, transcript)
    for c in calls:
        args = [a for a in c.args] + [k.value for k in c.keywords]
        an = {x.id for a in args for x in ast.walk(a) if isinstance(x, ast.Name)}
        if an & shared and any(_PUBLICISH.search(n) for n in an - shared):
            return True
    return False


# ------------------------------------------------------------------------------------------ public API
def _files(root: str, directory: str = "", only: list[str] | None = None):
    if only is not None:
        for rel in sorted(only):
            yield rel
        return
    base = os.path.join(root, directory) if directory else root
    for d, dirs, names in os.walk(base):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS and not x.startswith("."))
        for n in sorted(names):
            if n.endswith(_TEXT_EXT):
                yield os.path.relpath(os.path.join(d, n), root)


def _read(path: str) -> str | None:
    if os.path.exists(path) and not os.path.isfile(path):  # a named pipe would block
        return None
    try:
        with open(path, encoding="utf-8-sig") as fh:  # a UTF-8 BOM is valid Python source
            return fh.read()
    except (OSError, UnicodeDecodeError):
        return None


def key_exchange_check(root: str, directory: str = "", files: list[str] | None = None):
    holds, adv = [], []
    for rel in _files(root, directory, files):
        if files is None and is_test_file(rel):
            continue
        src = _read(os.path.join(root, rel))
        if src is None:
            continue
        try:
            h, a = kex_holds_source(src, rel)
        except SyntaxError:
            continue
        holds += h
        adv += a
    return holds, adv


def is_test_file(rel: str) -> bool:
    """Tests may compare signatures on purpose (asserting determinism, or a known-answer vector): not consumers."""
    parts = rel.replace(os.sep, "/").split("/")
    base = parts[-1]
    return (any(p in ("tests", "test", "acceptance") for p in parts[:-1]) or base.startswith("test_")
            or base.endswith("_test.py") or "reference_tests" in base or base == "conftest.py")


def signing_check(root: str, files: list[str] | None = None, decisions: dict | None = None,
                  directory: str = "") -> list[SigningDecision]:
    """Rule 1 over Python files. A walk skips test files; an explicit `files` list is taken as given."""
    out = []
    for rel in _files(root, directory, files):
        if not rel.endswith(".py") or (files is None and is_test_file(rel)):
            continue
        src = _read(os.path.join(root, rel))
        if src is None:
            continue
        try:
            out += signing_decisions(src, rel, decisions)
        except SyntaxError:
            continue
    return out


def evaluate(root: str, decisions: dict | None = None, directory: str = "") -> dict:
    """Layer 1 report for a tree (deterministic)."""
    decisions = decisions if decisions is not None else load_decisions(root)
    signing = signing_check(root, None, decisions, directory)
    holds, adv = key_exchange_check(root, directory)
    open_sig = [s for s in signing if s.status == "requires_decision"]
    reasons = []
    if open_sig:
        reasons.append(signing_hold_reason(open_sig))
    if holds:
        reasons.append(kex_hold_reason(holds))
    return {
        "schema": SCHEMA,
        "checked": True,
        "verdict": "HOLD" if reasons else "SHIP",
        "hold_reasons": reasons,
        "backends": {PINNED_BACKEND: {"deterministic_ml_dsa": PINNED_BACKEND in VERIFIED_DETERMINISTIC_BACKENDS},
                     **{b: {"deterministic_ml_dsa": True, "verified_by": v}
                        for b, v in sorted(VERIFIED_DETERMINISTIC_BACKENDS.items())}},
        "signing": [asdict(s) for s in signing],
        "key_exchange": [asdict(h) for h in holds],
        "advisories": [asdict(a) for a in adv],
        "decisions_rejected": decisions.get("rejected", []),
    }


def signing_hold_reason(open_sig: list[SigningDecision], limit: int = 4) -> str:
    shown = "; ".join(s.describe() for s in open_sig[:limit])
    more = f" (+{len(open_sig) - limit} more)" if len(open_sig) > limit else ""
    det = ("deterministic_mode is unavailable on " + PINNED_BACKEND) if not VERIFIED_DETERMINISTIC_BACKENDS else \
        "deterministic_mode needs a verified backend and a recorded trade-off note"
    return (f"signing mode: {len(open_sig)} randomized-output site(s) hashed, keyed or compared: {shown}{more}. "
            f"Hedged ML-DSA and ML-KEM outputs are not reproducible. Refactor the consumer to {_REFACTOR}; {det}")


def kex_hold_reason(holds: list[KexHold], limit: int = 4) -> str:
    shown = "; ".join(h.describe() for h in holds[:limit])
    more = f" (+{len(holds) - limit} more)" if len(holds) > limit else ""
    return (f"key exchange shape: {len(holds)} non-isomorphic pattern(s): {shown}{more}. Not a drop-in ML-KEM "
            "swap: needs a protocol redesign (ephemeral encapsulation, transcript binding, explicit authentication)")


def is_kex_item(rule: str, findings: list | None = None) -> bool:
    return rule in KEX_RULES or any((f or {}).get("usage") == "key-agreement" for f in (findings or ()))


def plan_attachment(report: dict | None, findings: list[dict]) -> dict | None:
    """The `mode_equivalence` block for one plan step (its findings), or None (keeps the step unchanged). Key
    agreement is decided by rule and usage, never by the algorithm label ("ECDSA/ECDH" signs); only signature
    steps get signing decisions; both are limited to the step's own files."""
    if not report:
        return None
    files = {f.get("file") for f in findings}
    kex = any(f.get("rule") in KEX_RULES or f.get("usage") == "key-agreement" for f in findings)
    sign = any(f.get("rule") in SIGN_RULES and f.get("usage") != "key-agreement" for f in findings)
    if kex:
        items = [h for h in report["key_exchange"] if h["file"] in files]
        adv = [a for a in report["advisories"] if a["file"] in files]
        if items or adv:
            return {"rule": "non_isomorphic_key_exchange", "verdict": "HOLD" if items else "SHIP",
                    "holds": items, "advisories": adv}
    if not sign:
        return None
    sig = [x for x in report["signing"] if x["artifact"] == "signature" and x["file"] in files]
    if not sig:
        return None
    open_ = [x for x in sig if x["status"] == "requires_decision"]
    return {"rule": "signing_mode_equivalence", "verdict": "HOLD" if open_ else "SHIP",
            "requires_decision": len(open_), "resolved": len(sig) - len(open_), "sites": sig,
            "deterministic_mode_available": bool(VERIFIED_DETERMINISTIC_BACKENDS),
            "required_action": _REFACTOR if open_ else None}


def to_json(report: dict) -> str:
    return json.dumps(report, indent=2, sort_keys=True) + "\n"


def main(argv: list[str] | None = None) -> int:
    import argparse
    import sys
    p = argparse.ArgumentParser(prog="python -m aegis.mode_equivalence", description=__doc__.splitlines()[0])
    p.add_argument("root")
    p.add_argument("--decisions", default=None, help=f"decisions file (default: <root>/{DECISIONS_FILE})")
    p.add_argument("--out", default=None, help="write the JSON report here (default: stdout)")
    a = p.parse_args(argv)
    rep = evaluate(a.root, load_decisions(a.root, a.decisions))
    text = to_json(rep)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)
    return 0 if rep["verdict"] == "SHIP" else 1


if __name__ == "__main__":
    raise SystemExit(main())
