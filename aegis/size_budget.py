"""Size-budget guardrail (roadmap 3.3): a hybrid artifact that cannot fit a size limit the code already declares.

At the default level L3, a hybrid Ed25519 + ML-DSA-65 signature is 3,373 bytes (about 4,500 base64 characters) and a
hybrid X25519 + ML-KEM-768 public key is 1,216 bytes; at L5 (ML-DSA-87, ML-KEM-1024) they are 4,691 and 1,600 bytes.
Every check takes the run's security level (aegis/levels.py) and uses that level's sizes. A patch can pass every test
and still break production when the artifact lands in a column, header or datagram sized for the classical one. Before
any model call, this check reads the work item's pristine directory for limits on fields named like the artifact (SQL
column widths, ORM field lengths, header and datagram size constants) and reports each one the hybrid artifact cannot
fit. The result is a HOLD for architectural review: no patch to the crypto call site fixes a schema, a protocol limit
or an MTU.

Heuristic and conservative: only a limit attached to a name that says signature / public key / ciphertext / token
(or a declared header or datagram size) counts, and the encoding is assumed to be the densest plausible one for the
field type (raw bytes for binary columns, base64 for text), so a report means the artifact does not fit even then."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass

from . import levels


def hybrid_bytes(rule: str, level: str = levels.DEFAULT) -> dict:
    """Raw bytes of the hybrid artifacts `rule` produces at `level`: the classical half (Ed25519 or X25519, which do
    not change with the level) plus the FIPS 203/204 sizes from aegis/levels.py. Empty for a rule with no hybrid."""
    p = levels.LEVELS[levels.check(level)]
    if rule == "ED25519":
        return {"signature": 64 + p["dsa_sig"], "public_key": 32 + p["dsa_pk"]}
    if rule == "ECDH_X25519":
        return {"ciphertext": 32 + p["kem_ct"], "public_key": 32 + p["kem_pk"]}
    if rule == "ECDH_SECP256K1":  # compressed points; Policy.size_rule
        return {"ciphertext": 33 + p["kem_ct"], "public_key": 33 + p["kem_pk"]}
    return {}


# The default level's sizes (L3), kept for callers that do not take a level (aegis/taint_sinks.py).
HYBRID_BYTES = {rule: hybrid_bytes(rule) for rule in ("ED25519", "ECDH_X25519")}
UDP_PAYLOAD_MTU = 1472      # a 1500-byte Ethernet MTU minus IPv4 and UDP headers
MAX_FILES, MAX_BYTES = 400, 512 * 1024
_EXT = (".sql", ".py", ".go", ".rs", ".proto", ".ts", ".js", ".java", ".kt")

_KIND_WORDS = {
    "signature": re.compile(r"sig(nature)?s?\b|_sig_|signature", re.I),
    "public_key": re.compile(r"pub(lic)?_?key|pubkey|verify_?key|verkey|(?:\b|_)eph\w*_pk", re.I),
    "ciphertext": re.compile(r"cipher_?text|\bct\b|_ct\b|encap|kem", re.I),
    "token": re.compile(r"jwt|jws|signed_?token|id_?token", re.I),
}
_TEXT_COL = re.compile(r"\b([A-Za-z_][\w]*)\b\s+(?:VARCHAR|CHAR|NVARCHAR|CHARACTER VARYING)\s*\(\s*(\d+)\s*\)", re.I)
_BIN_COL = re.compile(r"\b([A-Za-z_][\w]*)\b\s+(?:VARBINARY|BINARY)\s*\(\s*(\d+)\s*\)", re.I)
_ORM = r"^\s*([A-Za-z_]\w*)\s*(?::[^=\n]*)?=\s*.*?\b(?:{})\s*\(\s*(?:[^)]*?\b(?:max_length|length)\s*=\s*)?(\d+)"
_ORM_TEXT = re.compile(_ORM.format("String|CharField|Unicode|VARCHAR"), re.I)
_ORM_BIN = re.compile(_ORM.format("LargeBinary|BinaryField|VARBINARY"), re.I)
# Only limits: a MAX_ / LIMIT name. HEADER_LEN = 8 in a framing module is a header's own size, not a cap.
_HEADER_CONST = re.compile(r"\b(MAX_\w*HEADER\w*|\w*HEADER\w*_(?:LIMIT|MAX)\w*|\w*HEADER\w*_MAX_\w*)\s*[:=]\s*(\d+)",
                           re.I)
_CRYPTO_CALL = re.compile(r"\b(sign|verify|encap\w*|decap\w*)\s*\(", re.I)


@dataclass(frozen=True)
class Violation:
    path: str
    line: int
    name: str
    limit: int          # the declared limit, in the unit of `unit`
    unit: str           # "bytes" | "chars"
    artifact: str       # "signature", "public_key", "ciphertext", "header", "datagram"
    needed: int         # the hybrid artifact in that unit

    def text(self) -> str:
        return (f"{self.path}:{self.line} {self.name} holds {self.limit} {self.unit}, the hybrid {self.artifact} "
                f"needs {self.needed}")


def b64_len(n: int) -> int:
    return 4 * ((n + 2) // 3)


def _artifact(name: str, sizes: dict) -> str | None:
    for kind in ("signature", "public_key", "ciphertext"):
        if kind in sizes and _KIND_WORDS[kind].search(name):
            return kind
    if _KIND_WORDS["token"].search(name) and "signature" in sizes:
        return "signature"  # a signed token carries the signature
    return None


def _files(root: str, directory: str):
    base = os.path.join(root, directory) if directory else root
    n = 0
    for dp, dns, fns in os.walk(base):
        dns[:] = sorted(d for d in dns if not d.startswith(".") and d not in ("node_modules", "__pycache__", "target"))
        for fn in sorted(fns):
            if not fn.endswith(_EXT):
                continue
            p = os.path.join(dp, fn)
            if os.path.islink(p) or os.path.getsize(p) > MAX_BYTES:
                continue
            n += 1
            if n > MAX_FILES:
                return
            yield os.path.relpath(p, root), p


def check(root: str, directory: str, rule: str, level: str = levels.DEFAULT) -> list[Violation]:
    """Every declared limit under `directory` of `root` that the hybrid artifact of `rule` at `level` cannot fit."""
    sizes = hybrid_bytes(rule, level)
    if not sizes:
        return []
    biggest = max(sizes.values())
    out: list[Violation] = []
    for rel, path in _files(root, directory):
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                text = f.read()
            lines = text.splitlines()
        except OSError:
            continue
        for i, line in enumerate(lines, 1):
            for rx, unit, enc in ((_TEXT_COL, "chars", b64_len), (_ORM_TEXT, "chars", b64_len),
                                  (_BIN_COL, "bytes", int), (_ORM_BIN, "bytes", int)):
                for m in rx.finditer(line):
                    kind = _artifact(m.group(1), sizes)
                    if kind:
                        need, limit = enc(sizes[kind]), int(m.group(2))
                        if limit < need:
                            out.append(Violation(rel, i, m.group(1), limit, unit, kind, need))
            for m in _HEADER_CONST.finditer(line):
                limit, need = int(m.group(2)), b64_len(biggest)
                if 0 < limit < need:
                    out.append(Violation(rel, i, m.group(1), limit, "bytes", "header", need))
            if "SOCK_DGRAM" in line and biggest > UDP_PAYLOAD_MTU and _CRYPTO_CALL.search(text):
                # one datagram per message: the hybrid artifact alone exceeds an unfragmented UDP payload
                out.append(Violation(rel, i, "SOCK_DGRAM", UDP_PAYLOAD_MTU, "bytes", "datagram", biggest))
    seen, uniq = set(), []
    for v in out:
        if (v.path, v.line, v.name) not in seen:
            seen.add((v.path, v.line, v.name)); uniq.append(v)
    return uniq


def hold_reason(found: list[Violation], limit: int = 5, level: str = levels.DEFAULT) -> str:
    shown = "; ".join(v.text() for v in found[:limit])
    more = f" (+{len(found) - limit} more)" if len(found) > limit else ""
    at = "" if levels.check(level) == levels.DEFAULT else f" at {level}"  # L3 text unchanged
    return (f"size budget: {len(found)} declared limit(s) cannot hold the hybrid artifact{at}: {shown}{more}. "
            f"Needs architectural review (schema migration, protocol limit or transport change); a patch to the "
            f"crypto call site cannot fix it")


# ---------------------------------------------------------------------------------------------------------------------
# Size assumptions in code: not a HOLD (the patch can and must fix them), but sites the model is told about. A check
# that a signature is 64 bytes, a buffer sized for an Ed25519 key, a fixed-width pack format: each still compiles
# and passes tests with the classical artifact, then breaks on the first hybrid one.

CLASSICAL_BYTES = {
    "ED25519": {"signature": 64, "public_key": 32},
    "ECDH_X25519": {"public_key": 32, "ciphertext": 32},
    "ECDH_SECP256K1": {"public_key": 33, "ciphertext": 33},
}
COOKIE_MAX = 4096  # the per-cookie limit browsers enforce (RFC 6265 section 6.1 minimum)
_LIB_SIZE = {
    "ED25519": re.compile(r"\bed25519\.(SignatureSize|PublicKeySize)\b|\b(SIGNATURE_LENGTH|PUBLIC_KEY_LENGTH)\b"),
    "ECDH_X25519": re.compile(r"\bX25519_?(?:KEY|PUBLIC_KEY)_?(?:SIZE|LEN|LENGTH)\b|\bcurve25519\.(?:PointSize|ScalarSize)\b",
                              re.I),
    "ECDH_SECP256K1": re.compile(r"\bsecp256k1::constants::PUBLIC_KEY_SIZE\b"),
}
_SIZE_CTX = (r"len\(\s*{n}\w*\s*\)\s*(?:==|!=|<|>|<=|>=)\s*{v}\b",   # len(sig) == 64
             r"\.len\(\)\s*(?:==|!=|<|>|<=|>=)\s*{v}\b",              # sig.len() != 64
             r"\[\s*{v}\s*\]\s*byte\b", r"\[\s*u8\s*;\s*{v}\s*\]",     # [64]byte, [u8; 64]
             r"make\(\s*\[\]byte\s*,\s*{v}\s*\)",                      # make([]byte, 64)
             r"['\"][<>!=@]?\w*?{v}s\w*['\"]",                         # struct format "64s"
             r"\[\s*:?\s*{v}\s*:?\s*\]")                               # sig[:64], sig[64:]
_COOKIE = re.compile(r"set_cookie\s*\(|SetCookie\s*\(|Set-Cookie|\.cookies\.set\s*\(|http\.Cookie\s*\{", re.I)


def assumption_sites(root: str, directory: str, rule: str, limit: int = 20,
                     level: str = levels.DEFAULT) -> list[str]:
    """`path:line: code  -- why` for each line under `directory` that hard-codes a classical artifact size (or sets a
    cookie in a file that signs) the hybrid artifact of `rule` at `level` will not fit. Heuristic: the line must name
    the artifact (signature / public key / ciphertext / token) or use the library's own size constant."""
    sizes, classical = hybrid_bytes(rule, level), CLASSICAL_BYTES.get(rule)
    if not sizes or not classical:
        return []
    out: list[str] = []
    for rel, path in _files(root, directory):
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                text = f.read()
        except OSError:
            continue
        signs = _CRYPTO_CALL.search(text) is not None
        for i, line in enumerate(text.splitlines(), 1):
            why = None
            if _LIB_SIZE[rule].search(line):
                why = "uses the classical library's fixed size constant"
            else:
                for kind, v in classical.items():
                    if kind not in sizes or not (_KIND_WORDS[kind].search(line) or
                                                 (kind == "signature" and _KIND_WORDS["token"].search(line))):
                        continue
                    if any(re.search(p.format(n=r"\w*", v=v), line) for p in _SIZE_CTX):
                        why = f"assumes the classical {kind.replace('_', ' ')} size ({v} bytes); the hybrid one is {sizes[kind]}"
                        break
            if (why is None and signs and "signature" in sizes and b64_len(sizes["signature"]) > COOKIE_MAX
                    and _COOKIE.search(line)):
                why = (f"sets a cookie in a file that signs: a hybrid signature is {b64_len(sizes['signature'])} base64 "
                       f"characters, over the {COOKIE_MAX}-byte per-cookie limit")
            if why:
                out.append(f"{rel}:{i}: {line.strip()[:120]}  -- {why}")
                if len(out) >= limit:
                    return out
    return out
