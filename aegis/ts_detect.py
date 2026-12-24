"""Tree-sitter detection pass for Go, Rust, TypeScript/JavaScript, Java, C/C++ and C#.

The line-regex pass finds algorithm names on a line; this pass finds crypto API use through the file's own
bindings, so it also sees what the regexes cannot:
- import aliases and namespaces (`import { generateKeyPairSync as genPair }`, `import * as nodeCrypto`,
  `md "crypto/md5"`, `use rsa::{RsaPrivateKey as Key}`, `type Aes128EcbEnc = ecb::Encryptor<Aes128>`);
- algorithm selectors held in constants (`MessageDigest.getInstance(LEGACY_ALG)`, `createCipheriv(MODE.toLowerCase())`);
- calls and types whose names carry no algorithm word (`RsaPrivateKey::new`, `SigningKey::generate` from ed25519-dalek,
  `KeyAgreement.getInstance("XDH")`).

Where a line already has a finding of the same rule (for example the regex only matched a trailing comment),
the existing finding is marked `ts_resolved` and its evidence is upgraded instead (aegis/findings.annotate); its ID
does not change, because IDs never depend on evidence.

A finding is emitted only when the callee or type resolves through an import (or a fully qualified path) to a
catalogued crypto API: the catalog below is written from the libraries' public APIs (C/C++: OpenSSL and libsodium,
bound through `#include`, transitively through the repository's own headers; C#: .NET, bound through `using`,
`global using` and aliases). Findings use source "ast" (the same evidence as the Python AST pass: resolved call,
code) plus `parser: tree-sitter`.

Per line, the primary resolution is emitted only where the line has no finding. A different rule that a call site or
algorithm selector resolves on a line that already has a finding (`Signature.getInstance("SHA1withRSA")`: RSA and
SHA-1) is emitted as an additional finding (`multi_rule`). Existing findings are never changed or removed, and new
findings are numbered after every older finding when ordinals are assigned (annotate), so no existing ID changes.

If tree-sitter or a grammar is unavailable the pass reports it (inventory `tree_sitter_pass`), never silently."""
from __future__ import annotations

import os
import re

LANG_OF_EXT = {".py": "Python", ".go": "Go", ".rs": "Rust", ".ts": "TypeScript", ".tsx": "TypeScript", ".js": "JavaScript",
               ".mjs": "JavaScript", ".cjs": "JavaScript", ".java": "Java", ".c": "C", ".h": "C/C++ header",
               ".cpp": "C++", ".cc": "C++", ".cs": "C#",
               ".mts": "TypeScript", ".cts": "TypeScript", ".jsx": "JavaScript", ".cxx": "C++", ".hpp": "C/C++ header",
               ".hh": "C/C++ header", ".hxx": "C/C++ header"}
MAX_BYTES = 1_000_000


def _parsers():
    import tree_sitter as ts
    out = {}
    try:
        import tree_sitter_go as g
        out["Go"] = ts.Parser(ts.Language(g.language()))
    except ImportError:
        pass
    try:
        import tree_sitter_rust as r
        out["Rust"] = ts.Parser(ts.Language(r.language()))
    except ImportError:
        pass
    try:
        import tree_sitter_typescript as t
        out["TypeScript"] = ts.Parser(ts.Language(t.language_typescript()))
        out["TSX"] = ts.Parser(ts.Language(t.language_tsx()))
    except ImportError:
        pass
    try:
        import tree_sitter_javascript as js
        out["JavaScript"] = ts.Parser(ts.Language(js.language()))
    except ImportError:
        pass
    try:
        import tree_sitter_java as j
        out["Java"] = ts.Parser(ts.Language(j.language()))
    except ImportError:
        pass
    try:
        import tree_sitter_c as c
        out["C"] = ts.Parser(ts.Language(c.language()))
    except ImportError:
        pass
    try:
        import tree_sitter_cpp as cpp
        out["C++"] = ts.Parser(ts.Language(cpp.language()))
    except ImportError:
        pass
    try:
        import tree_sitter_c_sharp as cs
        out["C#"] = ts.Parser(ts.Language(cs.language()))
    except ImportError:
        pass
    return out


# ------------------------------------------------------------------------------------------------ helpers
def _t(n) -> str:
    return n.text.decode("utf-8", "ignore") if n is not None else ""


def _walk(n):
    stack = [n]
    while stack:
        x = stack.pop()
        yield x
        stack.extend(reversed(x.children))


def _strval(n):
    """Literal string value of a node (quotes stripped), else None."""
    if n is None:
        return None
    if n.type in ("interpreted_string_literal", "raw_string_literal", "string_literal", "string", "template_string"):
        if n.type == "template_string" and any(c.type == "template_substitution" for c in n.children):
            return None
        s = _t(n)
        if s.startswith(('r"', "r#")):
            s = s.lstrip("r#")
        return s.strip("\"'`#")
    return None


def _line(n) -> int:
    if hasattr(n, "start_point"):
        return n.start_point[0] + 1
    return n.lineno  # Python stdlib ast node


# ------------------------------------------------------------------------------------------------ catalogs
# Algorithm-selector strings (Java JCA names, Node names, WebCrypto names), case-insensitive.
def _selector_rule(value: str, family: str = "") -> str | None:
    v = value.strip().lower()
    if not v:
        return None
    if family == "cipher":
        if v == "aes" or "/ecb" in v or v.endswith("-ecb") or v in ("aes-128-ecb", "aes-192-ecb", "aes-256-ecb"):
            return "AES_WEAK_ECB"
        if v.startswith("rsa"):
            return "RSA_KEYGEN"
        return None
    if family == "digest":
        return "SHA1_MD5" if v.replace("-", "") in ("md5", "sha1", "md4", "md2") or v in ("sha", "sha-1") else None
    if family == "cert":
        return "X509" if v in ("x.509", "x509") else None
    if family == "tls":
        return "TLS_CLASSICAL" if re.match(r"(tls|ssl|default)", v) else None
    # signatures / keys / agreement
    if re.search(r"with(rsa|rsaandmgf1)|^rsa|rsassa|rsa-pss|rsa-oaep|pkcs1", v):
        return "RSA_KEYGEN"
    if re.search(r"withecdsa|^ecdsa|^ec$|^ecdh$|secp\d+|prime256|p-?256|p-?384|p-?521|^ec-", v):
        return "ECDH_X25519" if v in ("ecdh",) and family == "agree" else "ECDSA"
    if re.search(r"ed25519|ed448|^eddsa", v):
        return "ED25519"
    if re.search(r"x25519|x448|^xdh", v):
        return "ECDH_X25519"
    if re.search(r"withdsa|^dsa|^dh$|diffiehellman|^dhe?$|^modp", v):
        return "DSA_DH"
    if v.replace("-", "") in ("md5", "sha1"):
        return "SHA1_MD5"
    return None


def _selector_rules(value: str, family: str = "") -> list[str]:
    """Every rule an algorithm selector names: `SHA1withRSA` is RSA and SHA-1, `RSA/ECB/PKCS1Padding` is RSA (JCA's
    "ECB" for RSA is a single block, not a block-cipher mode). `_selector_rule` keeps choosing the primary."""
    v = value.strip().lower()
    if family == "cipher":
        return ["RSA_KEYGEN"] if v.startswith("rsa") else [r for r in [_selector_rule(value, family)] if r]
    out = [r for r in [_selector_rule(value, family)] if r]
    if family != "digest" and re.search(r"(^|[^a-z0-9])(md2|md4|md5|sha-?1)(with|[^a-z0-9]|$)", v) and "SHA1_MD5" not in out:
        out.append("SHA1_MD5")
    return out


GO_PKG = {"crypto/rsa": "RSA_KEYGEN", "crypto/ecdsa": "ECDSA", "crypto/elliptic": "ECDSA",
          "crypto/ed25519": "ED25519", "golang.org/x/crypto/ed25519": "ED25519", "crypto/ecdh": "ECDH_X25519",
          "golang.org/x/crypto/curve25519": "ECDH_X25519", "crypto/dsa": "DSA_DH", "crypto/md5": "SHA1_MD5",
          "crypto/sha1": "SHA1_MD5", "crypto/x509": "X509", "crypto/tls": "TLS_CLASSICAL",
          "golang.org/x/crypto/nacl/box": "ECDH_X25519", "golang.org/x/crypto/nacl/sign": "ED25519"}
GO_PKG_PREFIX = {"github.com/golang-jwt/jwt": "JWT_CLASSICAL", "github.com/dgrijalva/jwt-go": "JWT_CLASSICAL",
                 "github.com/lestrrat-go/jwx": "JWT_CLASSICAL", "github.com/go-jose/go-jose": "JWT_CLASSICAL",
                 "gopkg.in/square/go-jose": "JWT_CLASSICAL"}
GO_ECDH_FUNCS = {"X25519": "ECDH_X25519", "P256": "ECDH_X25519", "P384": "ECDH_X25519", "P521": "ECDH_X25519"}

RS_CRATE = {"rsa": "RSA_KEYGEN", "p256": "ECDSA", "p384": "ECDSA", "p521": "ECDSA", "k256": "ECDSA", "ecdsa": "ECDSA",
            "secp256k1": "ECDSA", "ed25519_dalek": "ED25519", "ed25519": "ED25519", "x25519_dalek": "ECDH_X25519",
            "dsa": "DSA_DH", "md5": "SHA1_MD5", "md_5": "SHA1_MD5", "sha1": "SHA1_MD5", "sha1_smol": "SHA1_MD5",
            "ecb": "AES_WEAK_ECB", "jsonwebtoken": "JWT_CLASSICAL", "jwt_simple": "JWT_CLASSICAL",
            "josekit": "JWT_CLASSICAL", "rustls": "TLS_CLASSICAL", "tokio_rustls": "TLS_CLASSICAL",
            "native_tls": "TLS_CLASSICAL", "x509_parser": "X509", "x509_cert": "X509", "rcgen": "X509"}
# ring / aws-lc-rs / openssl: by the imported item's name.
RS_ITEM = [(re.compile(r"^RSA_|^Rsa|^rsa$"), "RSA_KEYGEN"), (re.compile(r"^ECDSA_|^EcdsaKeyPair"), "ECDSA"),
           (re.compile(r"^ED25519$|^Ed25519KeyPair"), "ED25519"), (re.compile(r"^X25519$"), "ECDH_X25519"),
           (re.compile(r"^(SslConnector|SslAcceptor|SslContext|SslMethod)$"), "TLS_CLASSICAL"),
           (re.compile(r"^X509"), "X509"), (re.compile(r"^(Md5|Sha1)$|^MessageDigest$"), None)]
RS_ITEM_CRATES = ("ring", "aws_lc_rs", "openssl")

NODE_CRYPTO = ("crypto", "node:crypto")
NODE_TLS = ("tls", "node:tls", "https", "node:https")
JS_JWT = {"jsonwebtoken", "jose", "jwks-rsa", "express-jwt", "jwt-decode", "node-jose"}
JS_LIB = {"node-rsa": "RSA_KEYGEN", "elliptic": "ECDSA", "@noble/secp256k1": "ECDSA", "@noble/curves/p256": "ECDSA",
          "@noble/curves/secp256k1": "ECDSA", "@noble/ed25519": "ED25519", "@noble/curves/ed25519": "ED25519",
          "tweetnacl": "ED25519", "md5": "SHA1_MD5", "sha1": "SHA1_MD5", "@peculiar/x509": "X509", "pkijs": "X509"}

JAVA_GETINSTANCE = {"Signature": "sig", "KeyPairGenerator": "key", "KeyFactory": "key", "KeyAgreement": "agree",
                    "Cipher": "cipher", "MessageDigest": "digest", "CertificateFactory": "cert", "SSLContext": "tls"}
JAVA_TYPE = {
    "RSA_KEYGEN": {"RSAPublicKey", "RSAPrivateKey", "RSAPrivateCrtKey", "RSAKeyGenParameterSpec", "RSAPublicKeySpec",
                   "RSAPrivateKeySpec", "RSAPrivateCrtKeySpec", "RSASSASigner", "RSASSAVerifier", "RSAKey", "RSAEncrypter",
                   "RSADecrypter", "OAEPParameterSpec", "PSSParameterSpec"},
    "ECDSA": {"ECPublicKey", "ECPrivateKey", "ECGenParameterSpec", "ECParameterSpec", "ECPoint", "ECPublicKeySpec",
              "ECPrivateKeySpec", "ECDSASigner", "ECDSAVerifier", "ECKey"},
    "ED25519": {"EdECPublicKey", "EdECPrivateKey", "EdECPoint", "EdDSAParameterSpec", "Ed25519Signer", "Ed25519Verifier",
                "OctetKeyPair"},
    "ECDH_X25519": {"XECPublicKey", "XECPrivateKey", "XECPublicKeySpec", "XECPrivateKeySpec", "X25519Decrypter",
                    "X25519Encrypter"},
    "DSA_DH": {"DSAPublicKey", "DSAPrivateKey", "DSAParameterSpec", "DHParameterSpec", "DHPublicKey", "DHPrivateKey",
               "DHPublicKeySpec", "DHGenParameterSpec"},
    "X509": {"X509Certificate", "CertificateFactory", "X509TrustManager", "X509EncodedKeySpec", "X509CRL"},
    "TLS_CLASSICAL": {"SSLContext", "SSLSocketFactory", "SSLSocket", "SSLServerSocketFactory", "SSLServerSocket",
                      "HttpsURLConnection", "TrustManagerFactory", "KeyManagerFactory", "SSLEngine", "SSLParameters"},
    "JWT_CLASSICAL": {"Jwts", "JWSObject", "SignedJWT", "JWSHeader", "JWSAlgorithm", "JWTClaimsSet", "JWT",
                      "JwtParser", "JwtBuilder", "DecodedJWT", "JWTVerifier"},
}
JAVA_TYPE_RULE = {name: rule for rule, names in JAVA_TYPE.items() for name in names}
JAVA_PKG_OK = re.compile(r"^(java\.security|javax\.crypto|javax\.net\.ssl|java\.security\.cert|java\.security\.spec|"
                         r"java\.security\.interfaces|javax\.crypto\.spec|io\.jsonwebtoken|com\.nimbusds|com\.auth0|"
                         r"org\.bouncycastle)\b")


# ------------------------------------------------------------------------------------------------ per language
class _Ctx:
    def __init__(self, text: str):
        self.text = text
        self.consts: dict[str, str] = {}
        self.hits: dict[int, tuple[str, str]] = {}  # line -> (rule, what): the first resolution (the primary)
        self.all: dict[int, list[tuple[str, str, str]]] = {}  # line -> every (rule, what, kind) resolved there
        self.late: set[int] = set()  # lines whose primary resolution is a "sig" site (new findings: `_id_late`)

    def add(self, node, rule, what, kind="call", rules=None):
        """kind: "call" (call site or algorithm selector), "type" (type use), "import", or "sig" (a pyca RSA/ECDSA
        sign/verify site or the key loading next to it: new findings only, never an upgrade of an existing one).
        `rules`: the full set of rules the node resolves to (for example SHA1withRSA -> RSA_KEYGEN and SHA1_MD5)
        when it differs from the primary `rule`, whose choice stays as it always was so existing finding IDs do not
        change."""
        ln = _line(node)
        if rule and ln not in self.hits:
            self.hits[ln] = (rule, what)
            if kind == "sig":
                self.late.add(ln)
        for r in (rules if rules is not None else [rule]):
            if r:
                self.all.setdefault(ln, []).append((r, what, kind))

    def value(self, n):
        """Resolve an argument to a string: literal, constant, or X.toLowerCase()/toUpperCase()/strings.ToLower(X)."""
        if n is None:
            return None
        s = _strval(n)
        if s is not None:
            return s
        if n.type == "identifier" or n.type == "field_access":
            return self.consts.get(_t(n).split(".")[-1])
        if n.type in ("call_expression", "method_invocation"):
            fn = n.child_by_field_name("function") or n.child_by_field_name("name")
            obj = None
            if fn is not None and fn.type == "member_expression":
                obj = fn.child_by_field_name("object"); name = _t(fn.child_by_field_name("property"))
            elif n.type == "method_invocation":
                obj = n.child_by_field_name("object"); name = _t(n.child_by_field_name("name"))
            else:
                name = _t(fn).split(".")[-1]
                args = n.child_by_field_name("arguments")
                obj = args.named_children[0] if args is not None and args.named_children else None
            if name in ("toLowerCase", "toUpperCase", "ToLower", "ToUpper", "trim", "toString"):
                return self.value(obj)
        return None


def _scan_go(root, ctx):
    alias: dict[str, str] = {}
    for n in _walk(root):
        if n.type == "import_spec":
            path = _strval(n.child_by_field_name("path")) or ""
            name = n.child_by_field_name("name")
            local = _t(name) if name is not None and name.type == "package_identifier" else path.rstrip("/").split("/")[-1]
            if re.fullmatch(r"v\d+", local):
                local = path.rstrip("/").split("/")[-2]
            local = local.replace("-", "")
            rule = GO_PKG.get(path) or next((r for p, r in GO_PKG_PREFIX.items() if path.startswith(p)), None)
            if rule:
                alias[local] = path
                ctx.add(n, rule, f"import {path}", "import")
        elif n.type in ("const_spec", "var_spec"):
            names = [c for c in n.children if c.type == "identifier"]
            vals = n.child_by_field_name("value")
            if names and vals is not None and vals.named_children:
                v = _strval(vals.named_children[0])
                if v is not None:
                    ctx.consts[_t(names[0])] = v
    has_mode = re.search(r"cipher\.New(GCM|CBC|CTR|CFB|OFB)", ctx.text) is not None
    aes_alias = next((a for a, p in alias.items() if p == "crypto/aes"), None) or ("aes" if '"crypto/aes"' in ctx.text else None)
    for n in _walk(root):
        if n.type == "selector_expression":
            op = n.child_by_field_name("operand"); fld = _t(n.child_by_field_name("field"))
            if op is not None and op.type == "identifier" and _t(op) in alias:
                path = alias[_t(op)]
                rule = GO_ECDH_FUNCS.get(fld) if path == "crypto/ecdh" else (
                    GO_PKG.get(path) or next((r for p, r in GO_PKG_PREFIX.items() if path.startswith(p)), None))
                # key-format helpers (x509.ParsePKCS1PrivateKey, jwt.ParseRSAPublicKeyFromPEM) and sentinel errors
                # name the key's algorithm, not a certificate or token: never an additional rule on a line
                helper = re.match(r"Err|(Parse|Marshal)(PKCS1|PKCS8|PKIX|EC)\w*Key$|Parse\w+KeyFromPEM", fld)
                ctx.add(n, rule, f"{path}.{fld}", "type" if helper else "call")
        elif n.type == "call_expression" and aes_alias and not has_mode:
            fn = n.child_by_field_name("function")
            if fn is not None and fn.type == "selector_expression" and _t(fn.child_by_field_name("field")) in ("Encrypt", "Decrypt"):
                ctx.add(n, "AES_WEAK_ECB", "raw AES block Encrypt/Decrypt without a cipher mode (ECB)")


def _rs_use_paths(n, prefix=""):
    """Yield (local_name, full_path) from a use-declaration argument."""
    t = n.type
    if t in ("identifier", "self", "crate", "super"):
        p = (prefix + "::" + _t(n)) if prefix else _t(n)
        yield _t(n), p
    elif t == "scoped_identifier":
        yield _t(n.child_by_field_name("name")), (prefix + "::" if prefix else "") + _t(n)
    elif t == "use_as_clause":
        path = n.child_by_field_name("path"); al = n.child_by_field_name("alias")
        yield _t(al), (prefix + "::" if prefix else "") + _t(path)
    elif t == "scoped_use_list":
        path = n.child_by_field_name("path"); lst = n.child_by_field_name("list")
        base = (prefix + "::" if prefix else "") + _t(path) if path is not None else prefix
        if lst is not None:
            for c in lst.named_children:
                yield from _rs_use_paths(c, base)
    elif t == "use_list":
        for c in n.named_children:
            yield from _rs_use_paths(c, prefix)
    elif t == "use_wildcard":
        pass


def _rs_rule(path: str) -> str | None:
    parts = [p for p in path.split("::") if p not in ("crate", "self", "super", "")]
    if not parts:
        return None
    crate = parts[0]
    if crate in RS_ITEM_CRATES:
        for seg in parts[1:]:
            for rx, rule in RS_ITEM:
                if rx.search(seg):
                    return rule
        if crate == "openssl" and len(parts) > 1:
            return {"rsa": "RSA_KEYGEN", "ec": "ECDSA", "dsa": "DSA_DH", "x509": "X509", "ssl": "TLS_CLASSICAL"}.get(parts[1])
        return None
    return RS_CRATE.get(crate)


def _scan_rust(root, ctx):
    bound: dict[str, str] = {}
    for n in _walk(root):
        if n.type == "use_declaration":
            arg = n.child_by_field_name("argument")
            if arg is None:
                continue
            for local, path in _rs_use_paths(arg):
                rule = _rs_rule(path)
                if rule:
                    bound[local] = path
                    ctx.add(n, rule, f"use {path}", "import")
        elif n.type == "type_item":
            name = n.child_by_field_name("name"); ty = n.child_by_field_name("type")
            if name is not None and ty is not None:
                head = _t(ty).split("<")[0].strip()
                root_seg = head.split("::")[0]
                path = bound.get(root_seg, "") + head[len(root_seg):] if root_seg in bound else head
                rule = _rs_rule(path)
                if rule:
                    bound[_t(name)] = path
                    ctx.add(n, rule, f"type alias of {path}", "type")
        elif n.type == "const_item" or n.type == "static_item":
            name = n.child_by_field_name("name"); val = n.child_by_field_name("value")
            v = _strval(val)
            if name is not None and v is not None:
                ctx.consts[_t(name)] = v
    def emit(n, path):
        rule = _rs_rule(path)
        if rule in CALL_ONLY_RULES and not _rs_in_call(n):
            return  # protocol/format libraries: only call sites, not every type or enum mention
        ctx.add(n, rule, path, "type" if n.type in ("type_identifier", "scoped_type_identifier") else "call")

    for n in _walk(root):
        if n.type == "scoped_identifier" or n.type == "scoped_type_identifier":
            if n.parent is not None and n.parent.type in ("scoped_identifier", "use_declaration", "scoped_use_list",
                                                          "use_as_clause", "use_list", "scoped_type_identifier"):
                continue
            txt = _t(n)
            head = txt.split("::")[0]
            path = (bound[head] + txt[len(head):]) if head in bound else txt
            emit(n, path)
        elif n.type in ("identifier", "type_identifier") and _t(n) in bound:
            p = n.parent
            if p is not None and p.type in ("use_declaration", "use_as_clause", "use_list", "scoped_use_list", "type_item",
                                            "scoped_identifier", "scoped_type_identifier"):
                continue
            emit(n, bound[_t(n)])


CALL_ONLY_RULES = {"X509", "TLS_CLASSICAL", "JWT_CLASSICAL"}


def _rs_in_call(n) -> bool:
    """True when n is (part of) the callee of a call expression: `X::new(..)`, `x509_parser::parse(..)`."""
    cur = n
    for _ in range(3):
        p = cur.parent
        if p is None:
            return False
        if p.type == "call_expression" and p.child_by_field_name("function") is not None and \
                p.child_by_field_name("function").start_byte <= cur.start_byte < p.child_by_field_name("function").end_byte:
            return True
        if p.type not in ("scoped_identifier", "generic_function", "field_expression"):
            return False
        cur = p
    return False


def _js_module_rule(mod: str, member: str | None, args, ctx) -> str | None:
    if mod in NODE_CRYPTO:
        a0 = ctx.value(args[0]) if args else None
        m = member or ""
        if m in ("createHash", "createHmac", "hash"):
            return _selector_rule(a0 or "", "digest")
        if m in ("generateKeyPair", "generateKeyPairSync", "generateKey", "generateKeySync"):
            return _selector_rule(a0 or "", "key")
        if m in ("createCipheriv", "createDecipheriv", "createCipher", "createDecipher"):
            return _selector_rule(a0 or "", "cipher")
        if m in ("createSign", "createVerify", "sign", "verify"):
            v = (a0 or "").lower()
            return ("RSA_KEYGEN" if v.startswith("rsa") else "ECDSA" if "ecdsa" in v else
                    "SHA1_MD5" if v.replace("-", "") in ("sha1", "md5") else None)
        if m in ("createECDH", "diffieHellman"):
            return "ECDH_X25519"
        if m in ("createDiffieHellman", "getDiffieHellman", "createDiffieHellmanGroup"):
            return "DSA_DH"
        if m in ("publicEncrypt", "privateDecrypt", "privateEncrypt", "publicDecrypt"):
            return "RSA_KEYGEN"
        if m == "X509Certificate":
            return "X509"
        return None
    if mod in NODE_TLS:
        return "TLS_CLASSICAL" if member in ("connect", "createServer", "createSecureContext", "TLSSocket", "Agent",
                                             "request", "get", "SecureContext") else None
    if mod in JS_JWT:
        # symmetric JWE helpers and encoders are not classical public-key JWT surfaces
        if member and re.search(r"(?i)encrypt|decrypt|base64|errors|decodeProtectedHeader|cryptoRuntime", member):
            return None
        return "JWT_CLASSICAL" if member is None or member[:1].isalpha() else None
    if mod in JS_LIB:
        return JS_LIB[mod]
    if mod == "node-forge" and member:
        return None
    return None


def _js_selector_rules(mod, member, args, ctx):
    """node:crypto calls whose selector names two rules (`createSign("RSA-SHA1")`), else None (use the primary)."""
    if mod not in NODE_CRYPTO or not args:
        return None
    a0 = ctx.value(args[0]) or ""
    if member in ("createSign", "createVerify", "sign", "verify") and a0:
        v = a0.lower()
        out = (["RSA_KEYGEN"] if v.startswith("rsa") else ["ECDSA"] if "ecdsa" in v else [])
        if re.search(r"(^|[^a-z0-9])(md5|sha-?1)([^a-z0-9]|$)", v) or v.replace("-", "") in ("sha1", "md5"):
            out.append("SHA1_MD5")
        return out
    if member in ("createCipheriv", "createDecipheriv", "createCipher", "createDecipher") and a0:
        return _selector_rules(a0, "cipher")
    return None


def _js_webcrypto(n, ctx):
    """crypto.subtle.<op>({ name: "RSA-PSS" | "ECDSA" | ... }) and string algorithm arguments."""
    args = n.child_by_field_name("arguments")
    if args is None:
        return None
    for a in args.named_children:
        v = ctx.value(a)
        if v is None and a.type == "object":
            for pair in a.named_children:
                if pair.type == "pair" and _t(pair.child_by_field_name("key")).strip("\"'") == "name":
                    v = ctx.value(pair.child_by_field_name("value"))
        if v:
            r = _selector_rule(v, "key")
            if r:
                return r
    return None


def _scan_js(root, ctx):
    bind: dict[str, tuple[str, str | None]] = {}  # local -> (module, member or None for namespace/default)
    for n in _walk(root):
        if n.type == "import_statement":
            src = _strval(n.child_by_field_name("source")) or ""
            for c in _walk(n):
                if c.type == "import_specifier":
                    name = _t(c.child_by_field_name("name")); al = c.child_by_field_name("alias")
                    bind[_t(al) if al is not None else name] = (src, name)
                elif c.type == "namespace_import":
                    ids = [x for x in c.named_children if x.type == "identifier"]
                    if ids:
                        bind[_t(ids[0])] = (src, None)
                elif c.type == "import_clause":
                    for x in c.named_children:
                        if x.type == "identifier":
                            bind[_t(x)] = (src, None)
            if _js_module_rule(src, None, [], ctx) or src in NODE_CRYPTO + NODE_TLS:
                rule = _js_module_rule(src, None, [], ctx)
                if rule:
                    ctx.add(n, rule, f"import {src}", "import")
        elif n.type == "variable_declarator":
            name = n.child_by_field_name("name"); val = n.child_by_field_name("value")
            if val is None:
                continue
            v = _strval(val)
            if v is not None and name is not None and name.type == "identifier":
                ctx.consts[_t(name)] = v
            if val.type == "call_expression" and _t(val.child_by_field_name("function")) == "require":
                a = val.child_by_field_name("arguments")
                src = _strval(a.named_children[0]) if a is not None and a.named_children else None
                if src is None:
                    continue
                if name is not None and name.type == "identifier":
                    bind[_t(name)] = (src, None)
                elif name is not None and name.type == "object_pattern":
                    for p in name.named_children:
                        if p.type == "shorthand_property_identifier_pattern":
                            bind[_t(p)] = (src, _t(p))
                        elif p.type == "pair_pattern":
                            bind[_t(p.child_by_field_name("value"))] = (src, _t(p.child_by_field_name("key")))
    for n in _walk(root):
        if n.type not in ("call_expression", "new_expression"):
            continue
        fn = n.child_by_field_name("function") or n.child_by_field_name("constructor")
        args_node = n.child_by_field_name("arguments")
        args = args_node.named_children if args_node is not None else []
        if fn is None:
            continue
        if fn.type == "identifier" and _t(fn) in bind:
            mod, member = bind[_t(fn)]
            ctx.add(n, _js_module_rule(mod, member, args, ctx), f"{mod}.{member}",
                    rules=_js_selector_rules(mod, member, args, ctx))
        elif fn.type == "member_expression":
            obj = fn.child_by_field_name("object"); prop = _t(fn.child_by_field_name("property"))
            otext = _t(obj)
            if obj.type == "identifier" and otext in bind:
                mod, member = bind[otext]
                if member is None:
                    ctx.add(n, _js_module_rule(mod, prop, args, ctx), f"{mod}.{prop}",
                            rules=_js_selector_rules(mod, prop, args, ctx))
                elif mod in JS_JWT or mod in JS_LIB:
                    ctx.add(n, _js_module_rule(mod, member, args, ctx), f"{mod}.{member}.{prop}")
            elif otext.endswith("subtle") and prop in ("generateKey", "importKey", "sign", "verify", "deriveKey",
                                                      "deriveBits", "encrypt", "decrypt", "unwrapKey", "wrapKey"):
                ctx.add(n, _js_webcrypto(n, ctx), f"WebCrypto subtle.{prop}")


def _scan_java(root, ctx):
    imported: dict[str, str] = {}   # simple name -> fqcn
    wild: list[str] = []
    for n in _walk(root):
        if n.type == "import_declaration":
            txt = _t(n).replace("import", "", 1).replace("static", "", 1).strip().rstrip(";").strip()
            if txt.endswith(".*"):
                if JAVA_PKG_OK.match(txt):
                    wild.append(txt[:-2])
            elif JAVA_PKG_OK.match(txt):
                imported[txt.split(".")[-1]] = txt
                rule = JAVA_TYPE_RULE.get(txt.split(".")[-1])
                if rule:
                    ctx.add(n, rule, f"import {txt}", "import")
        elif n.type == "variable_declarator":
            name = n.child_by_field_name("name"); val = n.child_by_field_name("value")
            v = _strval(val)
            if name is not None and v is not None:
                ctx.consts[_t(name)] = v

    def known(simple: str) -> bool:
        return simple in imported or bool(wild) and simple in JAVA_GETINSTANCE.keys() | JAVA_TYPE_RULE.keys()

    for n in _walk(root):
        if n.type == "method_invocation":
            obj = n.child_by_field_name("object"); name = _t(n.child_by_field_name("name"))
            otext = _t(obj).split(".")[-1] if obj is not None else ""
            args_node = n.child_by_field_name("arguments")
            args = args_node.named_children if args_node is not None else []
            if name == "getInstance" and otext in JAVA_GETINSTANCE and (known(otext) or _t(obj).startswith(("java", "javax"))):
                v = ctx.value(args[0]) if args else None
                fam = JAVA_GETINSTANCE[otext]
                rule = _selector_rule(v or "", fam) if v else None
                ctx.add(n, rule, f"{otext}.getInstance({v!r})", rules=_selector_rules(v, fam) if v else None)
            elif otext in ("Jwts", "JWT") and known(otext):
                ctx.add(n, "JWT_CLASSICAL", f"{otext}.{name}")
            elif otext == "JWSAlgorithm" or (otext == "Algorithm" and "com.auth0" in " ".join(imported.values())):
                ctx.add(n, "JWT_CLASSICAL", f"{otext}.{name}")
        elif n.type in ("type_identifier",):
            simple = _t(n)
            if simple in JAVA_TYPE_RULE and known(simple):
                ctx.add(n, JAVA_TYPE_RULE[simple], simple, "type")
        elif n.type == "field_access":
            if _t(n.child_by_field_name("object")).split(".")[-1] == "JWSAlgorithm":
                ctx.add(n, "JWT_CLASSICAL", _t(n))


# ------------------------------------------------------------------------------------------------ Python (stdlib ast)
PY_PREFIX = [  # longest prefix wins; value: rule, or None to defer to _py_call_rule
    ("cryptography.hazmat.primitives.asymmetric.rsa", "RSA_KEYGEN"),
    ("cryptography.hazmat.primitives.asymmetric.padding", "RSA_KEYGEN"),
    ("cryptography.hazmat.primitives.asymmetric.ec", "ECDSA"),
    ("cryptography.hazmat.primitives.asymmetric.ed25519", "ED25519"),
    ("cryptography.hazmat.primitives.asymmetric.ed448", "ED25519"),
    ("cryptography.hazmat.primitives.asymmetric.x25519", "ECDH_X25519"),
    ("cryptography.hazmat.primitives.asymmetric.x448", "ECDH_X25519"),
    ("cryptography.hazmat.primitives.asymmetric.dsa", "DSA_DH"),
    ("cryptography.hazmat.primitives.asymmetric.dh", "DSA_DH"),
    ("cryptography.hazmat.primitives.ciphers.modes.ECB", "AES_WEAK_ECB"),
    ("cryptography.x509", "X509"),
    ("hashlib.md5", "SHA1_MD5"), ("hashlib.sha1", "SHA1_MD5"),
    ("ssl.create_default_context", "TLS_CLASSICAL"), ("ssl.SSLContext", "TLS_CLASSICAL"),
    ("ssl.wrap_socket", "TLS_CLASSICAL"), ("ssl._create_unverified_context", "TLS_CLASSICAL"),
    ("jwt", "JWT_CLASSICAL"), ("jose.jwt", "JWT_CLASSICAL"), ("jose.jws", "JWT_CLASSICAL"), ("jwcrypto", "JWT_CLASSICAL"),
    ("authlib.jose", "JWT_CLASSICAL"),
    ("nacl.signing", "ED25519"), ("nacl.public", "ECDH_X25519"),
    ("ecdsa", "ECDSA"), ("rsa", "RSA_KEYGEN"),
    ("Crypto.PublicKey.RSA", "RSA_KEYGEN"), ("Cryptodome.PublicKey.RSA", "RSA_KEYGEN"),
    ("Crypto.PublicKey.ECC", "ECDSA"), ("Cryptodome.PublicKey.ECC", "ECDSA"),
    ("Crypto.PublicKey.DSA", "DSA_DH"), ("Cryptodome.PublicKey.DSA", "DSA_DH"),
    ("Crypto.Signature.pkcs1_15", "RSA_KEYGEN"), ("Crypto.Signature.pss", "RSA_KEYGEN"),
    ("Crypto.Cipher.PKCS1_OAEP", "RSA_KEYGEN"), ("Crypto.Hash.MD5", "SHA1_MD5"), ("Crypto.Hash.SHA1", "SHA1_MD5"),
    ("OpenSSL.crypto.load_certificate", "X509"), ("OpenSSL.crypto.X509", "X509"),
    ("paramiko.RSAKey", "RSA_KEYGEN"), ("paramiko.ECDSAKey", "ECDSA"), ("paramiko.Ed25519Key", "ED25519"),
    ("paramiko.DSSKey", "DSA_DH"),
]


def _py_rule(full: str, call, ctx) -> str | None:
    import ast
    if full in ("hashlib.new", "hmac.new", "hmac.digest"):
        args = list(call.args) + [k.value for k in call.keywords if k.arg in ("name", "digestmod")]
        cand = args[0] if full == "hashlib.new" and call.args else (args[2] if len(args) > 2 else
                                                                   next((k.value for k in call.keywords if k.arg == "digestmod"), None))
        if isinstance(cand, ast.Constant) and isinstance(cand.value, str):
            return _selector_rule(cand.value, "digest")
        if isinstance(cand, ast.Name):
            v = ctx.consts.get(cand.id)
            if v:
                return _selector_rule(v, "digest")
        if isinstance(cand, ast.Attribute) and cand.attr in ("md5", "sha1"):
            return "SHA1_MD5"
        return None
    if full.startswith(("Crypto.Cipher.AES", "Cryptodome.Cipher.AES")) and full.endswith(".new"):
        if any(isinstance(a, ast.Attribute) and a.attr == "MODE_ECB" for a in list(call.args) + [k.value for k in call.keywords]):
            return "AES_WEAK_ECB"
        return None
    best = None
    for pre, rule in PY_PREFIX:
        if (full == pre or full.startswith(pre + ".")) and (best is None or len(pre) > len(best[0])):
            best = (pre, rule)
    return best[1] if best else None


def _scan_python(text: str, ctx) -> None:
    import ast
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) \
                and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            ctx.consts[node.targets[0].id] = node.value.value
    full = _py_resolver(tree)

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            fn = full(node.func)
            if fn:
                rule = _py_rule(fn, node, ctx)
                if rule:
                    ctx.add(node, rule, fn)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            mods = ([a.name for a in node.names] if isinstance(node, ast.Import) else
                    [f"{node.module}.{a.name}" for a in node.names] if node.module and not node.level else [])
            for m in mods:
                class _C:  # a dummy call: imports have no arguments
                    args, keywords = [], []
                rule = _py_rule(m, _C, ctx) if not m.startswith(("hashlib.new", "hmac.")) else None
                if rule:
                    ctx.add(node, rule, f"import {m}", "import")
    # Second pass, so that the primary resolution of every line that had one stays as it was (finding IDs, `resolved`).
    sig = _PySig(tree, full)
    for node, rule, what in sig.sites + sig.loads:
        ctx.add(node, rule, what, "sig")


def _py_resolver(tree):
    """A function mapping an expression to its fully qualified imported name (`ec.ECDSA` -> `cryptography...ec.ECDSA`),
    or None."""
    import ast
    names: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                names[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for a in node.names:
                if a.name != "*":
                    names[a.asname or a.name] = f"{node.module}.{a.name}"

    def full(expr):
        parts = []
        while isinstance(expr, ast.Attribute):
            parts.append(expr.attr); expr = expr.value
        if isinstance(expr, ast.Name) and expr.id in names:
            return ".".join([names[expr.id]] + parts[::-1])
        return None
    return full


# pyca/cryptography RSA and ECDSA signature sites, and the item-level flags that keep an item out of the RSA/ECDSA
# policies (design 2026-12-11-rsa-ecdsa-staged, section 2). Flags are computed by `findings.annotate` through
# `python_sig_flags`, so they reach whichever finding (regex, this pass or aegis/ast_scan.py) survives on a line.
_PYCA_ASYM = "cryptography.hazmat.primitives.asymmetric."
PY_SIG_PADDING = {_PYCA_ASYM + "padding.PSS", _PYCA_ASYM + "padding.PKCS1v15"}
PY_ENC_PADDING = {_PYCA_ASYM + "padding.OAEP", _PYCA_ASYM + "padding.PKCS1v15"}
PY_ECDSA_ALG, PY_ECDH_ALG = _PYCA_ASYM + "ec.ECDSA", _PYCA_ASYM + "ec.ECDH"
PY_OAEP = _PYCA_ASYM + "padding.OAEP"
PY_DERIVE_EC, PY_PREHASHED, PY_SECP256K1 = (_PYCA_ASYM + "ec.derive_private_key", _PYCA_ASYM + "utils.Prehashed",
                                            _PYCA_ASYM + "ec.SECP256K1")
PY_LOAD_KEY = re.compile(r"^cryptography\.hazmat\.primitives\.serialization\.(?:\w+\.)?load_\w+_(?:private|public)_key$")
# Imports that make a file's signatures part of a standard format verified outside the repository (JWT/JOSE, X.509,
# TLS, SSH, OpenPGP, PKCS#7, XML-DSig, COSE, WebAuthn/FIDO2, PDF signatures). Matched on imported module names, with
# their submodules; any dotted component equal to one of PY_EXTERNAL_FORMAT_PARTS (`google.auth.jwt`) also counts.
PY_EXTERNAL_FORMAT = ("jwt", "jose", "josepy", "authlib", "cryptography.x509", "ssl", "paramiko", "asyncssh",
                      "OpenSSL", "gnupg", "pgpy", "cryptography.hazmat.primitives.serialization.pkcs7",
                      "jwcrypto", "joserfc", "signxml", "cose", "pycose", "fido2", "webauthn", "asn1crypto", "pyhanko",
                      "endesive")
PY_EXTERNAL_FORMAT_PARTS = frozenset({"jwt", "jose"})
# PyCryptodome encryption modules: RSA findings in a file importing one are not a signature site.
PY_CIPHER_MODULES = ("Crypto.Cipher", "Cryptodome.Cipher")
PY_PYCA = "cryptography.hazmat"
_SECP256K1 = re.compile(r"(?i)secp256k1")
SIG_FLAG_RULES = ("RSA_KEYGEN", "ECDSA")
# `resolved` of the findings the signature-site pass adds (`_PySig.sites`: "sign(<qualified alg>)" ...; `loads`: the
# qualified key loader). The first Python pass resolves to qualified names or "import <module>" only.
_SIG_SITE_WHAT = re.compile(r"^(?:sign|verify|encrypt|decrypt|exchange)\(cryptography\.")


def is_sig_site_finding(f: dict) -> bool:
    """Was this finding added by the pyca RSA/ECDSA signature-site pass (`_PySig`)? Such findings are new in this
    scanner version; the post-patch re-scan of Ed25519 and X25519 items leaves them out (aegis/remediate/rescan.py)."""
    what = f.get("resolved") or ""
    return (f.get("parser") == "tree-sitter" and f.get("language") == "Python" and f.get("rule") in SIG_FLAG_RULES
            and bool(_SIG_SITE_WHAT.match(what) or PY_LOAD_KEY.match(what)))


class _PySig:
    """One Python module: its pyca sign/verify sites and RSA encrypt/decrypt and ECDH exchange sites (`sites`;
    only sign/verify sites pull in key loading), the key loading in the functions that hold them
    (`loads`), and the flags per line (`lines`), per file (`file`) and per file for RSA_KEYGEN or ECDSA findings
    only (`file_rsa`, `file_ecdsa`)."""

    def __init__(self, tree, full):
        import ast
        self.ast, self.tree, self.full = ast, tree, full
        funcs = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
        self.scope_of, self.assigned, calls, words = {}, {}, [], set()
        stack = [(tree, tree)]
        while stack:
            node, scope = stack.pop()
            for child in ast.iter_child_nodes(node):
                self.scope_of[child] = scope
                if isinstance(child, (ast.Attribute, ast.Name)):
                    words.add(child.attr if isinstance(child, ast.Attribute) else child.id)
                elif isinstance(child, ast.alias):  # `from ...utils import Prehashed as PH`
                    words.add(child.name.split(".")[-1])
                stack.append((child, child if isinstance(child, funcs) else scope))
                if isinstance(child, ast.Call):
                    calls.append(child)
                elif isinstance(child, (ast.Assign, ast.AnnAssign)) and child.value is not None:
                    for t in (child.targets if isinstance(child, ast.Assign) else [child.target]):
                        if isinstance(t, ast.Name):
                            self.assigned.setdefault((scope, t.id), []).append(child.value)
        calls.sort(key=lambda c: (c.lineno, c.col_offset))
        self.sites, self.loads, self.lines, self.file = [], [], {}, set()
        self.file_rsa, self.file_ecdsa = set(), set()
        self.pyca = False  # imports cryptography.hazmat
        site_rules: dict = {}
        for c in calls:
            attr = c.func.attr if isinstance(c.func, ast.Attribute) else None
            if attr in ("sign", "verify"):
                algs = self._arg_calls(c)
                rule = ("RSA_KEYGEN" if algs & PY_SIG_PADDING else "ECDSA" if PY_ECDSA_ALG in algs else None)
                if rule:
                    alg = sorted(algs & (PY_SIG_PADDING | {PY_ECDSA_ALG}))[0]
                    self.sites.append((c, rule, f"{attr}({alg})"))
                    site_rules.setdefault(self.scope_of[c], set()).add(rule)
                    if "Prehashed" in words and self._mentions(c, self._is_prehashed):
                        self._flag(c, "prehashed")
            elif attr in ("encrypt", "decrypt") and self._arg_calls(c) & PY_ENC_PADDING:
                # a finding of its own, so the flag has somewhere to land when the padding is a name
                self.sites.append((c, "RSA_KEYGEN", f"{attr}({sorted(self._arg_calls(c) & PY_ENC_PADDING)[0]})"))
                self._flag(c, "non_signature")
            if attr in ("encrypt", "decrypt") and len(c.args) == 2 \
                    and not any(isinstance(a, ast.Starred) for a in c.args):
                # RSA encryption's shape (message, padding), whatever the padding is called or wherever it comes
                # from; AEAD (nonce, data, aad) and Fernet (data) calls do not have it.
                self.file_rsa.add("non_signature")
            elif attr == "exchange" and PY_ECDH_ALG in self._arg_calls(c):
                self.sites.append((c, "ECDSA", f"exchange({PY_ECDH_ALG})"))
                self._flag(c, "non_signature")
            fn = full(c.func)
            if fn == PY_ECDSA_ALG and "Prehashed" in words and self._mentions(c, self._is_prehashed):
                self._flag(c, "prehashed")
            if "SECP256K1" in words and self._mentions(c, self._is_secp256k1):
                self._flag(c, "curve_secp256k1")
            if fn == PY_DERIVE_EC and self._exchange_only(c):
                self._flag(c, "non_signature")
        for c in calls:
            fn = full(c.func)
            if fn and PY_LOAD_KEY.match(fn):
                for rule in SIG_FLAG_RULES:
                    if rule in site_rules.get(self.scope_of[c], ()):
                        self.loads.append((c, rule, fn))
        for node in ast.walk(tree):
            if isinstance(node, (ast.Attribute, ast.Name)):
                fq = full(node)
                if fq == PY_SECP256K1:
                    self._flag(node, "curve_secp256k1")
                # Encryption-only / exchange-only algorithms anywhere in the module (an attribute, a helper's return
                # value, an argument): the whole module is held out of the RSA / ECDSA policy (controller ruling).
                elif fq == PY_OAEP:
                    self.file_rsa.add("non_signature")
                elif fq == PY_ECDH_ALG:
                    self.file_ecdsa.add("non_signature")
            if isinstance(node, ast.Import):
                mods = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                mods = [node.module] + [f"{node.module}.{a.name}" for a in node.names]
            else:
                mods = []
            if any(m == p or m.startswith(p + ".") for m in mods for p in PY_EXTERNAL_FORMAT) \
                    or any(PY_EXTERNAL_FORMAT_PARTS.intersection(m.split(".")) for m in mods):
                self.file.add("external_format")
            if any(m == p or m.startswith(p + ".") for m in mods for p in PY_CIPHER_MODULES):
                self.file_rsa.add("non_signature")  # PyCryptodome encryption (PKCS1_OAEP, PKCS1_v1_5)
            if any(m == PY_PYCA or m.startswith(PY_PYCA + ".") for m in mods):
                self.pyca = True
            if isinstance(node, ast.Attribute) and node.attr == "OpenSSH" and (
                    (isinstance(node.value, ast.Name) and node.value.id == "Encoding")
                    or (isinstance(node.value, ast.Attribute) and node.value.attr == "Encoding")):
                self.file.add("external_format")

    def _flag(self, node, flag):
        for ln in range(node.lineno, (getattr(node, "end_lineno", None) or node.lineno) + 1):
            self.lines.setdefault(ln, set()).add(flag)

    def _values(self, expr):
        """The expression, or the values assigned to a bare name in its function or at module level."""
        if isinstance(expr, self.ast.Name):
            scope = self.scope_of.get(expr, self.tree)
            vals = self.assigned.get((scope, expr.id)) or self.assigned.get((self.tree, expr.id))
            if vals:
                return vals
        return [expr]

    def _arg_calls(self, c) -> set:
        """Qualified names of the calls passed as arguments (directly or through a local name)."""
        out = set()
        for a in list(c.args) + [k.value for k in c.keywords]:
            for v in self._values(a):
                if isinstance(v, self.ast.Call):
                    fn = self.full(v.func)
                    if fn:
                        out.add(fn)
        return out

    def _mentions(self, c, pred) -> bool:
        """Does an argument of `c` contain a node satisfying `pred`, directly or through a local name?"""
        for a in list(c.args) + [k.value for k in c.keywords]:
            for n in self.ast.walk(a):
                if pred(n):
                    return True
                if isinstance(n, self.ast.Name):
                    for v in self._values(n):
                        if v is not n and any(pred(m) for m in self.ast.walk(v)):
                            return True
        return False

    def _is_prehashed(self, n) -> bool:
        return isinstance(n, self.ast.Call) and self.full(n.func) == PY_PREHASHED

    def _is_secp256k1(self, n) -> bool:
        return isinstance(n, (self.ast.Attribute, self.ast.Name)) and self.full(n) == PY_SECP256K1

    def _exchange_only(self, c) -> bool:
        """`k = ec.derive_private_key(...)` whose key, in the same function, is used for `.exchange` and never to
        sign (a heuristic: a key passed elsewhere is judged by its uses here)."""
        ast = self.ast
        scope = self.scope_of.get(c)
        parent = next((n for n in ast.walk(scope) if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is c),
                      None)
        if parent is None:
            return False
        targets = [t.id for t in (parent.targets if isinstance(parent, ast.Assign) else [parent.target])
                   if isinstance(t, ast.Name)]
        uses = {n.func.attr for n in ast.walk(scope) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                and isinstance(n.func.value, ast.Name) and n.func.value.id in targets
                and self.scope_of.get(n) is scope}
        return "exchange" in uses and "sign" not in uses


def python_sig_flags(text: str) -> tuple[dict, dict]:
    """(rule -> flags for every finding of that rule in the file, line -> flags for the RSA/ECDSA findings on that
    line; `curve_secp256k1` applies to ECDSA only, which `annotate` enforces). File-wide: `non_pyca` when the file does
    not import cryptography.hazmat, `curve_secp256k1` when secp256k1 is named outside a comment (ledger ruling 16)."""
    import ast
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return {}, {}
    sig = _PySig(tree, _py_resolver(tree))
    file = set(sig.file) if sig.pyca else sig.file | {"non_pyca"}  # the policies cover pyca/cryptography only
    ecdsa = file | sig.file_ecdsa
    if _code_mentions(text, _SECP256K1):  # any library, any spelling: a name, an attribute or a string
        ecdsa = ecdsa | {"curve_secp256k1"}
    return {"RSA_KEYGEN": file | sig.file_rsa, "ECDSA": ecdsa}, sig.lines


def _code_mentions(text: str, rx) -> bool:
    """Does rx match a token of Python source that is not a comment?"""
    import io
    import tokenize
    try:
        return any(t.type != tokenize.COMMENT and rx.search(t.string)
                   for t in tokenize.generate_tokens(io.StringIO(text).readline))
    except (tokenize.TokenError, SyntaxError):
        return bool(rx.search(text))


# ------------------------------------------------------------------------------------------------ C / C++ (OpenSSL, libsodium)
# OpenSSL (also BoringSSL/LibreSSL, same headers) and libsodium/NaCl public APIs. A name counts only in a file that
# includes the library, directly or through the repository's own headers (`#include "ssl.h"` -> <openssl/ssl.h>).
C_INCLUDE_LIBS = [(re.compile(r"(^|/)openssl/"), "openssl"),
                  (re.compile(r"(^|/)(sodium\.h$|sodium/|tweetnacl\.h$|nacl/|crypto_(sign|box|scalarmult)\.h$)"), "sodium")]
_PEM_D2I = r"^(?:PEM_(?:read|write)_(?:bio_)?|d2i_|i2d_)"
# Algorithm selectors: macros and enum values that name the algorithm, wherever they appear in code.
C_OPENSSL_IDENT = {
    "EVP_PKEY_RSA": "RSA_KEYGEN", "EVP_PKEY_RSA_PSS": "RSA_KEYGEN", "RSA_PKCS1_PADDING": "RSA_KEYGEN",
    "RSA_PKCS1_OAEP_PADDING": "RSA_KEYGEN", "RSA_PKCS1_PSS_PADDING": "RSA_KEYGEN", "RSA_F4": "RSA_KEYGEN",
    "NID_rsaEncryption": "RSA_KEYGEN", "NID_sha256WithRSAEncryption": "RSA_KEYGEN",
    "NID_sha1WithRSAEncryption": ["RSA_KEYGEN", "SHA1_MD5"], "NID_md5WithRSAEncryption": ["RSA_KEYGEN", "SHA1_MD5"],
    "EVP_PKEY_EC": "ECDSA", "NID_X9_62_prime256v1": "ECDSA", "NID_X9_62_prime192v1": "ECDSA", "NID_secp224r1": "ECDSA",
    "NID_secp384r1": "ECDSA", "NID_secp521r1": "ECDSA", "NID_secp256k1": "ECDSA", "NID_ecdsa_with_SHA256": "ECDSA",
    "NID_ecdsa_with_SHA1": ["ECDSA", "SHA1_MD5"],
    "EVP_PKEY_ED25519": "ED25519", "EVP_PKEY_ED448": "ED25519", "NID_ED25519": "ED25519", "NID_ED448": "ED25519",
    "EVP_PKEY_X25519": "ECDH_X25519", "EVP_PKEY_X448": "ECDH_X25519", "NID_X25519": "ECDH_X25519",
    "NID_X448": "ECDH_X25519",
    "EVP_PKEY_DH": "DSA_DH", "EVP_PKEY_DHX": "DSA_DH", "EVP_PKEY_DSA": "DSA_DH", "NID_dsa": "DSA_DH",
    "NID_dhKeyAgreement": "DSA_DH", "NID_sha1": "SHA1_MD5", "NID_md5": "SHA1_MD5", "NID_md5_sha1": "SHA1_MD5",
}
C_OPENSSL_HEADER = {"openssl/rsa.h": "RSA_KEYGEN", "openssl/ec.h": "ECDSA", "openssl/ecdsa.h": "ECDSA",
                    "openssl/ecdh.h": "ECDH_X25519", "openssl/dsa.h": "DSA_DH", "openssl/dh.h": "DSA_DH",
                    "openssl/md5.h": "SHA1_MD5"}
# Called functions: (pattern, rule). First match wins.
C_OPENSSL_CALL = [(re.compile(p), r) for p, r in [
    (r"^(?:RSA_(?!F4$)\w+|EVP_RSA_gen|EVP_PKEY_(?:assign|get0|get1|set1)_RSA|EVP_PKEY_CTX_set_rsa_\w+|"
     r"EVP_PKEY_CTX_set0_rsa_\w+)$", "RSA_KEYGEN"),
    (_PEM_D2I + r"(?:RSA|RSAPrivateKey|RSAPublicKey|RSA_PUBKEY)$", "RSA_KEYGEN"),
    (r"^(?:EC_KEY_\w+|ECDSA_\w+|EC_GROUP_new_by_curve_name|EVP_EC_gen|EVP_PKEY_(?:assign|get0|get1|set1)_EC_KEY|"
     r"EVP_PKEY_CTX_set_ec_paramgen_curve_nid)$", "ECDSA"),
    (_PEM_D2I + r"(?:ECPrivateKey|EC_PUBKEY|ECPKParameters)$", "ECDSA"),
    (r"^ECDH_compute_key$", "ECDH_X25519"),
    (r"^(?:DH_\w+|DSA_\w+|EVP_PKEY_(?:assign|get0|get1|set1)_(?:DH|DSA)|EVP_PKEY_CTX_set_(?:dh|dsa)_\w+|"
     r"SSL_CTX_set_tmp_dh|SSL_CTX_set_dh_auto)$", "DSA_DH"),
    (_PEM_D2I + r"(?:DSAPrivateKey|DSA_PUBKEY|DSAparams|DHparams)$", "DSA_DH"),
    (r"^(?:EVP_md5|EVP_sha1|EVP_md5_sha1|EVP_md4|(?:MD5|MD4|SHA1)(?:_Init|_Update|_Final|_Transform)?)$", "SHA1_MD5"),
    (r"^(?:EVP_\w+_ecb|AES_ecb_encrypt)$", "AES_WEAK_ECB"),
    # protocol / format libraries: call sites only (every call here is one)
    (r"^(?:SSL_CTX_new|SSL_new|SSL_connect|SSL_accept|SSL_do_handshake|BIO_new_ssl|BIO_new_ssl_connect|"
     r"SSL_set_fd|SSL_set_bio|SSL_set_tlsext_host_name|SSL_set1_host|"
     r"SSL_CTX_set_cipher_list|SSL_set_cipher_list|SSL_CTX_set_ciphersuites|SSL_CTX_set1_groups_list|"
     r"SSL_CTX_set1_curves_list|SSL_CTX_set_min_proto_version|SSL_CTX_set_max_proto_version|"
     r"(?:SSLv23|SSLv3|TLSv1(?:_[123])?|TLS|DTLSv1(?:_2)?|DTLS)_(?:client_|server_)?method)$", "TLS_CLASSICAL"),
    (r"^(?:X509_\w+|SSL_(?:CTX_)?use_certificate\w*|SSL_get1?_peer_certificate|SSL_CTX_load_verify_locations)$", "X509"),
    (_PEM_D2I + r"X509(?:_REQ|_CRL|_AUX|_PUBKEY)?$", "X509"),
]]
# Name / fetch APIs whose algorithm is a string argument: callee -> (argument index, selector family).
C_OPENSSL_SELECTOR = {"EVP_get_digestbyname": (0, "digest"), "EVP_MD_fetch": (1, "digest"),
                      "EVP_get_cipherbyname": (0, "cipher"), "EVP_CIPHER_fetch": (1, "cipher"),
                      "EVP_PKEY_CTX_new_from_name": (1, "key"), "EVP_PKEY_Q_keygen": (2, "key")}
C_OPENSSL_TYPE = {"RSA": "RSA_KEYGEN", "EC_KEY": "ECDSA", "ECDSA_SIG": "ECDSA", "DH": "DSA_DH", "DSA": "DSA_DH",
                  "DSA_SIG": "DSA_DH", "MD5_CTX": "SHA1_MD5", "SHA_CTX": "SHA1_MD5"}
# libsodium / NaCl: calls only; size helpers (crypto_sign_bytes(), crypto_box_SEALBYTES, ...) are not uses.
C_SODIUM_CALL = [(re.compile(r"^crypto_sign(?:_|$)"), "ED25519"),
                 (re.compile(r"^(?:crypto_box|crypto_scalarmult|crypto_kx)(?:_|$)"), "ECDH_X25519")]
C_SODIUM_SIZE = re.compile(r"_(?:bytes|publickeybytes|secretkeybytes|seedbytes|beforenmbytes|noncebytes|macbytes|"
                           r"sealbytes|scalarbytes|sessionkeybytes|statebytes|messagebytes_max|primitive)$|[A-Z]")
_C_FAMILIES = ("C", "C++", "C/C++ header")


def c_includes(text: str) -> list[str]:
    """Include paths of a C/C++ file (best effort, without a parser): both <...> and "..." forms."""
    return re.findall(r'(?m)^[ \t]*#[ \t]*include[ \t]*[<"]([^>"]+)[>"]', text)


def c_bound_libs(paths: list[str]) -> set[str]:
    return {lib for p in paths for rx, lib in C_INCLUDE_LIBS if rx.search(p)}


def _c_callee(fn):
    """Name of a called free function: `f(..)`, C++ `::f(..)`, else None (methods, namespaced calls)."""
    if fn is None:
        return None
    if fn.type == "identifier":
        return _t(fn)
    if fn.type == "qualified_identifier" and fn.child_by_field_name("scope") is None:
        name = fn.child_by_field_name("name")
        return _t(name) if name is not None and name.type == "identifier" else None
    return None


def _c_call_rule(name: str, libs: set) -> list[str] | None:
    if "openssl" in libs:
        for rx, rule in C_OPENSSL_CALL:
            if rx.search(name):
                return [rule]
    if "sodium" in libs and not C_SODIUM_SIZE.search(name):
        for rx, rule in C_SODIUM_CALL:
            if rx.search(name):
                return [rule]
    return None


def _scan_c(root, ctx, libs=None):
    if libs is None:
        libs = c_bound_libs(c_includes(ctx.text))
    if not libs:
        return
    for n in _walk(root):  # string constants: `#define ALG "sha1"`, `static const char *ALG = "sha1";`
        if n.type == "preproc_include":  # algorithm-specific headers only (ssl.h / x509.h: call sites only)
            path = (_t(n.child_by_field_name("path")) or "").strip('<>"')
            rule = C_OPENSSL_HEADER.get(path)
            if rule:
                ctx.add(n, rule, f"#include <{path}>", "import")
        elif n.type == "preproc_def":
            name, val = n.child_by_field_name("name"), n.child_by_field_name("value")
            m = re.fullmatch(r'\s*"([^"\\]*)"\s*', _t(val)) if val is not None else None
            if name is not None and m:
                ctx.consts[_t(name)] = m.group(1)
        elif n.type == "init_declarator":
            d, v = n.child_by_field_name("declarator"), n.child_by_field_name("value")
            s = _strval(v)
            while d is not None and d.type in ("pointer_declarator", "array_declarator"):
                d = d.child_by_field_name("declarator")
            if s is not None and d is not None and d.type == "identifier":
                ctx.consts[_t(d)] = s
    for n in _walk(root):
        if n.type == "call_expression":
            name = _c_callee(n.child_by_field_name("function"))
            if not name:
                continue
            args_node = n.child_by_field_name("arguments")
            args = args_node.named_children if args_node is not None else []
            if "openssl" in libs and name in C_OPENSSL_SELECTOR:
                i, fam = C_OPENSSL_SELECTOR[name]
                v = ctx.value(args[i]) if i < len(args) else None
                rules = _selector_rules(v, fam) if v else []
                if rules:
                    ctx.add(n, rules[0], f"{name}({v!r})", rules=rules)
                continue
            rules = _c_call_rule(name, libs)
            if rules:
                ctx.add(n, rules[0], name)
        elif n.type == "identifier" and "openssl" in libs and _t(n) in C_OPENSSL_IDENT:
            p = n.parent
            if p is not None and p.type in ("function_declarator", "preproc_def", "preproc_ifdef", "enumerator"):
                continue
            r = C_OPENSSL_IDENT[_t(n)]
            rules = r if isinstance(r, list) else [r]
            ctx.add(n, rules[0], _t(n), rules=rules)
        elif n.type == "type_identifier" and _c_vexing(n):
            # C++ "most vexing parse": `std::unique_ptr<..> p(EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr), ..);`
            # parses as a function declaration whose "parameter types" are really the call and its arguments
            name = _t(n)
            if "openssl" in libs and name in C_OPENSSL_IDENT:
                r = C_OPENSSL_IDENT[name]
                rules = r if isinstance(r, list) else [r]
                ctx.add(n, rules[0], name, rules=rules)
            else:
                rules = _c_call_rule(name, libs)
                if rules:
                    ctx.add(n, rules[0], name)
        elif n.type == "type_identifier" and "openssl" in libs and _t(n) in C_OPENSSL_TYPE:
            ctx.add(n, C_OPENSSL_TYPE[_t(n)], _t(n), "type")


def _c_vexing(n) -> bool:
    """A type_identifier that is a parameter "type" of a function declarator nested in a local declaration's
    parameter list (only possible when C++ parsed constructor arguments as a declaration)."""
    p = n.parent
    if p is None or p.type != "parameter_declaration" or p.child_by_field_name("type") != n:
        return False
    cur = p
    for _ in range(6):
        cur = cur.parent
        if cur is None or cur.type in ("function_definition", "translation_unit", "field_declaration_list"):
            return False
        if cur.type == "declaration" and cur.parent is not None and cur.parent.type == "compound_statement":
            return True
    return False


# ------------------------------------------------------------------------------------------------ C# (.NET)
CS_NS_CRYPTO = "System.Security.Cryptography"
CS_NS_X509 = "System.Security.Cryptography.X509Certificates"
CS_NS_NETSEC = "System.Net.Security"
CS_NS_JWT = "System.IdentityModel.Tokens.Jwt"
CS_NS_IDTOKENS = "Microsoft.IdentityModel.Tokens"
CS_NS_JSONWT = "Microsoft.IdentityModel.JsonWebTokens"
_CS = {  # type name -> (namespace, rule or None when the member decides)
    **{t: (CS_NS_CRYPTO, "RSA_KEYGEN") for t in (
        "RSA", "RSACryptoServiceProvider", "RSACng", "RSAOpenSsl", "RSAParameters", "RSAEncryptionPadding",
        "RSASignaturePadding", "RSAPKCS1SignatureFormatter", "RSAPKCS1SignatureDeformatter",
        "RSAOAEPKeyExchangeFormatter", "RSAOAEPKeyExchangeDeformatter", "RSAPKCS1KeyExchangeFormatter",
        "RSAPKCS1KeyExchangeDeformatter")},
    **{t: (CS_NS_CRYPTO, "ECDSA") for t in ("ECDsa", "ECDsaCng", "ECDsaOpenSsl", "ECParameters", "ECCurve")},
    **{t: (CS_NS_CRYPTO, "ECDH_X25519") for t in ("ECDiffieHellman", "ECDiffieHellmanCng", "ECDiffieHellmanOpenSsl",
                                                   "ECDiffieHellmanPublicKey")},
    **{t: (CS_NS_CRYPTO, "DSA_DH") for t in ("DSA", "DSACryptoServiceProvider", "DSACng", "DSAOpenSsl", "DSAParameters")},
    **{t: (CS_NS_CRYPTO, "SHA1_MD5") for t in ("MD5", "MD5CryptoServiceProvider", "SHA1", "SHA1Managed",
                                                "SHA1CryptoServiceProvider", "SHA1Cng", "HMACMD5", "HMACSHA1")},
    **{t: (CS_NS_CRYPTO, None) for t in ("HashAlgorithmName", "CipherMode", "HashAlgorithm", "CryptoConfig",
                                          "AsymmetricAlgorithm", "Aes", "AesManaged", "AesCng", "AesCryptoServiceProvider",
                                          "SymmetricAlgorithm", "Rijndael", "RijndaelManaged", "TripleDES", "DES")},
    **{t: (CS_NS_X509, "X509") for t in ("X509Certificate2", "X509Certificate", "X509Chain", "X509Store",
                                          "CertificateRequest", "X509CertificateLoader")},
    **{t: (CS_NS_NETSEC, "TLS_CLASSICAL") for t in ("SslStream", "SslClientAuthenticationOptions",
                                                     "SslServerAuthenticationOptions")},
    **{t: (CS_NS_JWT, "JWT_CLASSICAL") for t in ("JwtSecurityTokenHandler", "JwtSecurityToken")},
    "JsonWebTokenHandler": (CS_NS_JSONWT, "JWT_CLASSICAL"),
    **{t: (CS_NS_IDTOKENS, "JWT_CLASSICAL") for t in ("SigningCredentials", "X509SigningCredentials")},
    "RsaSecurityKey": (CS_NS_IDTOKENS, "RSA_KEYGEN"), "ECDsaSecurityKey": (CS_NS_IDTOKENS, "ECDSA"),
    "SecurityAlgorithms": (CS_NS_IDTOKENS, None),
}
CS_SYMMETRIC = {"Aes", "AesManaged", "AesCng", "AesCryptoServiceProvider", "SymmetricAlgorithm", "Rijndael",
                "RijndaelManaged", "TripleDES", "DES"}
CS_SELECTOR_TYPES = {"HashAlgorithm", "CryptoConfig", "AsymmetricAlgorithm"}
# X509Certificate2 extension methods (System.Security.Cryptography.X509Certificates) that return a typed key.
CS_CERT_KEY = {"GetRSAPublicKey": "RSA_KEYGEN", "GetRSAPrivateKey": "RSA_KEYGEN", "GetECDsaPublicKey": "ECDSA",
               "GetECDsaPrivateKey": "ECDSA", "GetDSAPublicKey": "DSA_DH", "GetDSAPrivateKey": "DSA_DH",
               "GetECDiffieHellmanPublicKey": "ECDH_X25519", "GetECDiffieHellmanPrivateKey": "ECDH_X25519"}
# Methods called on a local whose type is a catalogued class (`var rsa = RSA.Create(); rsa.SignData(..)`).
CS_VAR_METHODS = {"SignData", "SignHash", "VerifyData", "VerifyHash", "Encrypt", "Decrypt", "TryEncrypt", "TryDecrypt",
                  "ImportFromPem", "ImportParameters", "ExportParameters", "ImportRSAPrivateKey", "ImportRSAPublicKey",
                  "ImportECPrivateKey", "ImportSubjectPublicKeyInfo", "ImportPkcs8PrivateKey", "ExportRSAPrivateKey",
                  "ExportRSAPublicKey", "ExportECPrivateKey", "ExportSubjectPublicKeyInfo", "ExportPkcs8PrivateKey",
                  "DeriveKeyMaterial", "DeriveKeyFromHash", "DeriveKeyFromHmac", "DeriveRawSecretAgreement",
                  "ComputeHash", "TransformBlock", "TransformFinalBlock", "TryComputeHash", "GenerateKey",
                  "CreateSignature", "VerifySignature", "AuthenticateAsClient", "AuthenticateAsClientAsync",
                  "AuthenticateAsServer", "AuthenticateAsServerAsync", "WriteToken", "ValidateToken",
                  "ValidateTokenAsync", "CreateToken", "CreateEncodedJwt", "ReadJwtToken", "Build", "Verify",
                  "CreateSelfSigned", "CreateSigningRequest"}
CS_ECB_METHODS = {"EncryptEcb", "DecryptEcb", "TryEncryptEcb", "TryDecryptEcb"}
CS_TYPE_FIELDS = {"variable_declaration", "parameter", "property_declaration", "cast_expression", "array_type",
                  "nullable_type", "type_argument_list", "ref_type", "pointer_type"}


def cs_global_usings(text: str) -> list[str]:
    return re.findall(r"(?m)^[ \t]*global[ \t]+using[ \t]+(?!static\b)([\w.]+)[ \t]*;", text)


def _scan_csharp(root, ctx, global_usings=()):
    namespaces = set(global_usings)
    alias_type: dict[str, str] = {}  # `using K = System.Security.Cryptography.RSA;` -> K: RSA
    alias_ns: dict[str, str] = {}    # `using C = System.Security.Cryptography;` -> C: namespace
    for n in _walk(root):
        if n.type == "using_directive":
            names = [c for c in n.named_children if c.type in ("qualified_name", "identifier")]
            if not names or " static " in f" {_t(n)} ":
                continue
            alias = n.child_by_field_name("name")
            target = _t(names[-1])
            if alias is not None:
                head, _, last = target.rpartition(".")
                if last in _CS and _CS[last][0] == head:
                    alias_type[_t(alias)] = last
                else:
                    alias_ns[_t(alias)] = target
            else:
                namespaces.add(target)
        elif n.type == "variable_declarator":  # string constants for selectors
            kids = n.named_children
            if len(kids) >= 2 and kids[0].type == "identifier":
                v = _strval(kids[-1])
                if v is not None:
                    ctx.consts[_t(kids[0])] = v
    if not (namespaces & {CS_NS_CRYPTO, CS_NS_X509, CS_NS_NETSEC, CS_NS_JWT, CS_NS_IDTOKENS, CS_NS_JSONWT}
            or alias_type or alias_ns or "System.Security.Cryptography" in ctx.text or "IdentityModel" in ctx.text):
        return

    def ref(e):
        """Catalogued type name an expression refers to, through usings, aliases or a qualified name; else None."""
        if e is None:
            return None
        if e.type == "generic_name":
            return None
        if e.type == "identifier":
            s = _t(e)
            if s in alias_type:
                return alias_type[s]
            return s if s in _CS and _CS[s][0] in namespaces else None
        if e.type in ("member_access_expression", "qualified_name"):
            q = e.child_by_field_name("expression") or e.child_by_field_name("qualifier")
            nm = _t(e.child_by_field_name("name"))
            if nm in _CS and q is not None:
                qs = _t(q).replace(" ", "")
                qs = alias_ns.get(qs, qs).removeprefix("global::")
                return nm if _CS[nm][0] == qs else None
        if e.type == "alias_qualified_name":
            return ref(e.child_by_field_name("name"))
        return None

    variables: dict[str, str] = {}   # local / parameter / field name -> catalogued type

    def note_var(name_node, tname):
        if name_node is not None and tname:
            variables[_t(name_node)] = tname

    for n in _walk(root):  # pass 1: typed locals, parameters, fields
        if n.type == "variable_declaration":
            t = ref(n.child_by_field_name("type"))
            for d in n.named_children:
                if d.type != "variable_declarator":
                    continue
                kids = d.named_children
                tname = t
                if tname is None and len(kids) >= 2:
                    tname = _cs_creates(kids[-1], ref)
                if kids and kids[0].type == "identifier":
                    note_var(kids[0], tname)
        elif n.type == "parameter":
            note_var(n.child_by_field_name("name"), ref(n.child_by_field_name("type")))
        elif n.type == "assignment_expression":
            left = n.child_by_field_name("left")
            if left is not None and left.type == "identifier":
                note_var(left, _cs_creates(n.child_by_field_name("right"), ref))

    for n in _walk(root):  # pass 2: uses
        if n.type == "invocation_expression":
            fn = n.child_by_field_name("function")
            args_node = n.child_by_field_name("arguments")
            args = [a.named_children[-1] for a in (args_node.named_children if args_node is not None else [])
                    if a.type == "argument" and a.named_children]
            if fn is None or fn.type != "member_access_expression":
                continue
            recv, meth = fn.child_by_field_name("expression"), _t(fn.child_by_field_name("name"))
            t = ref(recv)
            if t is not None:
                ns, rule = _CS[t]
                if t in CS_SELECTOR_TYPES and meth in ("Create", "CreateFromName") and args:
                    v = ctx.value(args[0])
                    rules = _selector_rules(v, "") if v else []
                    if rules:
                        ctx.add(n, rules[0], f"{t}.{meth}({v!r})", rules=rules)
                elif rule:
                    ctx.add(n, rule, f"{t}.{meth}")
                continue
            if meth in CS_CERT_KEY and CS_NS_X509 in namespaces:
                ctx.add(n, CS_CERT_KEY[meth], f"X509Certificate2.{meth}")
                continue
            if recv is not None and recv.type == "identifier" and _t(recv) in variables:
                vt = variables[_t(recv)]
                rule = _CS[vt][1]
                if vt in CS_SYMMETRIC:
                    if meth in CS_ECB_METHODS:
                        ctx.add(n, "AES_WEAK_ECB", f"{vt}.{meth}")
                elif rule and meth in CS_VAR_METHODS:
                    ctx.add(n, rule, f"{vt}.{meth}")
        elif n.type == "object_creation_expression":
            t = ref(n.child_by_field_name("type"))
            if t in ("SigningCredentials", "X509SigningCredentials") and re.search(r"Hmac|HS\d{3}", _t(n)):
                continue  # HMAC-signed tokens are symmetric, not a classical public-key JWT surface
            if t is not None and _CS[t][1]:
                ctx.add(n, _CS[t][1], f"new {t}")
        elif n.type == "member_access_expression":
            p = n.parent
            if p is not None and p.type == "invocation_expression" and p.child_by_field_name("function") == n:
                continue
            recv, nm = n.child_by_field_name("expression"), _t(n.child_by_field_name("name"))
            t = ref(recv)
            if t == "HashAlgorithmName" and nm in ("MD5", "SHA1"):
                ctx.add(n, "SHA1_MD5", f"HashAlgorithmName.{nm}")
            elif t == "CipherMode" and nm == "ECB":
                ctx.add(n, "AES_WEAK_ECB", "CipherMode.ECB")
            elif t == "SecurityAlgorithms" and re.match(r"(Rsa|Ecdsa)", nm):
                ctx.add(n, "JWT_CLASSICAL", f"SecurityAlgorithms.{nm}")
            elif t is not None and _CS[t][1] and _CS[t][1] not in CALL_ONLY_RULES:
                ctx.add(n, _CS[t][1], f"{t}.{nm}")  # RSASignaturePadding.Pss, RSAEncryptionPadding.OaepSHA256
            elif recv is not None and ref(recv.child_by_field_name("expression")) == "ECCurve" \
                    and _t(recv.child_by_field_name("name")) == "NamedCurves":
                ctx.add(n, "ECDSA", f"ECCurve.NamedCurves.{nm}")
        elif n.type in ("identifier", "qualified_name") and n.parent is not None and n.parent.type in CS_TYPE_FIELDS:
            p = n.parent
            if p.type != "type_argument_list" and p.child_by_field_name("type") != n:
                continue
            t = ref(n)
            if t is not None and _CS[t][1] and _CS[t][1] not in CALL_ONLY_RULES:
                ctx.add(n, _CS[t][1], t, "type")


def _cs_creates(e, ref):
    """Type a C# initializer creates: `new RSACryptoServiceProvider()`, `RSA.Create()`, `MD5.Create()`."""
    if e is None:
        return None
    if e.type == "object_creation_expression":
        return ref(e.child_by_field_name("type"))
    if e.type == "invocation_expression":
        fn = e.child_by_field_name("function")
        if fn is not None and fn.type == "member_access_expression" and _t(fn.child_by_field_name("name")) == "Create":
            t = ref(fn.child_by_field_name("expression"))
            return t if t not in CS_SELECTOR_TYPES else None
    return None


SCANNERS = {"Go": _scan_go, "Rust": _scan_rust, "TypeScript": _scan_js, "JavaScript": _scan_js, "Java": _scan_java,
            "C": _scan_c, "C++": _scan_c, "C/C++ header": _scan_c, "C#": _scan_csharp}
# ECDH on NIST curves is both: a line that already has one does not get the other as an additional rule
# (pyca `ec.ECDH()` next to a regex ECDH finding).
SIBLING_RULES = {"ECDSA": "ECDH_X25519", "ECDH_X25519": "ECDSA"}
# Languages whose binding-pass findings are all new: their IDs are numbered after every older finding's (see annotate).
LATE_LANGUAGES = {"C", "C++", "C/C++ header", "C#"}


def _parse(language: str, parsers: dict, text: str, tsx: bool = False):
    data = text.encode("utf-8", "ignore")
    if language == "C/C++ header":  # C++ first (a superset in practice), C when C++ cannot parse it cleanly
        cand = [parsers[k] for k in ("C++", "C") if k in parsers]
        tree = None
        for p in cand:
            tree = p.parse(data)
            if not tree.root_node.has_error:
                return tree
        return tree
    p = parsers.get("TSX" if tsx else language)
    return p.parse(data) if p is not None else None


def detect(text: str, language: str, parsers: dict, tsx: bool = False, env=None) -> "_Ctx":
    """Run the binding pass on one file. env: per-language context resolved across files (C/C++: the libraries the
    file includes, transitively; C#: global usings)."""
    ctx = _Ctx(text)
    if language == "Python":
        _scan_python(text, ctx)
        return ctx
    if language not in SCANNERS:
        return ctx
    tree = _parse(language, parsers, text, tsx)
    if tree is None:
        return ctx
    if language in _C_FAMILIES:
        _scan_c(tree.root_node, ctx, env)
    elif language == "C#":
        _scan_csharp(tree.root_node, ctx, env or ())
    else:
        SCANNERS[language](tree.root_node, ctx)
    return ctx


def detect_text(text: str, language: str, parsers: dict, tsx: bool = False) -> dict[int, tuple[str, str]]:
    """The primary resolution per line (see `detect` for every rule resolved on a line)."""
    return detect(text, language, parsers, tsx).hits


def _c_envs(cache: dict) -> dict[str, set]:
    """rel -> libraries a C/C++ file includes, directly or through headers found in the scanned tree."""
    files = {rel.replace("\\", "/"): text for rel, (text, _c) in cache.items()
             if LANG_OF_EXT.get(os.path.splitext(rel)[1].lower()) in _C_FAMILIES}
    incs = {rel: c_includes(text) for rel, text in files.items()}
    by_base: dict[str, list[str]] = {}
    for rel in files:
        by_base.setdefault(os.path.basename(rel), []).append(rel)

    def resolve(frm, inc):
        cand = os.path.normpath(os.path.join(os.path.dirname(frm), inc)).replace("\\", "/")
        if cand in files:
            return cand
        hits = [r for r in by_base.get(os.path.basename(inc), []) if r == inc or r.endswith("/" + inc)]
        return hits[0] if len(hits) == 1 else None

    edges = {rel: [t for t in (resolve(rel, inc) for inc in incs[rel]) if t and t != rel] for rel in files}

    def libs(rel):
        out, seen, frontier = set(), {rel}, [rel]
        for _depth in range(8):  # bounded, cycle-safe walk over the repository's own headers
            nxt = []
            for r in frontier:
                out |= c_bound_libs(incs[r])
                nxt += [t for t in edges[r] if t not in seen]
                seen.update(edges[r])
            if not nxt:
                break
            frontier = nxt
        return out

    return {rel: libs(rel) for rel in files}


def ts_pass(root: str, cache: dict, existing: list, meta: dict, langs_of: dict) -> tuple[list, dict]:
    """Findings for files already read by the line pass (`cache`: rel -> (text, cls)). Returns (findings, status).

    Per line: the primary resolution is emitted where the line has no finding (as always), or upgrades an existing
    finding of the same rule. Every other rule resolved on the line by a call site or algorithm selector (not an
    import or a bare type mention) is emitted as an additional finding (`multi_rule`). New findings that did not
    exist before (additional rules, C/C++/C#) carry `_id_late`, so annotate numbers their ID ordinals after every
    older finding's: existing IDs cannot shift."""
    from .rules import TNFL_BASE, TNFL_LONG_LIVED
    error = None
    try:
        parsers = _parsers()
    except ImportError as e:  # the Python binding pass (stdlib ast) still runs
        parsers, error = {}, f"{type(e).__name__}: {e}"[:200]
    taken: dict[tuple, dict] = {}
    for f in existing:
        taken.setdefault((f["file"], f["line"]), {})[f["rule"]] = f
    out, missing = [], set()
    c_env = _c_envs(cache) if any(k in parsers for k in ("C", "C++")) else {}
    cs_global = sorted({u for rel, (text, _c) in cache.items() if rel.lower().endswith(".cs")
                        for u in cs_global_usings(text)})
    for rel, (text, _cls) in cache.items():
        ext = os.path.splitext(rel)[1].lower()
        lang = LANG_OF_EXT.get(ext)
        if lang is None or len(text) > MAX_BYTES:
            continue
        need = ("C++", "C") if lang == "C/C++ header" else (lang,)
        if lang != "Python" and not any(k in parsers for k in need):
            missing.add(lang); continue
        env = c_env.get(rel.replace("\\", "/")) if lang in _C_FAMILIES else cs_global if lang == "C#" else None
        try:
            ctx = detect(text, lang, parsers, tsx=ext == ".tsx", env=env)
        except Exception:
            continue
        lines = text.splitlines()

        def emit(ln, rule, what, late, multi):
            if rule not in meta:
                return
            rid, _rx, alg, cat, sev, hndl, rep, fips = meta[rule]
            line = lines[ln - 1] if 0 < ln <= len(lines) else ""
            tnfl = TNFL_BASE.get(rule, False)
            long_lived = tnfl and any(k in (line + " " + rel).lower() for k in TNFL_LONG_LIVED)
            reason = ("Signed evidence trusted today becomes forgeable after CRQC; long-lived context means the forgery "
                      "rewrites history that must still verify past 2035." if long_lived else
                      "Classical signature: forgeable after CRQC for any verifier still accepting it." if tnfl else
                      "Not an authenticity surface (confidentiality/integrity axis instead).")
            f = {"rule": rule, "file": rel, "line": ln, "source": "ast", "parser": "tree-sitter",
                 "resolved": what, "trust_now_forge_later": tnfl,
                 "tnfl_horizon": "long-lived" if long_lived else ("standard" if tnfl else "n/a"), "tnfl_reason": reason,
                 "language": langs_of.get(ext, lang), "algorithm": alg, "category": cat, "severity": sev,
                 "harvest_now_decrypt_later": hndl, "replacement": rep, "standard": fips,
                 "snippet": line.strip()[:160]}
            if multi:
                f["multi_rule"] = True
            if late:
                f["_id_late"] = True
            out.append(f)
            return f

        late_lang = lang in LATE_LANGUAGES
        for ln in sorted(set(ctx.hits) | set(ctx.all)):
            primary = ctx.hits.get(ln)
            here = dict(taken.get((rel, ln), {}))
            resolved = [(r, w, k) for r, w, k in ctx.all.get(ln, [])]
            if here:
                # upgrade existing findings whose rule is proven by a resolved call/type in code (IDs unchanged)
                cands = ([(primary[0], primary[1], "sig" if ln in ctx.late else
                           "import" if primary[1].startswith(("import ", "use ")) else "call")]
                         if primary else []) + resolved
                for r, w, k in cands:
                    # "sig" sites only add findings: upgrading an existing one would change its evidence
                    if k not in ("import", "sig") and r in here and not here[r].get("ts_resolved"):
                        here[r]["ts_resolved"] = w
            elif primary:
                f = emit(ln, primary[0], primary[1], late_lang or ln in ctx.late, False)
                if f is not None:
                    here[primary[0]] = f
            if not here:
                continue
            for r, w, k in resolved:  # every other rule a call site or selector resolves on this line
                # Older languages: call sites and selectors only (a bare `X509EncodedKeySpec` next to
                # `getInstance("EC")` is not a second use). C/C++/C#: also includes and types, because the regex
                # claims their lines with words the binding pass knows are wrong (`#include <openssl/rsa.h>` -> TLS,
                # `ECDiffieHellmanPublicKey` -> DSA_DH), and every finding there is new anyway.
                eligible = k in ("call", "sig") or late_lang
                if eligible and r not in here and SIBLING_RULES.get(r) not in here:
                    f = emit(ln, r, w, True, True)
                    if f is not None:
                        here[r] = f
    status = {"status": "unavailable" if error else "ok" if not missing else "partial",
              "languages": sorted((set(parsers) - {"TSX"}) | {"Python"}), "findings": len(out)}
    if error:
        status["error"] = error
    if missing:
        status["missing_grammars"] = sorted(missing)
    return out, status
