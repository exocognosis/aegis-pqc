"""Non-code detection: dependency manifests, TLS configuration and PEM objects.

These are places a migration engineer must look at, but they are not code a patch migrates: a dependency on
`ed25519-dalek`, an nginx `ssl_ecdh_curve X25519`, a certificate in `certs/`. Every finding here carries the
`non_code` context flag, so the planner lists it as unplanned (inventoried and ranked, never a remediation target).

- Manifests are matched by exact file name; a dependency counts only if the package's sole purpose is a
  quantum-vulnerable primitive (general-purpose crypto libraries such as `cryptography` or `ring` are not listed:
  their use is found in code). A dependency alone is below the confirmed threshold; it is corroborated (and
  confirmed) when code in the same language has a confirmed finding of the same rule.
- Cargo features: a transport crate that has TLS switched on (`tokio-tungstenite` with `native-tls`, `reqwest` with its
  default features) is a TLS finding on its own, because the feature compiles a TLS stack in.
- TLS configuration: directive keys of nginx/Apache, HAProxy, Envoy and Kubernetes Ingress files.
- PEM: certificates and keys, parsed with `cryptography` when available to name the key algorithm; also PEM blocks
  embedded in source files.

Finding IDs use the same scheme as code findings (aegis/findings.finding_id) with symbol `<file>`."""
from __future__ import annotations

import os
import re

from .findings import confidence, finding_id, is_confirmed, is_test_like_path, is_test_path, normalize_text

NON_CODE_SOURCES = ("manifest", "config", "pem")

# ---------------------------------------------------------------- manifests
# package name (lower-case, normalised) -> rule. Only packages whose purpose is the vulnerable primitive itself.
_PY = {"ecdsa": "ECDSA", "rsa": "RSA_KEYGEN", "pyjwt": "JWT_CLASSICAL", "python-jose": "JWT_CLASSICAL",
       "jwcrypto": "JWT_CLASSICAL", "pynacl": "ED25519", "ed25519": "ED25519", "pyopenssl": "X509",
       "coincurve": "ECDSA", "fastecdsa": "ECDSA", "starkbank-ecdsa": "ECDSA", "x25519": "ECDH_X25519"}
_GO = {"github.com/golang-jwt/jwt": "JWT_CLASSICAL", "github.com/dgrijalva/jwt-go": "JWT_CLASSICAL",
       "github.com/lestrrat-go/jwx": "JWT_CLASSICAL", "github.com/go-jose/go-jose": "JWT_CLASSICAL",
       "gopkg.in/square/go-jose.v2": "JWT_CLASSICAL", "github.com/square/go-jose": "JWT_CLASSICAL",
       "github.com/decred/dcrd/dcrec/secp256k1": "ECDSA", "github.com/btcsuite/btcd/btcec": "ECDSA",
       "github.com/oasisprotocol/curve25519-voi": "ED25519"}
_RS = {"rsa": "RSA_KEYGEN", "ecdsa": "ECDSA", "p256": "ECDSA", "p384": "ECDSA", "p521": "ECDSA", "k256": "ECDSA",
       "secp256k1": "ECDSA", "ed25519-dalek": "ED25519", "ed25519": "ED25519", "x25519-dalek": "ECDH_X25519",
       "jsonwebtoken": "JWT_CLASSICAL", "jwt-simple": "JWT_CLASSICAL", "josekit": "JWT_CLASSICAL",
       "md-5": "SHA1_MD5", "md5": "SHA1_MD5", "sha1": "SHA1_MD5", "sha-1": "SHA1_MD5", "sha1_smol": "SHA1_MD5",
       "ecb": "AES_WEAK_ECB", "dsa": "DSA_DH", "rustls": "TLS_CLASSICAL", "native-tls": "TLS_CLASSICAL",
       "tokio-rustls": "TLS_CLASSICAL", "x509-parser": "X509", "x509-cert": "X509", "rcgen": "X509"}
_NPM = {"jsonwebtoken": "JWT_CLASSICAL", "jose": "JWT_CLASSICAL", "jwks-rsa": "JWT_CLASSICAL",
        "express-jwt": "JWT_CLASSICAL", "jwt-decode": "JWT_CLASSICAL", "node-jose": "JWT_CLASSICAL",
        "node-rsa": "RSA_KEYGEN", "elliptic": "ECDSA", "@noble/secp256k1": "ECDSA", "secp256k1": "ECDSA",
        "tweetnacl": "ED25519", "@noble/ed25519": "ED25519", "ed25519": "ED25519", "md5": "SHA1_MD5",
        "sha1": "SHA1_MD5", "@peculiar/x509": "X509", "pkijs": "X509"}
_MVN = {"jjwt": "JWT_CLASSICAL", "jjwt-api": "JWT_CLASSICAL", "jjwt-impl": "JWT_CLASSICAL",
        "jjwt-jackson": "JWT_CLASSICAL", "java-jwt": "JWT_CLASSICAL", "nimbus-jose-jwt": "JWT_CLASSICAL",
        "jose4j": "JWT_CLASSICAL"}

MANIFEST_LANG = {"Cargo.toml": "Rust", "go.mod": "Go", "package.json": "TypeScript", "pom.xml": "Java",
                 "build.gradle": "Java", "build.gradle.kts": "Java", "pyproject.toml": "Python", "Pipfile": "Python"}


def _manifest_kind(fn: str) -> str | None:
    if fn in MANIFEST_LANG:
        return fn
    if re.fullmatch(r"requirements[\w.-]*\.(txt|in)", fn):
        return "requirements"
    return None


def _norm_py(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _manifest_hits(kind: str, lines: list[str]):
    """Yield (line_no, rule, package) for each catalogued dependency declaration."""
    in_deps = array = False
    for i, raw in enumerate(lines, 1):
        line = raw.split("#", 1)[0] if kind in ("requirements", "Cargo.toml", "pyproject.toml", "Pipfile") else raw
        s = line.strip()
        if not s:
            continue
        if kind == "requirements":
            m = re.match(r"([A-Za-z0-9][A-Za-z0-9._-]*)", s)
            if m and not s.startswith("-") and _norm_py(m.group(1)) in _PY:
                yield i, _PY[_norm_py(m.group(1))], m.group(1)
        elif kind in ("pyproject.toml", "Pipfile"):
            # Only dependency declarations: PEP 621 `dependencies = [...]` / optional-dependencies arrays,
            # Poetry and Pipfile dependency tables. Never [project] name, URLs or other metadata.
            if s.startswith("["):
                in_deps = bool(re.match(r"\[(?:project\.optional-dependencies|tool\.poetry\.(?:[\w.-]+\.)?dependencies|"
                                        r"(?:dev-)?packages|dependency-groups)\]", s))
                array = False
                continue
            if re.match(r"(?:dependencies|[\w-]+)\s*=\s*\[", s) and (s.startswith("dependencies") or in_deps):
                array = True
            if array or (s.startswith(('"', "'")) and in_deps):
                for m in re.finditer(r"""["']([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:[<>=!~;,\s]|["'])""", s):
                    if _norm_py(m.group(1)) in _PY:
                        yield i, _PY[_norm_py(m.group(1))], m.group(1); break
                if "]" in s and not re.search(r"\[[^\]]*\]", s.split("=", 1)[-1].replace("[", "", 1)):
                    array = False if s.rstrip().endswith("]") else array
            elif in_deps:
                m = re.match(r"([A-Za-z0-9][A-Za-z0-9._-]*)\s*=", s)
                if m and _norm_py(m.group(1)) in _PY:
                    yield i, _PY[_norm_py(m.group(1))], m.group(1)
        elif kind == "Cargo.toml":
            if s.startswith("["):
                in_deps = bool(re.match(r"\[(?:[\w.-]+\.)?(?:dev-|build-)?dependencies(?:\.([\w-]+))?\]", s))
                m = re.match(r"\[(?:[\w.-]+\.)?(?:dev-|build-)?dependencies\.([\w-]+)\]", s)
                if m and m.group(1).lower() in _RS:
                    yield i, _RS[m.group(1).lower()], m.group(1)
                continue
            m = re.match(r"([A-Za-z0-9_-]+)\s*=", s)
            if in_deps and m and m.group(1).lower() in _RS:
                yield i, _RS[m.group(1).lower()], m.group(1)
        elif kind == "go.mod":
            m = re.match(r"(?:require\s+)?([\w.-]+\.[a-z]{2,}/[\w./-]+?)(?:/v\d+)?\s+v\d", s)
            if m:
                mod = m.group(1)
                hit = next((r for k, r in _GO.items() if mod == k or mod.startswith(k + "/")), None)
                if hit:
                    yield i, hit, mod
        elif kind == "package.json":
            m = re.match(r'"((?:@[\w.-]+/)?[\w.-]+)"\s*:\s*"', s)
            if m and m.group(1).lower() in _NPM:
                yield i, _NPM[m.group(1).lower()], m.group(1)
        elif kind == "pom.xml":
            m = re.search(r"<artifactId>\s*([\w.-]+)\s*</artifactId>", s)
            if m and m.group(1).lower() in _MVN:
                yield i, _MVN[m.group(1).lower()], m.group(1)
        elif kind.startswith("build.gradle"):
            m = re.search(r"""["'][\w.-]+:([\w.-]+):""", s)
            if m and m.group(1).lower() in _MVN:
                yield i, _MVN[m.group(1).lower()], m.group(1)


# ---------------------------------------------------------------- TLS enabled through Cargo features
_RS_TLS_BY_DEFAULT = {"reqwest", "ureq"}  # their default features include TLS
_CARGO_TABLE = re.compile(r"\[(?P<owner>.+\.)?(?P<kind>dev-|build-)?dependencies(?:\.(?P<crate>[\w-]+))?\]$")


def _tls_feature(name: str) -> bool:
    words = re.split(r"[-_]", name.lower())
    return bool({"tls", "rustls"} & set(words)) and words[0] != "no"


def _cargo_entries(lines: list[str]):
    """Yield (line_no, table header, key, value) for each entry of a Cargo.toml; a value may span lines. A
    `[dependencies.<crate>]` table is one entry whose key is None and whose value is the whole table body."""
    header, key, value, start = "", None, "", 0
    for i, raw in enumerate(lines, 1):
        s = raw.split("#", 1)[0].strip()
        if not s:
            continue
        if key is not None:  # inside an unfinished value
            value += " " + s
        elif s.startswith("["):
            if header and (m := _CARGO_TABLE.match(header)) and m["crate"]:
                yield start, header, None, value
            header, value, start = s, "", i
            continue
        elif (m := _CARGO_TABLE.match(header)) and m["crate"]:
            value += " " + s
            continue
        elif "=" in s:
            key, value = (x.strip() for x in s.split("=", 1))
            start = i
        else:
            continue
        if value.count("[") <= value.count("]") and value.count("{") <= value.count("}"):
            yield start, header, key, value
            key, value = None, ""
    if (m := _CARGO_TABLE.match(header)) and m["crate"]:
        yield start, header, None, value


def _cargo_tls_hits(lines: list[str]):
    """Yield (line_no, rule, what, evidence) for each dependency that has TLS switched on through its features.

    A normal dependency is `manifest_tls_feature`. A dev- or build-dependency, and a feature of this crate that turns
    TLS on in a dependency, may not be in the shipped build: those stay `manifest_dependency` (needs review)."""
    for line, header, key, value in _cargo_entries(lines):
        if header == "[features]":
            on = [f for f in re.findall(r"""["']([^"']+)["']""", value) if "/" in f and _tls_feature(f.split("/", 1)[1])]
            if on:
                yield line, "TLS_CLASSICAL", f"feature {key} enables {', '.join(on)}", "manifest_dependency"
            continue
        table = _CARGO_TABLE.match(header)
        if not table:
            continue
        key = table["crate"] or key
        if "." in key:  # `reqwest.workspace = true`: reported where the workspace defines it
            continue
        renamed = re.search(r"""\bpackage\s*=\s*["']([\w-]+)["']""", value)
        crate = (renamed.group(1) if renamed else key).lower()
        if crate in _RS:  # the crate itself is already a finding; for rustls its features say what it offers
            if crate == "rustls" and not table["kind"]:
                if "prefer-post-quantum" in value:
                    yield line, "TLS_CLASSICAL", "rustls with prefer-post-quantum", "manifest_dependency+hybrid"
                elif re.search(r"\bdefault[-_]features\s*=\s*false", value):
                    yield line, "TLS_CLASSICAL", "rustls without prefer-post-quantum", "manifest_tls_feature"
            continue
        listed = re.search(r"\bfeatures\s*=\s*\[([^\]]*)\]", re.sub(r"\bdefault[-_]features\b", "default", value))
        on = [f for f in re.findall(r"""["']([^"']+)["']""", listed.group(1) if listed else "") if _tls_feature(f)]
        if not on and crate in _RS_TLS_BY_DEFAULT and not re.search(
                r"\bdefault[-_]features\s*=\s*false|\bworkspace\s*=\s*true", value):
            on = ["default features"]
        if on:
            yield (line, "TLS_CLASSICAL", f"{crate} with {', '.join(on)}",
                   "manifest_dependency" if table["kind"] else "manifest_tls_feature")


# ---------------------------------------------------------------- TLS configuration
_CFG_EXT = (".conf", ".cfg", ".yaml", ".yml")
_CURVE = re.compile(r"x25519|prime256v1|secp\d+r1|p-?256|p-?384|p-?521", re.I)
_CFG_KEYS = [
    # nginx / Apache
    re.compile(r"^\s*(ssl_ecdh_curve|ssl_protocols|ssl_ciphers|ssl_certificate|ssl_certificate_key|ssl_conf_command|"
               r"ssl_prefer_server_ciphers|ssl_trusted_certificate|ssl_client_certificate|SSLProtocol|SSLCipherSuite|"
               r"SSLCertificateFile|SSLCertificateKeyFile|SSLOpenSSLConfCmd)\b(.*)"),
    # HAProxy
    re.compile(r"^\s*(ssl-default-bind-ciphers|ssl-default-bind-ciphersuites|ssl-default-bind-options|"
               r"ssl-default-bind-curves|ssl-default-server-curves|ssl-default-server-ciphers|ssl-default-server-options|bind\s+\S+\s+ssl\b|server\s+\S+\s+\S+\s+ssl\b)(.*)"),
    # Envoy (YAML keys)
    re.compile(r"^\s*-?\s*(common_tls_context|tls_certificates|ecdh_curves|cipher_suites|tls_minimum_protocol_version|"
               r"tls_maximum_protocol_version)\s*:(.*)"),
]
_K8S_TLS = re.compile(r"^\s*(tls)\s*:\s*$|^\s*(\S*(?:ssl|tls)\S*)\s*:\s*(.*)$")


_PQ_GROUP = re.compile(r"mlkem", re.I)  # a list that already offers a hybrid ML-KEM group is remediated


def _yaml_list(lines: list[str], i: int) -> str:
    """The `- item` lines that follow line i (1-based), joined; stops at the first line that is not a list item."""
    items = []
    for raw in lines[i:]:
        m = re.match(r"^\s*-\s*(.*)$", raw.split("#", 1)[0])
        if not m:
            break
        items.append(m.group(1))
    return ",".join(items)


def _config_hits(fn: str, lines: list[str]):
    text = "\n".join(lines)
    is_yaml = fn.endswith((".yaml", ".yml"))
    k8s = is_yaml and re.search(r"^kind:\s*(Ingress|Gateway|IngressRoute)\b", text, re.M)
    for i, raw in enumerate(lines, 1):
        line = raw.split("#", 1)[0]
        if not line.strip():
            continue
        for rx in _CFG_KEYS:
            m = rx.match(line)
            if m:
                key, val = m.group(1), m.group(2) if m.lastindex and m.lastindex >= 2 else ""
                groups = val
                if key.lower() == "ecdh_curves" and not val.strip():
                    groups = _yaml_list(lines, i)  # block list: the groups are on the following `- item` lines
                rule = ("ECDH_X25519" if key.lower() in ("ssl_ecdh_curve", "ecdh_curves", "ssl-default-bind-curves",
                                                         "ssl-default-server-curves")
                        and (_CURVE.search(val) or not val.strip()) and not _PQ_GROUP.search(groups)
                        else "TLS_CLASSICAL")
                yield i, rule, key
                break
        else:
            if k8s:
                m = _K8S_TLS.match(line)
                if m and (m.group(1) or "ingress.kubernetes.io" in (m.group(2) or "") or (m.group(2) or "").startswith("ssl")):
                    yield i, "TLS_CLASSICAL", (m.group(1) or m.group(2))


# ---------------------------------------------------------------- PEM
_PEM_EXT = (".pem", ".crt", ".cer", ".cert", ".pub", ".key")
_PEM_BEGIN = re.compile(r"-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?(?:PRIVATE KEY|PUBLIC KEY)|CERTIFICATE|"
                        r"X509 CRL|CERTIFICATE REQUEST|NEW CERTIFICATE REQUEST)-----")


def _key_rule(key) -> tuple[str, str] | None:
    import warnings
    with warnings.catch_warnings():  # touching `dh` classes warns that FFDH is deprecated; we only classify keys
        warnings.simplefilter("ignore")
        from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, ed25519, rsa, x25519
        table = ((rsa.RSAPublicKey, "RSA_KEYGEN", "RSA"), (rsa.RSAPrivateKey, "RSA_KEYGEN", "RSA"),
                 (ec.EllipticCurvePublicKey, "ECDSA", "EC"), (ec.EllipticCurvePrivateKey, "ECDSA", "EC"),
                 (ed25519.Ed25519PublicKey, "ED25519", "Ed25519"), (ed25519.Ed25519PrivateKey, "ED25519", "Ed25519"),
                 (x25519.X25519PublicKey, "ECDH_X25519", "X25519"), (x25519.X25519PrivateKey, "ECDH_X25519", "X25519"),
                 (dsa.DSAPublicKey, "DSA_DH", "DSA"), (dsa.DSAPrivateKey, "DSA_DH", "DSA"),
                 (dh.DHPublicKey, "DSA_DH", "DH"))
    for cls, rule, name in table:
        if isinstance(key, cls):
            return rule, name
    return None


def _pem_hits(lines: list[str], require_parse: bool = False):
    """Yield (line_no, rule, description) for each PEM block (BEGIN line)."""
    i = 0
    while i < len(lines):
        m = _PEM_BEGIN.search(lines[i])
        if not m:
            i += 1; continue
        kind = m.group(1)
        end = next((j for j in range(i + 1, min(len(lines), i + 400)) if "-----END " in lines[j]), None)
        block = "\n".join(x.strip().strip("\"',") for x in lines[i:(end or i) + 1])
        block = block[block.index("-----BEGIN"):] if "-----BEGIN" in block else block
        rule, desc = None, kind
        try:
            from cryptography import x509
            from cryptography.hazmat.primitives import serialization
            data = block.encode()
            if kind == "CERTIFICATE":
                cert = x509.load_pem_x509_certificate(data)
                kr = _key_rule(cert.public_key())
                rule, desc = "X509", f"certificate ({kr[1] if kr else 'unknown'} key)"
            elif kind == "PUBLIC KEY" or kind.endswith("PUBLIC KEY"):
                kr = _key_rule(serialization.load_pem_public_key(data))
                rule, desc = (kr[0], f"{kr[1]} public key") if kr else (None, kind)
            elif "PRIVATE KEY" in kind and "ENCRYPTED" not in kind and "OPENSSH" not in kind:
                kr = _key_rule(serialization.load_pem_private_key(data, password=None))
                rule, desc = (kr[0], f"{kr[1]} private key") if kr else (None, kind)
        except Exception:
            rule = None
        if rule is None and require_parse:
            i = (end or i) + 1; continue
        if rule is None:  # header fallback (unparsed or no cryptography)
            rule = {"CERTIFICATE": "X509", "RSA PUBLIC KEY": "RSA_KEYGEN", "RSA PRIVATE KEY": "RSA_KEYGEN",
                    "EC PRIVATE KEY": "ECDSA", "DSA PRIVATE KEY": "DSA_DH", "X509 CRL": "X509",
                    "CERTIFICATE REQUEST": "X509", "NEW CERTIFICATE REQUEST": "X509"}.get(kind)
        if rule:
            yield i + 1, rule, desc
        i = (end or i) + 1


# ---------------------------------------------------------------- driver
def candidate(fn: str) -> str | None:
    """Which non-code scanner handles this file name, if any."""
    if _manifest_kind(fn):
        return "manifest"
    if fn.lower().endswith(_PEM_EXT):
        return "pem"
    if fn.lower().endswith(_CFG_EXT) or fn in ("nginx.conf", "haproxy.cfg", "httpd.conf"):
        return "config"
    return None


def scan_file(rel: str, text: str, kind: str, rules_meta: dict) -> list[dict]:
    lines = text.splitlines()
    fn = os.path.basename(rel)
    if kind == "manifest":
        mk = _manifest_kind(fn)
        hits, lang, ev = _manifest_hits(mk, lines), MANIFEST_LANG.get(mk, "Python"), "manifest_dependency"
    elif kind == "pem":
        hits, lang, ev = _pem_hits(lines), "Config", "pem_parsed"
    else:
        hits, lang, ev = _config_hits(fn.lower(), lines), "Config", "config_key"
    out = [_finding(rel, ln, rule, what, lines, lang, ev, kind, rules_meta) for ln, rule, what in hits]
    if fn == "Cargo.toml":
        tls = list(_cargo_tls_hits(lines))
        known = {(ln, rule) for ln, rule, _what, _ev in tls}  # the closer reading of a line replaces the plain one
        out = [f for f in out if (f["line"], f["rule"]) not in known]
        for ln, rule, what, tls_ev in tls:
            tls_ev, _, hybrid = tls_ev.partition("+")
            out.append({**_finding(rel, ln, rule, what, lines, lang, tls_ev, kind, rules_meta), "_hybrid": bool(hybrid)})
    return out


def embedded_pem(rel: str, text: str, language: str, rules_meta: dict, taken: set) -> list[dict]:
    """PEM blocks inside source files (pinned certificates, test keys); skipped on lines that already have a finding."""
    if "-----BEGIN" not in text:
        return []
    lines = text.splitlines()
    return [_finding(rel, ln, rule, what, lines, language, "pem_parsed", "pem", rules_meta)
            for ln, rule, what in _pem_hits(lines, require_parse=True) if (rel, ln) not in taken
            and not re.match(r"\s*(#|//|\*|/\*)", lines[ln - 1])]


def _finding(rel, ln, rule, what, lines, lang, ev, source, meta):
    rid, _rx, alg, cat, sev, hndl, rep, fips = meta[rule]
    line = lines[ln - 1] if 0 < ln <= len(lines) else ""
    return {"rule": rule, "file": rel, "line": ln, "source": source, "trust_now_forge_later": False,
            "tnfl_horizon": "n/a", "tnfl_reason": f"Non-code {source} finding: {what}.", "language": lang,
            "algorithm": alg, "category": cat, "severity": sev, "harvest_now_decrypt_later": hndl,
            "replacement": rep, "standard": fips, "snippet": line.strip()[:160], "_what": what, "_evidence": ev}


def annotate_non_code(findings: list[dict]) -> None:
    """IDs, evidence, flags and confidence for non-code findings. Call after code findings are annotated: a
    manifest dependency is corroborated by a confirmed code finding of the same rule in the same language."""
    code_rules = {(f["rule"], _family(f.get("language", ""))) for f in findings
                  if f.get("source") not in NON_CODE_SOURCES and is_confirmed(f)
                  and not {"test", "test_like"} & set(f.get("context_flags", ()))}
    seen: dict[tuple, int] = {}
    for f in sorted((f for f in findings if f.get("source") in NON_CODE_SOURCES),
                    key=lambda x: (x["file"], x["line"], x["rule"])):
        ev = f.pop("_evidence"); what = f.pop("_what")
        evidence = [ev]
        if ev == "manifest_dependency" and (f["rule"], _family(f["language"])) in code_rules:
            evidence.append("code_corroborated")
        path = f["file"].replace("\\", "/")
        text_key = normalize_text(f["snippet"]) or what
        key = (f["rule"], path, "<file>", text_key)
        ordinal = seen.get(key, 0); seen[key] = ordinal + 1
        flags = (["already_hybrid"] if f.pop("_hybrid", False) else []) + ["non_code"] + (["test"] if is_test_path(path) else ["test_like"] if is_test_like_path(path) else [])
        f["id"] = finding_id(f["rule"], path, "<file>", text_key, ordinal)
        f["symbol"] = "<file>"
        f["matched_text"] = text_key
        f["evidence"] = sorted(evidence)
        f["context_flags"] = sorted(flags)
        f["confidence"] = confidence(evidence, flags)


def _family(lang: str) -> str:
    return "JS" if lang in ("TypeScript", "JavaScript") else lang

