"""Deterministic-first remediation: try a template refactorer before asking the model.

The template refactorers (`aegis/refactor*.py`: PY-ED25519-001, PY-X25519-001, GO-ED25519-001, GO-X25519-001,
RS-ED25519-001) migrate services shaped like the reference examples. When a work item's anchor findings all match
one of those patterns and its directory has that shape, the template's source-file output becomes a candidate
patch. It goes through exactly the same guards as a model patch: the guarded diff applier, the lost-findings and
scope checks, the dependency phase, the existing tests, then differential tests and the patch-derived mutation gate.
Any failure falls back to the model with the normal budget.

Only source files are taken from a template. Its own tests and its `reference/` copy of the original are not:
the model still writes the differential tests the gate judges. Manifests are not rewritten either: dependencies
are declared and added by the dependency phase, as for a model patch.

Templates fit example-shaped services only, so most real work items fall through to the model; that is expected.
Provenance is recorded as a leaf with `provider: "rule:<pattern id>"` and no prompt hash."""
from __future__ import annotations

import difflib
import hashlib
import os
import tempfile
from dataclasses import dataclass

# Versions the dependency phase adds when the template's code needs them (same pins as the reference fixtures).
GO_CIRCL = ("go", "github.com/cloudflare/circl", "v1.6.5")
RS_DEPS = (("crates", "ml-dsa", "0.1"), ("crates", "sha2", "0.10"))
RS_AWSLC = (("crates", "aws-lc-rs", "1.20"),)
PY_PQC = ("pypi", "pqcrypto", "1.0.0")


@dataclass(frozen=True)
class RuleCandidate:
    pattern: str
    files: dict          # repo-relative path -> new content (source files only)
    new_dependencies: tuple
    template_sha3: str   # SHA3-256 over the canonical candidate (paths + contents), recorded in provenance


def _read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def _py_ed25519(root, d, staged=False):
    from ..refactor import refactor_py_ed25519
    with tempfile.TemporaryDirectory() as td:
        out = os.path.join(td, "out")
        refactor_py_ed25519(os.path.join(root, d), out, staged=staged)
        # Staged: the signer lives in the orchestrator-installed helper, so only token_service.py is written.
        files = {f: _read(os.path.join(out, f)) for f in (("token_service.py",) if staged else ("hybrid_signer.py", "token_service.py"))}
    return files, (PY_PQC,)


def _py_x25519(root, d):
    from ..refactor_kex import refactor_py_x25519
    with tempfile.TemporaryDirectory() as td:
        out = os.path.join(td, "out")
        refactor_py_x25519(os.path.join(root, d), out)
        files = {f: _read(os.path.join(out, f)) for f in ("hybrid_kex.py", "key_exchange.py")}
    return files, (PY_PQC,)


def _go_ed25519(root, d):
    # Not refactor_go_ed25519 itself: it runs `go mod tidy` on the host (network). Same shape check, same output.
    from ..go_template import HYBRID_GO, LIB_GO
    src = _read(os.path.join(root, d, "token_service.go"))
    if "crypto/ed25519" not in src or "TokenService" not in src:
        raise ValueError("pattern GO-ED25519-001 not found")
    return {"hybrid.go": HYBRID_GO, "token_service.go": LIB_GO}, (GO_CIRCL,)  # dropped for the stdlib backend


def _go_x25519(root, d):
    from ..go_template import HYBRID_KEX_GO, KEX_LIB_GO
    src = _read(os.path.join(root, d, "key_exchange.go"))
    if "crypto/ecdh" not in src or "type KeyExchange struct" not in src:
        raise ValueError("pattern GO-X25519-001 not found")
    return {"hybrid_kex.go": HYBRID_KEX_GO, "key_exchange.go": KEX_LIB_GO}, ()


def _rs_ed25519(root, d):
    # Not refactor_rs_ed25519 itself: it rewrites Cargo.toml wholesale, which the manifest rules reject.
    from ..rs_template import HYBRID_RS, LIB_RS
    crate = d[:-4].rstrip("/") if d == "src" or d.endswith("/src") else d
    src = _read(os.path.join(root, crate, "src", "lib.rs"))
    if "ed25519_dalek" not in src or "TokenService" not in src:
        raise ValueError("pattern RS-ED25519-001 not found")
    pre = (crate + "/") if crate else ""
    return {"src/hybrid.rs": HYBRID_RS, "src/lib.rs": LIB_RS}, RS_DEPS, pre


TEMPLATES = {"PY-ED25519-001": _py_ed25519, "PY-X25519-001": _py_x25519,
             "GO-ED25519-001": _go_ed25519, "GO-X25519-001": _go_x25519, "RS-ED25519-001": _rs_ed25519}


_LANG = {".py": "Python", ".go": "Go", ".rs": "Rust"}


def _dependencies(deps, provider):
    """The template's dependencies for the chosen backends."""
    from .. import providers
    if providers.for_language(provider, "Python") == "openssl":
        deps = tuple(("pypi", "cryptography", providers.CRYPTOGRAPHY_MIN) if d == PY_PQC else d for d in deps)
    if providers.for_language(provider, "Go") == "stdlib":
        deps = tuple(d for d in deps if d != GO_CIRCL)
    return RS_AWSLC if deps == RS_DEPS and providers.for_language(provider, "Rust") == "aws-lc-rs" else deps


def candidate(root: str, item, eligibility: dict | None, staged: bool = False,
              security_level: str = "L3", crypto_provider: str = "pqcrypto") -> RuleCandidate | None:
    """The template candidate for this item, or None when no template applies (different pattern, mixed
    patterns, or a directory not shaped like the template's reference service). security_level renders the
    template for that NIST level (aegis/levels.py; identity at L3)."""
    from .. import providers
    findings = (eligibility or {}).get("findings") or []
    patterns = {f.get("pattern") for f in findings if f.get("role", "anchor") == "anchor" and f.get("pattern")}
    if len(patterns) != 1:
        return None
    (pattern,) = patterns
    fn = TEMPLATES.get(pattern)
    if fn is None:
        return None
    d = item.directory or ""
    try:
        res = fn(root, d, staged=True) if staged and fn is _py_ed25519 else fn(root, d)
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    files, deps = res[0], res[1]
    prefix = res[2] if len(res) > 2 else ((d + "/") if d else "")
    try:
        files = {prefix + rel: providers.source(_LANG[os.path.splitext(rel)[1]], text, security_level, crypto_provider) for rel, text in files.items()}
    except ValueError:  # e.g. the openssl provider has no ML-KEM-512: no template; the model gets the item
        return None
    deps = _dependencies(deps, crypto_provider)
    h = hashlib.sha3_256()
    for rel in sorted(files):
        h.update(rel.encode() + b"\0" + files[rel].encode() + b"\0")
    dep_dicts = tuple({"ecosystem": e, "name": n, "version": v} for e, n, v in deps)
    return RuleCandidate(pattern, files, dep_dicts, h.hexdigest())


def unified_diff(root: str, files: dict) -> str:
    """A git-apply-able unified diff (a/ b/ prefixes, `--- /dev/null` for new files) from the tree to `files`."""
    out = []
    for rel in sorted(files):
        path = os.path.join(root, rel)
        new = files[rel]
        old = _read(path) if os.path.exists(path) else None
        if old == new:
            continue
        a = old.splitlines(keepends=True) if old is not None else []
        b = new.splitlines(keepends=True)
        if a and not a[-1].endswith("\n"):
            a[-1] += "\n"
        if b and not b[-1].endswith("\n"):
            b[-1] += "\n"
        frm = f"a/{rel}" if old is not None else "/dev/null"
        out.extend(difflib.unified_diff(a, b, fromfile=frm, tofile=f"b/{rel}", n=3))
    return "".join(out)


def proposal(item, cand: RuleCandidate, diff: str) -> dict:
    """The same proposal shape a model patch has, so the guarded applier checks it identically."""
    return {"work_item": item.id, "diff": diff, "touches": sorted(cand.files), "new_dependencies": list(cand.new_dependencies),
            "key_material_changes": [], "api_preserved": True,
            "rationale": f"deterministic template {cand.pattern}"}


def leaf(item, cand: RuleCandidate) -> dict:
    """Provenance leaf for a rule patch (same list as model inference leaves, so it is Merkle-committed and signed)."""
    return {"work_item": item.id, "op": "propose_patch", "provider": f"rule:{cand.pattern}", "model_requested": "",
            "model_answered": "", "schema_id": "", "prompt_sha3": None, "response_sha3": cand.template_sha3,
            "redactions": 0}
