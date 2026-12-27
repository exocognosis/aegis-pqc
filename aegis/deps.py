"""Dependency resolution for a target repository: phase (a) of a two-phase sandbox run.

Tests run with no network (phase b), so the repository's declared Python
dependencies are resolved first, with network, into a content-addressed cache:

1. ``plan_dependencies(tree)`` reads the manifests at the repository root
   (``uv.lock`` > ``poetry.lock`` > ``requirements*.txt`` + static
   ``pyproject.toml`` dependencies) and turns them into one normalized
   requirements file. It never executes repository code: no ``setup.py``, no
   build backend, no ``pip install .``. Anything that would need code execution
   or would let the repository pick where packages come from (``-e``, VCS/URL/path
   requirements, ``--index-url``/``--extra-index-url``/``--find-links``, dynamic
   ``pyproject`` dependencies) is refused with a ``ManifestError``, with two exceptions that need no code
   execution: a self-reference (``.``, ``.[extra]``, ``-e .``) expands to the project's static
   ``[project].dependencies`` plus the named extras (refused when pyproject.toml is missing, has no [project] table, or those are dynamic; ``-e`` or a path to
   anywhere else stays refused), and a bare section header such as ``[options]`` is skipped and recorded.
   Only ``requirements.txt`` and test-type files (``test|tests|testing|dev|ci`` in the name) are read; other
   ``requirements-*.txt`` are listed as ``skipped_sources``, and only test-type dependency groups are installed.
2. ``resolve(plan, runner, ...)`` installs that file into a staging directory in a
   container *with* network, where only the generated file is mounted (never the
   repository tree), wheels only (``--only-binary=:all:``, so no sdist build code
   runs), from an operator-chosen index, with ``--require-hashes --no-deps`` when
   the lock carries hashes. The staging directory is then atomically renamed into
   ``<cache_root>/<cache_key>``. The cache key covers the requirements, the index,
   the pip flags and the image digest, so reruns skip phase (a).
3. The resolved set ``[{name, version, hash}]`` and its SHA3-256 go into the run
   record and the signed bundle subject. ``mode`` says how much that hash pins:
   ``locked-hashes`` (every file hash-pinned by the lock), ``pinned`` (top-level
   ``==`` pins, transitive set resolved at run time) or ``unpinned-resolved``.

Resolution must happen once per run, from the pristine repository copy, before any
patch: a model-written manifest must never reach a networked container.
"""
from __future__ import annotations

import glob
import hashlib
import json
import os
import re
import secrets
import shutil
import sys
import tempfile
import tomllib
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit

from .attest import canonical_json

RESOLVER_VERSION = "1"
DEFAULT_INDEX = "https://pypi.org/simple"
PYPI_FILES_HOST = "files.pythonhosted.org"
GIB = 1024 ** 3
DEFAULT_RESOLVE_MAX_BYTES = 2 * GIB   # decision 7: hard cap per resolve
DEFAULT_CACHE_MAX_BYTES = 20 * GIB    # decision 7: LRU-evict the cache above this total
PIP_FLAGS = ("--isolated", "--no-input", "--disable-pip-version-check", "--no-cache-dir", "--progress-bar", "off",
             "--only-binary=:all:")
HASHED_FLAGS = ("--require-hashes", "--no-deps")  # complete lock files only

# requirements files considered at the repo root (and in requirements/): requirements.txt, plus files whose name carries
# a test-type token. Everything else (-integrations, -gpu, -docs, ...) is listed in DepPlan.skipped_sources.
_REQ_TEST_TOKENS = frozenset(("test", "tests", "testing", "dev", "ci"))
_SELF_REF = re.compile(r"^\.(?:/)?(?:\[([A-Za-z0-9._,\s-]*)\])?$")  # ., ./, .[a,b], ./[a]
_SECTION_HEADER = re.compile(r"^\[[^\[\]]*\]$")                     # "[options]"-style line in a requirements file
LOCKFILES = ("uv.lock", "poetry.lock")
_TEST_EXTRAS = ("test", "tests", "testing", "dev", "develop")
_NAME = r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"
_REQ_LINE = re.compile(rf"^\s*({_NAME})\s*(\[[A-Za-z0-9._,\s-]*\])?\s*([<>=!~][^;]*)?\s*(;.*)?$")
# requirement-file options a repository may use; everything else (index/link/editable/no-binary...) is refused
_SAFE_OPTS = ("--hash", "--prefer-binary")


class ManifestError(Exception):
    """The repository's manifests cannot be resolved safely (the run HOLDs with this reason)."""


class ResolveError(Exception):
    """Phase (a) ran and failed (the run HOLDs with this reason)."""


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def redact_url(url: str) -> str:
    """Drop userinfo (user:token@) from an index URL before it is recorded anywhere."""
    p = urlsplit(url)
    if p.username is None and p.password is None:
        return url
    host = p.hostname or ""
    if p.port:
        host += f":{p.port}"
    return urlunsplit((p.scheme, host, p.path, p.query, p.fragment))


def _redact_text(text: str, url: str) -> str:
    p = urlsplit(url)
    for secret in (p.password, p.username):
        if secret:
            text = text.replace(secret, "***")
    return text


@dataclass(frozen=True)
class DepPlan:
    sources: tuple[str, ...]  # manifest paths (relative to repo root) that were read
    manifest_sha3: str        # SHA3-256 over sorted (path, SHA3-256(content)) of those manifests
    requirements: str         # normalized requirements text handed to pip
    constraints: str          # normalized constraints text ("" if none)
    mode: str                 # locked-hashes | pinned | unpinned-resolved
    skipped_sources: tuple[str, ...] = ()  # requirements files that exist but are not test-type (not read)
    skipped_lines: tuple[str, ...] = ()    # "file:line: text" lines skipped (section headers)


@dataclass
class ResolvedDeps:
    plan: DepPlan
    site_dir: str             # host path, mounted read-only at /deps/site in phase (b)
    packages: list            # [{name, version, hash}]
    resolved_sha3: str
    site_tree_sha3: str
    cache_key: str
    index_url: str            # redacted
    image_id: str
    cached: bool = False
    extra: dict = field(default_factory=dict)
    lock: object = field(default=None, repr=False, compare=False)  # shared lock: the entry is in use

    def release(self):
        """Drop the in-use lock so the entry may be evicted. Call when the run that uses it is over."""
        if self.lock is not None:
            _unlock(self.lock)
            self.lock = None

    def record(self) -> dict:
        return {"status": "resolved", "cached": self.cached, "mode": self.plan.mode, "sources": list(self.plan.sources),
                "skipped_sources": list(self.plan.skipped_sources), "skipped_lines": list(self.plan.skipped_lines),
                "manifest_sha3": self.plan.manifest_sha3, "index_url": self.index_url, "image_id": self.image_id,
                "cache_key": self.cache_key, "resolved_sha3": self.resolved_sha3,
                "site_tree_sha3": self.site_tree_sha3, "packages": self.packages}

    def subject(self) -> dict:
        """The part bound into the signed bundle subject."""
        return {"mode": self.plan.mode, "manifest_sha3": self.plan.manifest_sha3,
                "resolved_sha3": self.resolved_sha3, "package_count": len(self.packages)}


# --------------------------------------------------------------------------- manifests -> requirements

def _sha3(b: bytes) -> str:
    return hashlib.sha3_256(b).hexdigest()


def _read(root: str, rel: str) -> bytes:
    path = os.path.join(root, rel)
    if os.path.islink(path) or not _inside(root, path):
        # a symlinked manifest could carry a host file into the networked resolve phase
        raise ManifestError(f"{rel}: manifest is a symlink or outside the repository")
    with open(path, "rb") as fh:
        return fh.read()


def _inside(root: str, path: str) -> bool:
    root, path = os.path.realpath(root), os.path.realpath(path)
    return path == root or path.startswith(root + os.sep)


_VERSION = re.compile(r"^[A-Za-z0-9.+!_-]{1,64}$")
_HASH = re.compile(r"^(sha256:[0-9a-f]{64}|sha384:[0-9a-f]{96}|sha512:[0-9a-f]{128})$")


def _check_field(value, kind: str, pattern, where: str) -> str:
    """Values copied from lock files into requirement lines must not be able to inject pip options or lines."""
    if not isinstance(value, str) or not pattern.match(value):
        raise ManifestError(f"{where}: invalid {kind} {str(value)[:60]!r}")
    return value


def _check_marker(marker, where: str):
    if marker is None:
        return None
    if not isinstance(marker, str) or "--" in marker or any(c in marker for c in "\r\n\\#"):
        raise ManifestError(f"{where}: invalid environment marker {str(marker)[:60]!r}")
    return marker


def _check_requirement(req: str, where: str) -> str:
    req = req.strip()
    low = req.lower()
    if "--" in req or any(c in req for c in "\r\n"):
        raise ManifestError(f"{where}: requirement '{req[:80]}' carries options; only --hash is allowed, after it")
    if "://" in req or " @ " in req or "@" in req.split(";")[0] or low.startswith(("git+", "hg+", "svn+", "bzr+", "file:")):
        raise ManifestError(f"{where}: direct URL/VCS requirement '{req[:80]}' is not allowed (packages come only from the index)")
    if req.startswith((".", "/", "~")) or "\\" in req:
        raise ManifestError(f"{where}: local path requirement '{req[:80]}' is not allowed")
    if not _REQ_LINE.match(req):
        raise ManifestError(f"{where}: cannot parse requirement '{req[:80]}'")
    return req


def _logical_lines(text: str):
    buf = ""
    for raw in text.splitlines():
        line = raw.rstrip()
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        buf += line
        yield buf
        buf = ""
    if buf:
        yield buf


def _parse_req_file(root: str, rel: str, seen: set, reqs: list, cons: list, sources: list, ctx: "_Ctx",
                    constraint: bool = False):
    if rel in seen:
        return
    seen.add(rel)
    path = os.path.join(root, rel)
    if os.path.islink(path) or not _inside(root, path) or not os.path.isfile(path):
        raise ManifestError(f"{rel}: requirements file is a symlink, missing, or outside the repository")
    sources.append(rel)
    for n, line in enumerate(_logical_lines(_read(root, rel).decode("utf-8", "replace")), 1):
        line = re.sub(r"(^|\s)#.*$", "", line).strip()
        if not line:
            continue
        where = f"{rel}:{n}"
        if line.startswith("-"):
            opt, _, arg = line.partition(" ")
            opt, eq, val = opt.partition("=")
            arg = (val if eq else arg).strip()
            if opt in ("-r", "--requirement", "-c", "--constraint"):
                inc = os.path.normpath(os.path.join(os.path.dirname(rel), arg))
                _parse_req_file(root, inc, seen, reqs, cons, sources, ctx, constraint or opt in ("-c", "--constraint"))
                continue
            if opt in ("-e", "--editable") and not constraint and _SELF_REF.match(arg):
                ctx.expand_self(arg, where, reqs, sources)
                continue
            if opt in _SAFE_OPTS and opt != "--hash":
                continue
            raise ManifestError(f"{where}: option '{opt}' is not allowed in a resolved manifest "
                                "(index, link, editable and build options are set by the operator, never by the repository)")
        if _SECTION_HEADER.match(line):
            ctx.skipped_lines.append(f"{where}: {line[:80]}")
            continue
        if not constraint and _SELF_REF.match(line):
            ctx.expand_self(line, where, reqs, sources)
            continue
        # split requirement from per-line options (--hash=...)
        parts = re.split(r"\s+(?=--)", line)
        req, opts = parts[0], parts[1:]
        for o in opts:
            if not o.startswith("--hash"):
                raise ManifestError(f"{where}: option '{o.split('=')[0]}' is not allowed on a requirement line")
        _check_requirement(req, where)
        hashes = [_check_field(o.split("=", 1)[1].strip() if "=" in o else "", "hash", _HASH, where) for o in opts]
        (cons if constraint else reqs).append((req, hashes))


def _has_test_token(name: str) -> bool:
    stem = name[:-4] if name.endswith(".txt") else name
    return bool(_REQ_TEST_TOKENS & set(re.split(r"[^a-z0-9]+", stem.lower())))


def _requirement_files(root: str) -> tuple[list[str], list[str]]:
    """(considered, skipped) requirements files at the root and in requirements/."""
    cand = [f for f in sorted(os.listdir(root)) if f.endswith(".txt") and "requirements" in f.lower()]
    sub = os.path.join(root, "requirements")
    if os.path.isdir(sub) and _inside(root, sub):
        cand += [f"requirements/{f}" for f in sorted(os.listdir(sub)) if f.endswith(".txt")]
    cand = [p for p in cand if os.path.isfile(os.path.join(root, p))]
    keep = [p for p in cand if p == "requirements.txt" or _has_test_token(os.path.basename(p))]
    return keep, [p for p in cand if p not in keep]


def _load_pyproject(root: str) -> dict | None:
    if not os.path.isfile(os.path.join(root, "pyproject.toml")):
        return None
    try:
        return tomllib.loads(_read(root, "pyproject.toml").decode())
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as e:
        raise ManifestError(f"pyproject.toml: not valid TOML ({e})") from None


def _refuse_dynamic(proj: dict):
    if set(proj.get("dynamic") or ()) & {"dependencies", "optional-dependencies"}:
        raise ManifestError("pyproject.toml: dependencies are dynamic; resolving them would execute the build backend "
                            "(commit a lock file or requirements file)")


class _Ctx:
    """Per-plan state for requirements-file parsing: skipped lines and the once-only self-reference expansion."""

    def __init__(self, data: dict | None):
        self.data = data
        self.skipped_lines: list[str] = []
        self._base_done = False
        self._extras_done: set[str] = set()

    def expand_self(self, target: str, where: str, reqs: list, sources: list):
        """`.`/`-e .[extras]` -> the project's static dependencies plus the named extras' items (pip would build it)."""
        m = _SELF_REF.match(target)
        if self.data is None:
            raise ManifestError(f"{where}: self-reference '{target}' but pyproject.toml is missing")
        proj = self.data.get("project")
        if not isinstance(proj, dict):
            raise ManifestError(f"{where}: self-reference '{target}' but pyproject.toml has no [project] table")
        _refuse_dynamic(proj)
        optional = {normalize(k): v for k, v in (proj.get("optional-dependencies") or {}).items()}
        for e in (x.strip() for x in (m.group(1) or "").split(",")):
            if e and normalize(e) not in optional:  # pip only warns about an unknown extra
                self.skipped_lines.append(f"{where}: unknown extra '{e}' in self-reference")
        # a [project] table without `dependencies` (and not dynamic) means zero runtime dependencies
        if "pyproject.toml" not in sources:
            sources.append("pyproject.toml")
        todo = [] if self._base_done else list(proj.get("dependencies") or ())
        self._base_done = True  # the base dependencies are added once; extras are added once per name
        for e in (x.strip() for x in (m.group(1) or "").split(",")):
            if e and normalize(e) in optional and normalize(e) not in self._extras_done:
                self._extras_done.add(normalize(e))
                todo += optional[normalize(e)]
        for r in todo:
            reqs.append((_check_requirement(r, f"{where} (pyproject.toml)"), []))


def _pyproject_reqs(data: dict | None) -> list[str]:
    if data is None:
        return []
    proj = data.get("project") or {}
    _refuse_dynamic(proj)
    reqs = list(proj.get("dependencies") or ())
    for extra, items in (proj.get("optional-dependencies") or {}).items():
        if normalize(extra) in _TEST_EXTRAS:
            reqs += list(items)
    groups = {normalize(k): v for k, v in (data.get("dependency-groups") or {}).items()}

    def expand(name, stack=()):
        name = normalize(name)
        if name in stack:
            raise ManifestError(f"pyproject.toml: dependency group cycle at '{name}'")
        out = []
        for item in groups.get(name) or ():
            if isinstance(item, dict) and "include-group" in item:
                out += expand(item["include-group"], stack + (name,))
            elif isinstance(item, str):
                out.append(item)
        return out
    for g in groups:
        if g in _TEST_EXTRAS:  # other groups (windows, docs, ...) are not needed by the tests; test groups pull in their includes
            reqs += expand(g)
    if not reqs and (data.get("tool") or {}).get("poetry", {}).get("dependencies"):
        poetry_deps = {k for k in data["tool"]["poetry"]["dependencies"] if k.lower() != "python"}
        if poetry_deps:
            raise ManifestError("pyproject.toml: Poetry dependencies without poetry.lock cannot be resolved "
                                "without Poetry (commit poetry.lock)")
    return reqs


def _edge_markers(edges: list[tuple[str, str | None]]) -> dict[str, str | None]:
    """name -> OR of incoming edge markers, or None if any edge is unconditional. pip evaluates the result
    inside the sandbox image, so markers are never evaluated on the host."""
    acc: dict[str, list] = {}
    for name, marker in edges:
        acc.setdefault(normalize(name), []).append(marker)
    out = {}
    for name, ms in acc.items():
        out[name] = None if any(m is None for m in ms) else " or ".join(f"({m})" for m in sorted(set(ms)))
    return out


def _locked_line(name: str, version: str, hashes: list[str], marker: str | None, where: str) -> str:
    _check_field(name, "package name", re.compile(rf"^{_NAME}$"), where)
    _check_field(version, "version", _VERSION, where)
    hashes = [_check_field(h, "hash", _HASH, where) for h in hashes]
    marker = _check_marker(marker, where)
    if not hashes:
        raise ManifestError(f"{name} {version}: the lock file has no wheel for it; building an sdist would execute "
                            "its build code, so it is not resolved")
    line = f"{name}=={version}"
    if marker:
        line += f" ; {marker}"
    return line + "".join(f" --hash={h}" for h in sorted(set(hashes)))


def _from_uv_lock(root: str) -> list[str]:
    try:
        data = tomllib.loads(_read(root, "uv.lock").decode())
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as e:
        raise ManifestError(f"uv.lock: not valid TOML ({e})") from None
    pkgs = data.get("package") or []
    edges = []
    for p in pkgs:
        deps = list(p.get("dependencies") or ())
        for d in (p.get("optional-dependencies") or {}).values():
            deps += d
        for d in (p.get("dev-dependencies") or {}).values():
            deps += d
        edges += [(d["name"], d.get("marker")) for d in deps if isinstance(d, dict) and "name" in d]
    markers = _edge_markers(edges)
    lines = []
    for p in pkgs:
        src = p.get("source") or {}
        if "editable" in src or "virtual" in src:
            continue  # the project itself (or a workspace member): its code is the code under test
        if set(src) & {"git", "url", "path", "directory"}:
            kind = next(iter(set(src) & {"git", "url", "path", "directory"}))
            raise ManifestError(f"uv.lock: {p.get('name')} comes from a {kind} source; only index packages are resolved")
        hashes = [w["hash"] for w in p.get("wheels") or () if w.get("hash")]
        lines.append(_locked_line(p.get("name"), p.get("version"), hashes, markers.get(normalize(str(p.get("name")))),
                                  "uv.lock"))
    return lines


def _from_poetry_lock(root: str) -> list[str]:
    try:
        data = tomllib.loads(_read(root, "poetry.lock").decode())
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as e:
        raise ManifestError(f"poetry.lock: not valid TOML ({e})") from None
    pkgs = data.get("package") or []
    edges = []
    for p in pkgs:
        for name, spec in (p.get("dependencies") or {}).items():
            specs = spec if isinstance(spec, list) else [spec]
            for s in specs:
                edges.append((name, s.get("markers") if isinstance(s, dict) else None))
    markers = _edge_markers(edges)
    lines = []
    for p in pkgs:
        if p.get("optional"):
            continue
        src = p.get("source") or {}
        if src.get("type") in ("git", "directory", "file", "url"):
            raise ManifestError(f"poetry.lock: {p.get('name')} comes from a {src['type']} source; only index packages are resolved")
        m = p.get("markers")
        if isinstance(m, dict):
            vals = sorted(set(v for v in m.values() if isinstance(v, str)))
            m = " or ".join(f"({v})" for v in vals) if vals and len(vals) == len(m) else None
        elif not isinstance(m, str):
            m = markers.get(normalize(str(p.get("name"))))
        hashes = [f["hash"] for f in p.get("files") or () if f.get("file", "").endswith(".whl") and f.get("hash")]
        lines.append(_locked_line(p.get("name"), p.get("version"), hashes, m, "poetry.lock"))
    return lines


_PY_CLAUSE = re.compile(r"^\s*(~=|===|==|!=|<=|>=|<|>)\s*([0-9]+(?:\.[0-9]+)*)(\.\*)?\s*$")


def requires_python(root: str) -> str | None:
    """The interpreter range the project declares: uv.lock's requires-python, else pyproject's
    [project].requires-python. None when neither says."""
    for read in (lambda: tomllib.loads(_read(root, "uv.lock").decode()) if os.path.isfile(os.path.join(root, "uv.lock"))
                 else None,
                 lambda: (_load_pyproject(root) or {}).get("project")):
        try:
            data = read()
        except (tomllib.TOMLDecodeError, UnicodeDecodeError, ManifestError):
            continue
        spec = (data or {}).get("requires-python")
        if isinstance(spec, str) and spec.strip():
            return spec.strip()[:100]
    return None


def python_satisfies(spec: str, version: str) -> bool | None:
    """Whether interpreter version ("3.12.7") is inside spec (">=3.13", ">=3.10,<4", "~=3.11", "==3.12.*").
    None when either cannot be read: the caller then lets pip decide, never HOLDs on a guess."""
    def tup(v):
        return tuple(int(x) for x in v.split("."))
    try:
        have = tup(version.strip())
    except ValueError:
        return None
    for clause in spec.split(","):
        m = _PY_CLAUSE.match(clause)
        if not m:
            return None
        op, want, star = m.group(1), tup(m.group(2)), bool(m.group(3))
        if star and op not in ("==", "!="):
            return None
        n = max(len(want), len(have))
        a, b = have + (0,) * (n - len(have)), want + (0,) * (n - len(want))  # PEP 440 zero padding
        prefix = have[:len(want)] + (0,) * max(0, len(want) - len(have)) == want
        ok = {"==": prefix if star else a == b, "===": a == b, "!=": not prefix if star else a != b,
              ">=": a >= b, ">": a > b, "<=": a <= b, "<": a < b,
              "~=": len(want) >= 2 and a >= b and have[:len(want) - 1] == want[:-1]}[op]
        if not ok:
            return False
    return True


def plan_dependencies(root: str) -> DepPlan | None:
    """Read the manifests at the repository root. None when the repository declares no dependencies."""
    sources: list[str] = []
    cons_lines: list[str] = []
    skipped: list[str] = []
    skipped_lines: list[str] = []
    if os.path.isfile(os.path.join(root, "uv.lock")):
        sources, lines, mode = ["uv.lock"], _from_uv_lock(root), "locked-hashes"
    elif os.path.isfile(os.path.join(root, "poetry.lock")):
        sources, lines, mode = ["poetry.lock"], _from_poetry_lock(root), "locked-hashes"
    else:
        reqs: list = []
        cons: list = []
        seen: set = set()
        data = _load_pyproject(root)
        ctx = _Ctx(data)
        keep, skip = _requirement_files(root)
        for rel in keep:
            _parse_req_file(root, rel, seen, reqs, cons, sources, ctx)
        skipped = [p for p in skip if p not in sources]  # a skipped file pulled in with -r is read, so not skipped
        skipped_lines = ctx.skipped_lines
        py = _pyproject_reqs(data)
        if data is not None and py:
            if "pyproject.toml" not in sources:
                sources.append("pyproject.toml")
            reqs += [(_check_requirement(r, "pyproject.toml"), []) for r in py]
        reqs = list(dict.fromkeys((r, tuple(h)) for r, h in reqs))  # each requirement once
        reqs = [(r, list(h)) for r, h in reqs]
        if not reqs:
            return None
        hashed = [bool(h) for _, h in reqs]
        if any(hashed) and not all(hashed):
            missing = next(r for r, h in reqs if not h)
            raise ManifestError(f"requirements are partially hash-pinned ('{missing[:60]}' has no --hash); pip refuses "
                                "mixed hash mode: hash every requirement or none")
        if all(hashed):
            if any("==" not in r for r, _ in reqs):
                raise ManifestError("hash-pinned requirements must all be pinned with '=='")
            mode = "locked-hashes"
        else:
            mode = "pinned" if all(re.search(r"===?", r) for r, _ in reqs) else "unpinned-resolved"
        lines = [r + "".join(f" --hash={h}" for h in hs) for r, hs in reqs]
        cons_lines = [r for r, _ in cons]
    if not lines:
        return None
    digest = _sha3(canonical_json(sorted([s, _sha3(_read(root, s))] for s in sources)))
    return DepPlan(tuple(sources), digest, "\n".join(lines) + "\n", "\n".join(cons_lines) + ("\n" if cons_lines else ""), mode,
                   tuple(skipped), tuple(skipped_lines))


# --------------------------------------------------------------------------- phase (a)

def site_tree_sha3(root: str) -> str:
    """SHA3-256 over every file in the installed site (bytecode included: Python loads it)."""
    h = hashlib.sha3_256()
    for d, dirs, files in os.walk(root):
        dirs.sort()
        for f in sorted(files + [x for x in dirs if os.path.islink(os.path.join(d, x))]):
            p = os.path.join(d, f)
            rel = os.path.relpath(p, root).replace("\\", "/")
            data = ("link:" + os.readlink(p)).encode() if os.path.islink(p) else open(p, "rb").read()
            h.update(rel.encode() + b"\0" + hashlib.sha3_256(data).digest())
    return h.hexdigest()


def pip_argv(plan: DepPlan, index_url: str) -> list[str]:
    """Arguments after `python -m pip`, with container paths under /deps."""
    argv = ["install", *PIP_FLAGS, "--target", "/deps/site", "--index-url", index_url,
            "--report", "/deps/report.json", "-r", "/deps/in/requirements.txt"]
    if plan.constraints:
        argv += ["-c", "/deps/in/constraints.txt"]
    if plan.mode == "locked-hashes":
        # --no-deps only for a complete lock; for a hand-written hashed requirements file pip's hash mode
        # must itself refuse a missing transitive dependency.
        argv += list(HASHED_FLAGS) if plan.sources[0] in LOCKFILES else ["--require-hashes"]
    return argv


def cache_key(plan: DepPlan, index_url: str, image_id: str) -> str:
    return _sha3(canonical_json({"resolver": RESOLVER_VERSION, "requirements": plan.requirements,
                                 "constraints": plan.constraints, "index": index_url, "image": image_id,
                                 "pip": pip_argv(plan, "<index>")}))


def _packages_from_report(path: str) -> list[dict]:
    with open(path) as fh:
        rep = json.load(fh)
    out = []
    for item in rep.get("install") or ():
        md, di = item.get("metadata") or {}, item.get("download_info") or {}
        ai = di.get("archive_info") or {}
        hashes = ai.get("hashes") or {}
        h = f"sha256:{hashes['sha256']}" if "sha256" in hashes else (ai.get("hash") or "").replace("=", ":", 1)
        out.append({"name": normalize(md.get("name", "")), "version": md.get("version", ""), "hash": h})
    return sorted(out, key=lambda p: (p["name"], p["version"]))


def resolved_set_sha3(packages: list[dict]) -> str:
    return _sha3(canonical_json(packages))


def default_cache_root() -> str:
    return os.environ.get("AEGIS_DEPS_CACHE") or os.path.join(os.path.expanduser("~"), ".cache", "aegis", "deps")


# --------------------------------------------------------------------------- cache: locks, size, eviction

try:
    import fcntl
except ImportError:  # no flock (Windows): entries are never evicted, which is safe
    fcntl = None

LOCK_FILE = ".lock"   # flock target; its mtime is the entry's last use (LRU order)


def _lock(cdir: str, exclusive: bool = False, block: bool = True):
    """Open and flock <cdir>/.lock. Returns the fd, or None if the entry is gone or (non-blocking) busy."""
    try:
        fd = os.open(os.path.join(cdir, LOCK_FILE), os.O_RDONLY)
    except OSError:
        return None
    if fcntl is None:
        if exclusive:
            os.close(fd)
            return None
        return fd
    try:
        fcntl.flock(fd, (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | (0 if block else fcntl.LOCK_NB))
        return fd
    except OSError:
        os.close(fd)
        return None


def _unlock(fd):
    try:
        os.close(fd)  # closing the descriptor releases the flock
    except OSError:
        pass


def tree_size(root: str) -> int:
    """Bytes on disk under root (lstat sizes; files vanishing mid-walk are ignored)."""
    total = 0
    for d, dirs, files in os.walk(root):
        for f in files + [x for x in dirs if os.path.islink(os.path.join(d, x))]:
            try:
                total += os.lstat(os.path.join(d, f)).st_size
            except OSError:
                pass
    return total


def _fmt(n: int) -> str:
    return f"{n / GIB:.2f} GiB" if n >= GIB / 10 else f"{n / 1024 ** 2:.1f} MiB"


def _take_entry(cache_root: str, cdir: str) -> bool:
    """Remove an entry, but only if no run holds it (exclusive non-blocking lock). False if it is in use."""
    if not os.path.exists(os.path.join(cdir, LOCK_FILE)):
        if os.path.exists(cdir):  # pre-quota entry or a broken one without a lock file
            shutil.rmtree(cdir, ignore_errors=True)
        return True
    fd = _lock(cdir, exclusive=True, block=False)
    if fd is None:
        return not os.path.exists(cdir)
    try:
        grave = os.path.join(cache_root, f".evict-{secrets.token_hex(8)}")
        os.rename(cdir, grave)
    finally:
        _unlock(fd)
    shutil.rmtree(grave, ignore_errors=True)
    return True


def evict(cache_root: str, max_total_bytes: int, keep: frozenset = frozenset()) -> list[str]:
    """LRU eviction: while the cache is above max_total_bytes, remove the least recently used entries that no
    running job holds (entries in `keep` or under a shared lock are skipped). Returns the evicted keys."""
    entries = []
    for name in os.listdir(cache_root):
        cdir = os.path.join(cache_root, name)
        if name.startswith(".evict-"):
            shutil.rmtree(cdir, ignore_errors=True)
            continue
        if name.startswith(".") or not os.path.isdir(cdir):
            continue
        try:
            with open(os.path.join(cdir, "resolved.json")) as fh:
                size = int(json.load(fh).get("size_bytes") or 0) or tree_size(cdir)
        except (OSError, ValueError):
            size = tree_size(cdir)
        try:
            used = os.stat(os.path.join(cdir, LOCK_FILE)).st_mtime
        except OSError:
            used = 0.0
        entries.append((used, name, size))
    total = sum(e[2] for e in entries)
    evicted = []
    for used, name, size in sorted(entries):
        if total <= max_total_bytes:
            break
        if name in keep:
            continue
        if _take_entry(cache_root, os.path.join(cache_root, name)):
            evicted.append(name)
            total -= size
    return evicted


def _load_cached(plan: DepPlan, cdir: str, key: str, index_url: str, image_id: str) -> ResolvedDeps | None:
    fd = _lock(cdir)  # shared: marks the entry in use before it is checked, so it cannot be evicted under us
    if fd is None:
        return None
    meta = os.path.join(cdir, "resolved.json")
    site = os.path.join(cdir, "site")
    try:
        with open(meta) as fh:
            m = json.load(fh)
        ok = (os.path.isdir(site) and m.get("cache_key") == key and site_tree_sha3(site) == m.get("site_tree_sha3")
              and resolved_set_sha3(m.get("packages", [])) == m.get("resolved_sha3"))
    except (OSError, ValueError):
        ok = False
    if not ok:
        _unlock(fd)
        return None  # corrupted or partial: re-resolve
    try:
        os.utime(os.path.join(cdir, LOCK_FILE))  # last use, for LRU
    except OSError:
        pass
    return ResolvedDeps(plan, site, m["packages"], m["resolved_sha3"], m["site_tree_sha3"], key,
                        redact_url(index_url), image_id, cached=True, lock=fd)


# --------------------------------------------------------------------------- phase (a)

def egress_hosts(index_url: str, extra=()) -> list[str]:
    """Hosts the resolve container may reach (decision 6): the index host, PyPI's file host when the index is
    PyPI, and any operator-configured extras."""
    host = (urlsplit(index_url).hostname or "").lower()
    hosts = {host} if host else set()
    if host == "pypi.org":
        hosts.add(PYPI_FILES_HOST)
    hosts |= {h.strip().lower() for h in extra if h and h.strip()}
    return sorted(hosts)


_NO_WHEEL = re.compile(r"(?:Could not find a version that satisfies the requirement|No matching distribution found for)"
                       r"\s+([^\s(]+)")


def failure_reason(r, index_url: str, allow_hosts=(), over_cap: str | None = None) -> str:
    """One clear HOLD reason from a failed resolve."""
    if over_cap:
        return over_cap
    text = _redact_text((r.stdout + "\n" + r.stderr).strip(), index_url)
    denied = sorted({ln.split()[2] for ln in text.splitlines() if ln.startswith("[egress] DENY ") and len(ln.split()) > 2})
    if denied:
        return (f"egress denied: the resolve tried to reach {', '.join(denied)}; only "
                f"{', '.join(allow_hosts) or 'the index'} is allowed")
    if r.timed_out:
        return "timed out"
    m = _NO_WHEEL.search(text)
    if m:
        return (f"no wheel available for '{m.group(1)}': sdist-only dependencies are not built (decision 5), "
                "or the package/version is not on the index")
    if "\nCaused by:\n" in text:  # cargo: the error line names the step, the last cause says why
        head = next((ln for ln in text.splitlines() if ln.startswith("error:")), "error")
        return f"{head}: {' '.join(text.rsplit('Caused by:', 1)[1].split())}"[:500]
    err = [ln for ln in text.splitlines() if "ERROR" in ln or "error" in ln.lower()]
    return (err[-1] if err else text[-300:] or f"exit {r.returncode}")[:500]


def resolve(plan: DepPlan, runner, cache_root: str | None = None, index_url: str = DEFAULT_INDEX,
            max_bytes: int = DEFAULT_RESOLVE_MAX_BYTES, cache_max_bytes: int = DEFAULT_CACHE_MAX_BYTES,
            extra_hosts=()) -> ResolvedDeps:
    """Phase (a). Reuses <cache_root>/<key> when present and intact; otherwise installs with network into a fresh
    staging directory (only the generated requirements are mounted) and renames it into the cache.

    The returned entry is held under a shared lock until `.release()`, so eviction never removes it while in use.
    A resolve that grows past max_bytes is killed and fails; after a new entry is written, the cache is
    LRU-evicted down to cache_max_bytes."""
    cache_root = os.path.abspath(cache_root or default_cache_root())
    os.makedirs(cache_root, exist_ok=True)
    image_id = runner.image_id()
    key = cache_key(plan, index_url, image_id)
    cdir = os.path.join(cache_root, key)
    hit = _load_cached(plan, cdir, key, index_url, image_id)
    if hit:
        return hit
    if os.path.exists(cdir) and not _take_entry(cache_root, cdir):
        raise ResolveError("the cached dependency entry is damaged and another run is using it; retry later")
    hosts = egress_hosts(index_url, extra_hosts)
    if getattr(runner, "backend", None) == "docker" and urlsplit(index_url).scheme != "https":
        raise ResolveError(f"the package index must be https for an egress-restricted resolve: {redact_url(index_url)}")
    staging = os.path.join(cache_root, f".staging-{secrets.token_hex(8)}")
    lock_fd = None
    try:
        for sub in ("in", "site", "tmp"):
            os.makedirs(os.path.join(staging, sub))
        with open(os.path.join(staging, LOCK_FILE), "w"):
            pass
        with open(os.path.join(staging, "in", "requirements.txt"), "w") as fh:
            fh.write(plan.requirements)
        if plan.constraints:
            with open(os.path.join(staging, "in", "constraints.txt"), "w") as fh:
                fh.write(plan.constraints)
        seen = {}

        def watchdog():
            size = tree_size(staging)
            if size > max_bytes:
                seen["over"] = (f"dependency set exceeds the per-resolve cap of {_fmt(max_bytes)} "
                                f"(reached {_fmt(size)}); raise it with --deps-max-resolve-gib")
                return seen["over"]
            return None
        try:
            r = runner.resolve(staging, pip_argv(plan, index_url), allow_hosts=hosts, watchdog=watchdog)
        except OSError as e:
            raise ResolveError(f"resolve phase could not start ({type(e).__name__})") from None
        if not r.passed or seen.get("over"):
            raise ResolveError(failure_reason(r, index_url, hosts, seen.get("over")))
        report = os.path.join(staging, "report.json")
        if not os.path.isfile(report):
            raise ResolveError("pip produced no installation report")
        packages = _packages_from_report(report)
        shutil.rmtree(os.path.join(staging, "tmp"), ignore_errors=True)
        size = tree_size(staging)
        if size > max_bytes:
            raise ResolveError(f"dependency set exceeds the per-resolve cap of {_fmt(max_bytes)} (reached {_fmt(size)})")
        site = os.path.join(staging, "site")
        meta = {"cache_key": key, "packages": packages, "resolved_sha3": resolved_set_sha3(packages),
                "site_tree_sha3": site_tree_sha3(site), "mode": plan.mode, "sources": list(plan.sources),
                "manifest_sha3": plan.manifest_sha3, "index_url": redact_url(index_url), "image_id": image_id,
                "size_bytes": size, "egress_hosts": hosts}
        with open(os.path.join(staging, "resolved.json"), "w") as fh:
            json.dump(meta, fh, indent=2)
        lock_fd = _lock(staging)  # held across the rename: the new entry is in use from the start
        try:
            os.rename(staging, cdir)
        except OSError:  # a concurrent run won the race: use its result
            _unlock(lock_fd); lock_fd = None
            shutil.rmtree(staging, ignore_errors=True)
            hit = _load_cached(plan, cdir, key, index_url, image_id)
            if hit:
                return hit
            raise ResolveError("dependency cache entry could not be written") from None
        out = ResolvedDeps(plan, os.path.join(cdir, "site"), packages, meta["resolved_sha3"], meta["site_tree_sha3"],
                           key, redact_url(index_url), image_id, lock=lock_fd)
        lock_fd = None
        out.extra["evicted"] = evict(cache_root, cache_max_bytes, keep=frozenset({key}))
        return out
    finally:
        if lock_fd is not None:
            _unlock(lock_fd)
        if os.path.exists(staging):
            shutil.rmtree(staging, ignore_errors=True)


def host_image_id() -> str:
    """Stand-in for an image digest on the unsandboxed backend."""
    try:
        import pip
        pv = pip.__version__
    except ImportError:
        pv = "?"
    return f"host:{sys.implementation.name}-{sys.version.split()[0]}-{sys.platform}-pip{pv}"


# --------------------------------------------------------------------------- Go / Rust: add declared dependencies
#
# A Go or Rust patch declares its new dependencies (`new_dependencies`); no model can produce go.sum or
# Cargo.lock hashes, so Aegis adds them itself after the patch applies. The networked step sees only the
# repository's own manifest and lockfile (the patch may not have touched them), an Aegis-written stub
# target, and validated `name@version` strings: never model-written code or manifests. Nothing it runs
# executes package code (`go get` and `cargo add` resolve and download only; no build scripts run).

# proxy.golang.org answers some module zips with a 302 to its own download store on storage.googleapis.com (seen for
# github.com/cloudflare/circl v1.6.5). Content is still pinned: Go checks every module against go.sum and sum.golang.org.
ECOSYSTEM_HOSTS = {"Go": ("proxy.golang.org", "storage.googleapis.com", "sum.golang.org"), "Rust": ("index.crates.io", "static.crates.io")}
ECOSYSTEM_FILES = {"Go": ("go.mod", "go.sum"), "Rust": ("Cargo.toml", "Cargo.lock")}
_GO_MODVER = re.compile(r"^v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+incompatible)?$")
_CARGO_REQ = re.compile(r"^[~^=]?\d+(?:\.\d+){0,2}(?:-[0-9A-Za-z.-]+)?$")
# Features the shipped example needs: key generation from the system's randomness, and secrets wiped when dropped.
_CARGO_FEATURES = {"ml-kem": ("getrandom", "zeroize")}
_GO_REQUIRE = re.compile(r"^\s*(?:require\s+)?([^\s()]+)\s+v\S+")
# The networked step may not be steered by the operator's or the repository's tool config.
_GO_ENV = {"GOPROXY": "https://proxy.golang.org", "GOSUMDB": "sum.golang.org", "GOTOOLCHAIN": "local",
           "GOFLAGS": "-mod=mod", "GONOSUMDB": "", "GONOSUMCHECK": "", "GOPRIVATE": "", "GOINSECURE": "",
           "GONOPROXY": "", "GOWORK": "off", "CGO_ENABLED": "0",
           "GOENV": "off"}  # no `go env -w` file: GOPRIVATE/GOINSECURE there would skip the checksum DB
_CARGO_ENV = {"CARGO_REGISTRIES_CRATES_IO_PROTOCOL": "sparse", "CARGO_NET_OFFLINE": "false",
              "CARGO_TERM_COLOR": "never"}


def manifest_files(language: str, project: str = "", package: str | None = None) -> tuple[str, str]:
    """(manifest, lockfile), repository-relative: the package's own manifest and its project's lockfile."""
    manifest, lock = ECOSYSTEM_FILES[language]
    return tuple(os.path.normpath(os.path.join(d, f)).replace("\\", "/")
                 for d, f in ((project if package is None else package, manifest), (project, lock)))


def declared_dependencies(language: str, tree: str) -> set[str]:
    """Names the manifest at the tree root already requires (Go module paths; normalized crate names)."""
    files = ECOSYSTEM_FILES.get(language)
    if not files or not os.path.isfile(os.path.join(tree, files[0])):
        return set()
    text = _read(tree, files[0]).decode("utf-8", "replace")
    if language == "Go":
        out, block = set(), False
        for line in text.splitlines():
            s = line.split("//")[0].strip()
            if s.startswith("require ("):
                block = True; continue
            if block and s == ")":
                block = False; continue
            if block or s.startswith("require "):
                m = _GO_REQUIRE.match(s)
                if m:
                    out.add(m.group(1))
        return out
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise ManifestError(f"Cargo.toml does not parse: {e}") from None
    tables = [doc.get(k, {}) for k in ("dependencies", "dev-dependencies", "build-dependencies")]
    tables += [t.get(k, {}) for t in doc.get("target", {}).values() if isinstance(t, dict)
               for k in ("dependencies", "dev-dependencies", "build-dependencies")]
    return {normalize(n) for t in tables if isinstance(t, dict) for n in t}


def missing_dependencies(language: str, tree: str, declared: list[dict]) -> list[dict]:
    """The proposal's declared dependencies that the tree's manifest does not require yet."""
    have = declared_dependencies(language, tree)
    key = (lambda n: n) if language == "Go" else normalize
    seen, out = set(), []
    for d in declared:
        if key(d["name"]) not in have and key(d["name"]) not in seen:
            seen.add(key(d["name"])); out.append(d)
    return out


_GO_LINE = re.compile(r"(?m)^go[ \t]+(\d+)\.(\d+)(?:\.(\d+))?(?=[ \t]*(?://.*)?$)")


def raise_go_directive_text(gomod: str, version: str) -> str | None:
    """go.mod text with its `go` directive raised to `version`, or None when it is already there (or has none)."""
    m = _GO_LINE.search(gomod)
    if not m or tuple(int(x or 0) for x in m.groups()) >= tuple(map(int, version.split("."))):
        return None
    return gomod[:m.start()] + f"go {version}" + gomod[m.end():]


def raise_go_directive(tree: str, version: str | None):
    """(before, after, version) for the go.mod at the root of `tree`, or None when nothing has to change."""
    p = os.path.join(tree, "go.mod")
    if not version or not os.path.isfile(p) or os.path.islink(p):
        return None
    before = _read(tree, "go.mod").decode("utf-8", "replace")
    after = raise_go_directive_text(before, version)
    return (before, after, version) if after else None


def _go_version(v: str) -> str:
    v = str(v).strip()
    if re.fullmatch(r"\d+\.\d+\.\d+.*", v):
        v = "v" + v
    if not _GO_MODVER.match(v):
        raise ManifestError(f"{v!r} is not a Go module version (vMAJOR.MINOR.PATCH)")
    return v


def dependency_argv(language: str, deps: list[dict], allowed, import_paths=()) -> list[str]:
    """One validated command that adds `deps`. Names must be allowlisted; versions must be plain registry
    versions. Go fetches the package import paths the patch uses under each module (so go.sum gets the
    zip hashes the build needs), or the module itself when it imports none."""
    allowed_set = set(allowed) if language == "Go" else {normalize(a) for a in allowed}
    specs = []
    for d in deps:
        name = d["name"] if language == "Go" else normalize(d["name"])
        if name not in allowed_set:
            raise ManifestError(f"dependency not on the allowlist: {d['name']}")
        if language == "Go":
            ver = _go_version(d.get("version", ""))
            pkgs = sorted(p for p in import_paths if p == name or p.startswith(name + "/")) or [name]
            specs += [f"{p}@{ver}" for p in pkgs]
        elif language == "Rust":
            ver = str(d.get("version", "")).strip()
            if not _CARGO_REQ.match(ver):
                raise ManifestError(f"{ver!r} is not a plain crates.io version requirement")
            specs.append(f"{d['name']}@{ver}")
        else:
            raise ManifestError(f"adding dependencies is not supported for {language}")
    if language == "Go":
        return ["go", "get", *specs]
    feats = [f"{s}/{x}" for s in specs for x in _CARGO_FEATURES.get(s.split("@")[0], ())]
    return ["cargo", "add", "--quiet", *(["--features", ",".join(feats)] if feats else []), "--", *specs]


@dataclass
class DependencyChange:
    language: str
    added: list               # [{name, version}] as declared
    argv: list
    egress_hosts: list
    files: dict               # {manifest/lockfile name: (before text or None, after text)}
    backend: str

    def record(self) -> dict:
        return {"status": "added", "language": self.language, "added": self.added, "argv": self.argv,
                "egress_hosts": self.egress_hosts, "backend": self.backend,
                "files": {k: {"before_sha3": _sha3(b.encode()) if b is not None else None,
                              "after_sha3": _sha3(a.encode())} for k, (b, a) in sorted(self.files.items())}}


def add_dependencies(language: str, tree: str, deps: list[dict], runner, allowed, import_paths=(),
                     extra_hosts=(), project: str = "", package: str | None = None, git_hosts=()) -> DependencyChange:
    """Add `deps` to the manifest and lockfile at the root of `tree` (which is NOT modified: the caller re-checks
    the result before copying it in). project: the Go module's or Cargo workspace's directory; package: the crate to add
    to, when it is not the project's root (cargo then sees the workspace's manifests with empty stubs). Raises
    ManifestError (refused before running) or ResolveError (ran, failed)."""
    if language not in ECOSYSTEM_FILES:
        raise ManifestError(f"adding dependencies is not supported for {language}")
    package = project if package is None else package
    files = manifest_files(language, project, package)
    if not os.path.isfile(os.path.join(tree, files[0])):
        raise ManifestError(f"no {files[0]} to add dependencies to" if project or package else
                            f"no {files[0]} at the repository root to add dependencies to")
    argv = dependency_argv(language, deps, allowed, import_paths)
    whole = language == "Rust" and bool(project or package)
    if whole:
        argv[3:3] = ["--manifest-path", files[0]]
    elif project:
        argv[1:1] = ["-C", project]
    hosts = sorted(set(ECOSYSTEM_HOSTS[language]) | {h.strip().lower() for h in extra_hosts if h and h.strip()})
    staging = tempfile.mkdtemp(prefix="aegis-depadd-")
    try:
        before = {}
        if whole:
            _, git = _stage_cargo(tree, staging, project, git_hosts)
            hosts = sorted(set(hosts) | {_GIT_SOURCE.match(s).group(1).lower() for s in git})
        for name in files:
            src = os.path.join(tree, name)
            if os.path.isfile(src) and not os.path.islink(src):
                os.makedirs(os.path.dirname(os.path.join(staging, name)), exist_ok=True)
                shutil.copyfile(src, os.path.join(staging, name))
                before[name] = _read(tree, name).decode("utf-8", "replace")
        os.makedirs(os.path.join(staging, "tmp"))
        if language == "Rust" and not whole:  # cargo refuses a package without a target; never the repository's code
            os.makedirs(os.path.join(staging, "src"))
            with open(os.path.join(staging, "src", "lib.rs"), "w"):
                pass
        env = dict(_GO_ENV if language == "Go" else _CARGO_ENV)
        try:
            r = runner.add_dependencies(staging, argv, hosts, env)
        except OSError as e:
            raise ResolveError(f"dependency step could not start ({type(e).__name__}: {argv[0]} not available?)") from None
        if not r.passed:
            raise ResolveError(failure_reason(r, "", hosts))
        after = {}
        for name in files:
            p = os.path.join(staging, name)
            if os.path.isfile(p):
                with open(p, encoding="utf-8", errors="replace") as fh:
                    after[name] = fh.read()
        if language == "Go" and files[0] in after:
            # `go get` in a code-less stub marks everything `// indirect`; the patch imports the declared modules
            # directly (what `go mod tidy` would write, without letting tidy see a tree that drops requires).
            for d in deps:
                if any(p == d["name"] or p.startswith(d["name"] + "/") for p in import_paths):
                    after[files[0]] = re.sub(rf"(?m)^(\s*(?:require\s+)?{re.escape(d['name'])}\s+v\S+)\s+// indirect$",
                                             r"\1", after[files[0]])
        changed = {k: (before.get(k), v) for k, v in after.items() if before.get(k) != v}
        if files[0] not in changed:
            raise ResolveError(f"{argv[0]} ran but {files[0]} did not change")
        return DependencyChange(language, [{"name": d["name"], "version": d.get("version")} for d in deps],
                                argv, hosts, changed, getattr(runner, "backend", "?"))
    finally:
        _rmtree_rw(staging)  # Go's module cache (GOPATH here) is read-only


# --------------------------------------------------------------------------- Rust: vendored crates for offline tests
#
# Phase (b) runs `cargo test` with no network, so every crate the lockfile names must already be on disk. Phase (a)
# builds a staging copy that holds ONLY the workspace's Cargo.toml files, the root Cargo.lock and empty Aegis-written
# target stubs (never repository code, never `.cargo/config*` or a toolchain file), and runs `cargo vendor` there
# through the allowlisting proxy. `cargo vendor` downloads and checksums; it never builds or runs build scripts.
# The vendor directory is then mounted read-only in phase (b) and crates.io is replaced with it (`--offline`).
# A patched tree is vendored again from its own manifests and lockfile: those are patch-edited, but the patch applier
# admits only allowlisted crates at plain crates.io versions (patch._check_manifest), so the fetch stays within the
# allowlist and its crates.io dependency closure; git and alternate registries are refused here too.

CRATES_IO_SOURCES = ("registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/")
_TARGET_TABLES = ("bin", "test", "bench", "example")
_TARGET_DIRS = {"bin": "src/bin", "test": "tests", "bench": "benches", "example": "examples"}
_SKIP_DIRS = {"target", "vendor", "node_modules"}


@dataclass
class CargoVendor:
    vendor_dir: str           # host path, mounted read-only at VENDOR_MOUNT in phase (b)
    mode: str                 # "locked" (repository Cargo.lock) or "resolved" (lockfile generated in phase (a))
    lock_sha3: str            # sha3 of the Cargo.lock the vendor set was built from
    manifest_sha3: str        # sha3 over the staged Cargo.toml files (path + content)
    vendor_sha3: str          # sha3 over every vendored file (path + content hash)
    crates: list              # ["name-version", ...]
    image_id: str
    egress_hosts: list
    cached: bool = False
    git_sources: tuple = ()   # commit-locked git sources in the set ("git+https://host/repo?rev=x#<commit>")
    lock_text: str = ""       # the Cargo.lock the set was built from (the updated one after an unlocked run)
    cargo_home: str | None = None  # set when the crates stay in cargo's own cache (see _keep_cargo_home); mounted at HOME_MOUNT

    VENDOR_MOUNT = "/deps/vendor"
    HOME_MOUNT = "/deps/cargo"

    def release(self):
        shutil.rmtree(os.path.dirname(self.cargo_home or self.vendor_dir), ignore_errors=True)

    def cargo_args(self, docker: bool) -> list[str]:
        """Global cargo flags for phase (b): offline, crates.io and each git source replaced by the vendored directory."""
        if self.cargo_home:
            return ["--offline"]
        where = self.VENDOR_MOUNT if docker else self.vendor_dir
        args = ["--offline", "--config", 'source.crates-io.replace-with="aegis-vendored"',
                "--config", f'source.aegis-vendored.directory="{where}"']
        for name in sorted({s.split("#")[0] for s in self.git_sources}):
            url, _, query = name[len("git+"):].partition("?")
            keys = {"git": url, **dict(kv.split("=", 1) for kv in query.split("&") if "=" in kv),
                    "replace-with": "aegis-vendored"}
            args += [a for k, v in keys.items() for a in ("--config", f'source."{name}".{k}="{v}"')]
        return args

    def record(self) -> dict:
        return {"status": "resolved", "ecosystem": "cargo", "cached": self.cached, "mode": self.mode,
                "manifest_sha3": self.manifest_sha3, "lock_sha3": self.lock_sha3, "resolved_sha3": self.vendor_sha3,
                "image_id": self.image_id, "egress_hosts": list(self.egress_hosts), "crates": list(self.crates),
                **self._git()}

    def subject(self) -> dict:
        return {"mode": self.mode, "manifest_sha3": self.manifest_sha3, "resolved_sha3": self.vendor_sha3,
                "package_count": len(self.crates), **self._git()}

    def _git(self) -> dict:  # only when there are any, so records of crates.io-only sets are unchanged
        return {**({"git_sources": list(self.git_sources)} if self.git_sources else {}),
                **({"layout": "cargo-home"} if self.cargo_home else {})}


def has_cargo_manifest(root: str) -> bool:
    p = os.path.join(root, "Cargo.toml")
    return os.path.isfile(p) and not os.path.islink(p)


def cargo_lock_sha3(tree: str) -> str | None:
    p = os.path.join(tree, "Cargo.lock")
    if not os.path.isfile(p) or os.path.islink(p):
        return None
    with open(p, "rb") as fh:
        return _sha3(fh.read())


def _safe_rel(rel, where: str) -> str:
    if not isinstance(rel, str) or not rel or os.path.isabs(rel) or ".." in rel.replace("\\", "/").split("/"):
        raise ManifestError(f"{where}: path {rel!r} must be relative and inside the repository")
    return rel


def _target_path(path, crate: str, where: str) -> str:
    """A crate's target path. Cargo lets it leave the crate (a bench kept in a sibling); it may not leave the repository."""
    if isinstance(path, str) and path and not os.path.isabs(path):
        full = os.path.normpath(os.path.join(crate, path.replace("\\", "/")))
        if full != ".." and not full.startswith("../"):
            return path
    raise ManifestError(f"{where}: path {path!r} must be relative and inside the repository")


def _toml(root: str, rel: str) -> tuple[bytes, dict]:
    raw = _read(root, rel)
    try:
        return raw, tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as e:
        raise ManifestError(f"{rel} does not parse: {e}") from None


def _dependency_specs(doc: dict):
    """(name, spec) of every dependency a manifest declares, `[workspace.dependencies]` and `[patch]` included."""
    kinds = ("dependencies", "dev-dependencies", "build-dependencies")
    ws = doc.get("workspace")
    tables = [doc.get(k) for k in kinds] + [ws.get("dependencies") if isinstance(ws, dict) else None]
    tables += [t.get(k) for t in (doc.get("target") or {}).values() if isinstance(t, dict) for k in kinds]
    tables += list((doc.get("patch") or {}).values())
    for t in tables:
        yield from (t.items() if isinstance(t, dict) else ())


def _cargo_closure(root: str, project: str = "") -> list[str]:
    """Repository-relative directories whose Cargo.toml cargo reads for the project: its own, its workspace members,
    their path dependencies (recursively), and the workspace root such a dependency inherits from. Other projects in
    the repository, `exclude`d ones included, are neither staged nor judged."""
    def has(rel):
        p = os.path.join(root, rel, "Cargo.toml")
        return os.path.isfile(p) and not os.path.islink(p)
    top = os.path.normpath(project or ".")
    if not has(top):
        raise ManifestError("no Cargo.toml at " + ("the repository root" if top == "." else project))
    ws = _toml(root, os.path.join(top, "Cargo.toml"))[1].get("workspace")
    todo, out = [top], set()
    if isinstance(ws, dict):
        dropped = [os.path.normpath(os.path.join(top, _safe_rel(e, "workspace.exclude"))) for e in ws.get("exclude", [])]
        for pattern in ws.get("members", []):
            for hit in glob.glob(os.path.join(root, top, _safe_rel(pattern, "workspace.members"))):
                rel = os.path.normpath(os.path.relpath(hit, root))
                if not any(rel == d or rel.startswith(d + os.sep) for d in dropped):
                    todo.append(rel)
    while todo:
        rel = todo.pop()
        if rel in out or not has(rel):
            continue
        out.add(rel)
        for name, spec in _dependency_specs(_toml(root, os.path.join(rel, "Cargo.toml"))[1]):
            if not (isinstance(spec, dict) and isinstance(spec.get("path"), str)):
                continue
            if not _inside(root, os.path.join(root, rel, spec["path"])):
                raise ManifestError(f"{os.path.join(rel, 'Cargo.toml')}: path dependency {name} points outside the "
                                    "repository")
            dep = os.path.normpath(os.path.join(rel, spec["path"]))
            todo.append(dep)
            up = os.path.dirname(dep)
            while up:  # `x.workspace = true` in the dependency reads the nearest enclosing workspace root
                if has(up) and "workspace" in _toml(root, os.path.join(up, "Cargo.toml"))[1]:
                    out.add(up)  # its manifest only: its members are followed when something depends on them
                    break
                up = os.path.dirname(up)
    return sorted(out)


_GIT_SOURCE = re.compile(r"^git\+https://([A-Za-z0-9.-]+)/[A-Za-z0-9._~/-]+(?:\?(?:rev|tag|branch)=[A-Za-z0-9._~/%+-]+)?"
                         r"#(\S+)$")


def _check_git_source(source: str, git_hosts) -> str:
    """A lockfile git source that may be fetched: https, an allowlisted host, a full commit id."""
    m = _GIT_SOURCE.match(source)
    if not m:
        raise ManifestError(f"Cargo.lock: git source {source.split('#')[0]} is not a plain https URL with a commit")
    if m.group(1).lower() not in git_hosts:
        raise ManifestError(f"Cargo.lock: git host {m.group(1)} is not allowed for this run")
    if not re.fullmatch(r"[0-9a-f]{40}", m.group(2)):
        raise ManifestError(f"Cargo.lock: git source {source} is not locked to a full commit id")
    return source


def _git_hint(urls) -> str:
    """How an operator accepts these git sources; nothing for one that is not plain https."""
    hosts = sorted({m.group(1).lower() for u in urls if (m := re.match(r"(?:git\+)?https://([A-Za-z0-9.-]+)/", str(u)))})
    return "" if not hosts else ("; to accept git dependencies that Cargo.lock pins to a full commit, add "
                                 + " ".join(f"--allow-git-host {h}" for h in hosts))


def _lock_git_sources(lock: bytes, git_hosts) -> tuple:
    """The lockfile's git sources, each checked; ManifestError for any other source that is not crates.io."""
    git_hosts = {x.lower() for x in git_hosts}
    try:
        pkgs = tomllib.loads(lock.decode("utf-8")).get("package", [])
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as e:
        raise ManifestError(f"Cargo.lock does not parse: {e}") from None
    other = sorted({p["source"] for p in pkgs if p.get("source") and not p["source"].startswith(CRATES_IO_SOURCES)})
    bad = [s for s in other if not (git_hosts and s.startswith("git+"))]
    if bad:
        raise ManifestError("Cargo.lock has sources other than crates.io: " + ", ".join(s.split("#")[0] for s in bad)
                            + (_git_hint(bad) if all(s.startswith("git+") for s in bad) else ""))
    return tuple(_check_git_source(s, git_hosts) for s in other)


def _stage_cargo(root: str, staging: str, project: str = "", git_hosts=()) -> tuple[str, tuple]:
    """Copy the Cargo.toml files the project needs (and its Cargo.lock) into staging with empty target stubs. Returns
    (manifest sha3, git sources). Refuses path dependencies that leave the repository and lockfile sources other than
    crates.io, except commit-locked https git sources on a host in git_hosts (empty by default)."""
    if project:
        _safe_rel(project, "project")
    git_hosts = {x.lower() for x in git_hosts}
    h = hashlib.sha3_256()
    lock_rel = os.path.normpath(os.path.join(project, "Cargo.lock"))
    locked = cargo_lock_sha3(os.path.join(root, project)) is not None
    for rel_dir in _cargo_closure(root, project):
        rel = os.path.normpath(os.path.join(rel_dir, "Cargo.toml"))
        raw, doc = _toml(root, rel)
        h.update(rel.encode() + b"\0" + raw + b"\0")
        out_dir = os.path.join(staging, rel_dir)
        os.makedirs(out_dir, exist_ok=True)
        with open(os.path.join(out_dir, "Cargo.toml"), "wb") as fh:
            fh.write(raw)
        stubs = []
        if "package" in doc:
            stubs.append("src/lib.rs")
            lib = doc.get("lib")
            if isinstance(lib, dict) and "path" in lib:
                stubs.append(_target_path(lib["path"], rel_dir, rel))
            for t in _TARGET_TABLES:
                for entry in doc.get(t, []) if isinstance(doc.get(t), list) else []:
                    if isinstance(entry, dict) and "path" in entry:
                        stubs.append(_target_path(entry["path"], rel_dir, rel))
                    elif isinstance(entry, dict) and isinstance(entry.get("name"), str):  # cargo looks for it by name
                        stubs.append(_safe_rel(f"{_TARGET_DIRS[t]}/{entry['name']}.rs", rel))
            pkg = doc["package"] if isinstance(doc["package"], dict) else {}
            bins = doc.get("bin") if isinstance(doc.get("bin"), list) else []
            run = pkg.get("default-run")
            if isinstance(run, str) and not any(isinstance(b, dict) and b.get("name") == run for b in bins):
                stubs.append(_safe_rel(f"src/bin/{run}.rs", rel))  # cargo refuses a default-run it cannot find
            build = pkg.get("build")
            if isinstance(build, str):
                stubs.append(_safe_rel(build, rel))
        for s in stubs:
            p = os.path.join(out_dir, s)
            if not _inside(staging, p):
                raise ManifestError(f"{rel}: target path {s!r} leaves the repository")
            os.makedirs(os.path.dirname(p), exist_ok=True)
            if not os.path.exists(p):
                open(p, "w").close()
        for name, spec in _dependency_specs(doc):
            if not isinstance(spec, dict):
                continue
            if "registry" in spec or "registry-index" in spec:
                raise ManifestError(f"{rel}: dependency {name} is not from crates.io (alternate registries are not "
                                    "supported for offline Rust tests yet)")
            if "git" in spec and not git_hosts:
                raise ManifestError(f"{rel}: dependency {name} is not from crates.io{_git_hint([spec['git']])}")
            if "git" in spec and not locked:
                raise ManifestError(f"{rel}: git dependency {name} needs a committed Cargo.lock that pins its commit")
    git = ()
    if locked:
        lock = _read(root, lock_rel)
        git = _lock_git_sources(lock, git_hosts)
        with open(os.path.join(staging, lock_rel), "wb") as fh:
            fh.write(lock)
    return h.hexdigest(), git


def _keep_cargo_home(home: str, lock: bytes) -> tuple[str, str, list]:
    """(directory of the unpacked crates.io crates, sha3, crates) of a CARGO_HOME filled by `cargo fetch`. Used when
    `cargo vendor` cannot lay the crates out: it has one directory per name and version, so the same version from
    crates.io and from a git source collide. The hash covers what a build compiles: unpacked crates and git checkouts,
    symlinks as their text, without git's own metadata. Only the cache directories are kept, so no cargo configuration."""
    for name in os.listdir(home):
        if name not in ("registry", "git"):
            p = os.path.join(home, name)
            shutil.rmtree(p) if os.path.isdir(p) and not os.path.islink(p) else os.remove(p)
    src = os.path.join(home, "registry", "src")
    index = sorted(os.listdir(src)) if os.path.isdir(src) else []
    if len(index) != 1:
        raise ResolveError("cargo fetch left no crates.io source directory")
    h = hashlib.sha3_256()
    for top in (src, os.path.join(home, "git", "checkouts")):
        for dirpath, dirnames, files in os.walk(top):
            dirnames[:] = sorted(d for d in dirnames if d != ".git")
            links = [d for d in dirnames if os.path.islink(os.path.join(dirpath, d))]
            for f in sorted(files + links):
                p = os.path.join(dirpath, f)
                if os.path.islink(p):
                    data = b"link:" + os.readlink(p).encode()
                else:
                    with open(p, "rb") as fh:
                        data = fh.read()
                h.update(os.path.relpath(p, home).encode() + b"\0" + _sha3(data).encode() + b"\n")
    crates = sorted(f"{p['name']}-{p['version']}" for p in tomllib.loads(lock.decode("utf-8")).get("package", [])
                    if p.get("source"))
    return os.path.join(src, index[0]), h.hexdigest(), crates


def _tree_sha3(top: str) -> str:
    h = hashlib.sha3_256()
    for dirpath, dirnames, files in os.walk(top):
        dirnames.sort()
        for f in sorted(files):
            p = os.path.join(dirpath, f)
            with open(p, "rb") as fh:
                h.update(os.path.relpath(p, top).encode() + b"\0" + _sha3(fh.read()).encode() + b"\n")
    return h.hexdigest()


def vendor_cargo(root: str, runner, extra_hosts=(), project: str = "", git_hosts=(), locked: bool = True) -> CargoVendor:
    """Phase (a) for Rust: vendor every crate the workspace needs. Raises ManifestError (refused before running)
    or ResolveError (ran, failed). The caller owns the result and must release() it. project: the Cargo project's
    directory inside root. git_hosts: hosts whose commit-locked git sources may be fetched (none by default).
    locked=False lets cargo update the lockfile for manifests Aegis itself edited; `lock_text` carries the result."""
    hosts = sorted(set(ECOSYSTEM_HOSTS["Rust"]) | {h.strip().lower() for h in extra_hosts if h and h.strip()})
    staging = tempfile.mkdtemp(prefix="aegis-cargo-")
    keep = None
    try:
        manifest_sha3, git = _stage_cargo(root, staging, project, git_hosts)
        if git:
            hosts = sorted(set(hosts) | {_GIT_SOURCE.match(s).group(1).lower() for s in git})
        lock_path = os.path.join(staging, project, "Cargo.lock")
        os.makedirs(os.path.join(staging, "tmp"), exist_ok=True)
        env = dict(_CARGO_ENV)
        mode = "resolved" if not os.path.isfile(lock_path) else "locked" if locked else "relocked"
        at = ["--manifest-path", f"{project}/Cargo.toml"] if project else []
        steps = ([["cargo", "generate-lockfile", *at]] if mode == "resolved" else [])
        steps.append(["cargo", "vendor", *([] if mode == "relocked" else ["--locked"]), "--versioned-dirs", "--quiet",
                      *at, "vendor"])
        fetched = False
        while steps:
            argv = steps.pop(0)
            try:
                r = runner.add_dependencies(staging, argv, hosts, env)
            except OSError as e:
                raise ResolveError(f"cargo could not start ({type(e).__name__}); use the Rust sandbox image "
                                   "(`aegis sandbox build --rust`)") from None
            if argv[1] == "vendor" and not r.passed and "found duplicate version of package" in r.stderr:
                fetched = True
                steps.append(["cargo", "fetch", *([] if mode == "relocked" else ["--locked"]), "--quiet", *at])
                continue
            if not r.passed:
                raise ResolveError(f"`{' '.join(argv[:2])}`: " + failure_reason(r, "", hosts))
        vendor = os.path.join(staging, *(("tmp", "cargo") if fetched else ("vendor",)))
        if not os.path.isdir(vendor):
            raise ResolveError("cargo vendor ran but wrote no vendor directory")
        with open(lock_path, "rb") as fh:
            lock = fh.read()
        if mode == "relocked":  # what cargo wrote is judged by the same source rules as what the repository had
            _lock_git_sources(lock, git_hosts)
        lock_sha3 = _sha3(lock)
        keep = tempfile.mkdtemp(prefix="aegis-vendor-")
        dest = os.path.join(keep, "cargo" if fetched else "vendor")
        shutil.move(vendor, dest)
        home = dest if fetched else None
        if fetched:
            dest, tree_sha3, crates = _keep_cargo_home(home, lock)
        else:
            tree_sha3, crates = _tree_sha3(dest), sorted(d for d in os.listdir(dest) if not d.startswith("."))
        try:
            image_id = runner.image_id()
        except Exception:  # identity is informational here; the vendor hash is what the bundle binds
            image_id = "unknown"
        return CargoVendor(dest, mode, lock_sha3, manifest_sha3, tree_sha3, crates, image_id, hosts,
                           git_sources=git, lock_text=lock.decode("utf-8"), cargo_home=home)
    except BaseException:
        if keep:
            shutil.rmtree(keep, ignore_errors=True)
        raise
    finally:
        shutil.rmtree(staging, ignore_errors=True)


# --------------------------------------------------------------------------- Go: module cache for offline tests
#
# Phase (b) runs `go test` with no network, so every module go.mod/go.sum name must already be on disk. Phase (a)
# stages ONLY go.mod and go.sum (never repository code, never go.work, vendor/ or a `go env -w` file) and runs
# `go mod download` there through the allowlisting proxy with GOMODCACHE inside the staging dir. `go mod download`
# fetches and checksums (go.sum, then the sum database); it builds nothing and runs no package code. The cache is
# mounted read-only in phase (b) with GOPROXY=off and -mod=readonly. Sources that bypass the allowlist are refused
# before anything runs: a workspace, a committed vendor/ directory, and `replace` to a local path.

GO_OFFLINE_ENV = {"GOPROXY": "off", "GOFLAGS": "-mod=readonly", "CGO_ENABLED": "0", "GOTOOLCHAIN": "local",
                  "GOWORK": "off", "GOENV": "off", "GONOSUMDB": "", "GOPRIVATE": "", "GOINSECURE": "",
                  "GONOPROXY": "", "GOSUMDB": "sum.golang.org"}
_GO_REPLACE_LOCAL = re.compile(r"=>\s*(?:\./|\.\./|/|[A-Za-z]:[\\/]|\.\.?(?:\s|$))")


def go_offline_env(modcache: str, scratch: str) -> dict:
    """Environment for a phase-(b) `go` command: no proxy, read-only modules, caches under `scratch` (a tmpfs)."""
    return {**GO_OFFLINE_ENV, "GOMODCACHE": modcache, "GOCACHE": os.path.join(scratch, "go-build"),
            "GOPATH": os.path.join(scratch, "gopath"), "HOME": scratch}


def _rmtree_rw(path: str):
    """rmtree for a Go module cache: Go writes it read-only (dirs 0555), which plain rmtree cannot delete."""
    for dirpath, dirnames, _ in os.walk(path):
        for d in dirnames:
            p = os.path.join(dirpath, d)
            if not os.path.islink(p):
                os.chmod(p, 0o755)
    if os.path.isdir(path) and not os.path.islink(path):
        os.chmod(path, 0o755)
    shutil.rmtree(path, ignore_errors=True)


@dataclass
class GoModules:
    cache_dir: str            # host path (GOMODCACHE), mounted read-only at CACHE_MOUNT in phase (b)
    mode: str                 # "locked" (repository go.sum) or "resolved" (no go.sum: sums came from the sum database)
    gomod_sha3: str           # sha3 of the go.mod the cache was built from
    gosum_sha3: str | None    # sha3 of its go.sum (None when there is none)
    download_sha3: str        # sha3 over the whole module cache (zips, extracted sources, ziphashes); the transient
                              # sum-database tile cache (cache/download/sumdb) and lock files are excluded
    modules: list             # ["module@version", ...] from go.sum (the `/go.mod` hash lines skipped)
    image_id: str
    egress_hosts: list
    cached: bool = False

    CACHE_MOUNT = "/deps/gomod"

    def release(self):
        keep = os.path.dirname(self.cache_dir)
        if os.path.basename(keep).startswith("aegis-gocache-"):  # only ever the per-run dir fill_go_modcache made
            _rmtree_rw(keep)

    def record(self) -> dict:
        return {"status": "resolved", "ecosystem": "go", "cached": self.cached, "mode": self.mode,
                "gomod_sha3": self.gomod_sha3, "gosum_sha3": self.gosum_sha3, "download_sha3": self.download_sha3,
                "image_id": self.image_id, "egress_hosts": list(self.egress_hosts), "modules": list(self.modules)}

    def subject(self) -> dict:
        return {"mode": self.mode, "gomod_sha3": self.gomod_sha3, "gosum_sha3": self.gosum_sha3,
                "download_sha3": self.download_sha3, "package_count": len(self.modules)}


def has_go_manifest(root: str) -> bool:
    p = os.path.join(root, "go.mod")
    return os.path.isfile(p) and not os.path.islink(p)


def _file_sha3(tree: str, name: str) -> str | None:
    p = os.path.join(tree, name)
    if not os.path.isfile(p) or os.path.islink(p):
        return None
    with open(p, "rb") as fh:
        return _sha3(fh.read())


def go_manifest_key(tree: str) -> tuple:
    """What a module cache is a function of: the tree's go.mod and go.sum."""
    return (_file_sha3(tree, "go.mod"), _file_sha3(tree, "go.sum"))


def _check_go_tree(root: str, repo: str | None = None) -> list[str]:
    """Refuse what the module cache cannot hold. repo: the enclosing repository when `replace` to a directory inside it
    is accepted; the directories are returned (relative to root) so their go.mod files can be staged."""
    local = []
    if not has_go_manifest(root):
        raise ManifestError("no go.mod at the repository root")
    if os.path.lexists(os.path.join(root, "go.work")):
        raise ManifestError("go.work: Go workspaces are not supported for offline Go tests yet")
    if os.path.lexists(os.path.join(root, "vendor")):
        raise ManifestError("a committed vendor/ directory is not supported for offline Go tests yet "
                            "(the sandbox resolves modules from go.mod and go.sum)")
    text = _read(root, "go.mod").decode("utf-8", "replace")
    for line in text.splitlines():
        s = line.split("//")[0]
        if repo is not None and _GO_REPLACE_LOCAL.search(s):
            target = s.split("=>", 1)[1].split()[0]
            if os.path.isabs(target) or not _inside(repo, os.path.join(root, target)):
                raise ManifestError(f"go.mod replaces a module with {target}, outside the repository")
            local.append(target)
        elif _GO_REPLACE_LOCAL.search(s):
            raise ManifestError("go.mod replaces a module with a local path (" + s.strip()[:120] + "); "
                                "a local path is not fetched through the allowlisted proxy, so it is not supported")
    return local


def _go_modules(gosum: str) -> list:
    out = set()
    for line in gosum.splitlines():
        f = line.split()
        if len(f) >= 2 and not f[1].endswith("/go.mod"):
            out.add(f"{f[0]}@{f[1]}")
    return sorted(out)


def _cache_sha3(top: str) -> str:
    h = hashlib.sha3_256()
    skip = {os.path.join(top, "cache", "download", "sumdb"), os.path.join(top, "cache", "lock")}
    for dirpath, dirnames, files in os.walk(top):
        dirnames[:] = sorted(d for d in dirnames if os.path.join(dirpath, d) not in skip)
        for f in sorted(files):
            p = os.path.join(dirpath, f)
            if p in skip or os.path.islink(p):
                continue
            with open(p, "rb") as fh:
                h.update(os.path.relpath(p, top).encode() + b"\0" + _sha3(fh.read()).encode() + b"\n")
    return h.hexdigest()


def fill_go_modcache(root: str, runner, extra_hosts=(), project: str = "", local_replace: bool = False) -> GoModules:
    """Phase (a) for Go: download every module go.mod/go.sum name into a fresh module cache. Raises ManifestError
    (refused before running) or ResolveError (ran, failed). The caller owns the result and must release() it.
    project: the module's directory inside root. local_replace: accept `replace` to a directory inside root (only its
    go.mod and go.sum are staged)."""
    if project:
        _safe_rel(project, "project")
    repo, root = root, os.path.join(root, project) if project else root
    local = _check_go_tree(root, repo if local_replace else None)
    hosts = sorted(set(ECOSYSTEM_HOSTS["Go"]) | {h.strip().lower() for h in extra_hosts if h and h.strip()})
    staging = tempfile.mkdtemp(prefix="aegis-gomod-")
    keep = None
    try:
        for name in ECOSYSTEM_FILES["Go"]:
            for rel in [os.path.normpath(os.path.join(project, d)) for d in ["", *local]]:
                if _file_sha3(os.path.join(repo, rel), name) is not None:
                    os.makedirs(os.path.join(staging, rel), exist_ok=True)
                    shutil.copyfile(os.path.join(repo, rel, name), os.path.join(staging, rel, name))
        os.makedirs(os.path.join(staging, "tmp"), exist_ok=True)
        docker = getattr(runner, "backend", "docker") == "docker"
        cache = "/deps/gomodcache" if docker else os.path.join(staging, "gomodcache")
        env = {**_GO_ENV, "GOMODCACHE": cache}
        argv = ["go", *(["-C", project] if project else []), "mod", "download"]
        try:
            r = runner.add_dependencies(staging, argv, hosts, env)
        except OSError as e:
            raise ResolveError(f"go could not start ({type(e).__name__}); use the Go sandbox image "
                               "(`aegis sandbox build --go`)") from None
        if not r.passed:
            why = failure_reason(r, "", hosts)
            if "GOTOOLCHAIN" in why or "requires go" in why:
                why = f"go.mod needs a newer Go than the image toolchain (the sandbox never downloads one): {why}"
            raise ResolveError("`go mod download`: " + why)
        keep = tempfile.mkdtemp(prefix="aegis-gocache-")
        dest = os.path.join(keep, "gomodcache")
        host_cache = os.path.join(staging, "gomodcache")
        if os.path.isdir(host_cache):
            shutil.move(host_cache, dest)
        else:
            os.makedirs(dest)  # a module with no requirements downloads nothing
        sums = _file_sha3(os.path.join(staging, project), "go.sum")
        gosum = _read(os.path.join(staging, project), "go.sum").decode("utf-8", "replace") if sums else ""
        try:
            image_id = runner.image_id()
        except Exception:  # identity is informational here; the cache hash is what the bundle binds
            image_id = "unknown"
        return GoModules(dest, "locked" if _file_sha3(root, "go.sum") else "resolved", _file_sha3(root, "go.mod"),
                         _file_sha3(root, "go.sum"), _cache_sha3(dest), _go_modules(gosum), image_id, hosts)
    except BaseException:
        if keep:
            _rmtree_rw(keep)
        raise
    finally:
        _rmtree_rw(staging)
