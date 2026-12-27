"""Patch applier: the gate between a model's proposed diff and the code.

Rejects, before anything touches disk:
- paths that are absolute, contain '..', or point into .git
- files outside the work item's allowed paths
- deletions, renames, mode changes, symlinks and binary patches
- any change to test files (the test author writes new tests separately)
- CI and build scripts
- dependency manifests gaining anything but plain registry version requirements for
  allowlisted names, parsed per format (no git/path/registry/URL/VCS sources, renames or
  go.mod `replace`; a go.mod `// indirect` requirement is accepted only if no added Go
  code imports it)
- lockfiles (go.sum, Cargo.lock) changed without a manifest change next to them
- a mismatch between the diff's files and the proposal's declared `touches`
Then `git apply --check` and `git apply` inside the disposable tree.
"""
from __future__ import annotations

import os
import re
import subprocess
import tempfile
import tomllib
from dataclasses import dataclass, field

from .. import rollout_helper
from . import workitems
from .workitems import ALLOWED_DEPS, WorkItem, is_test_path

FORBIDDEN_PREFIXES = (".github/", ".gitlab-ci", ".circleci/", ".git/")
FORBIDDEN_NAMES = {"Makefile", "Dockerfile", "Jenkinsfile", "setup.py", "noxfile.py", "tox.ini", "conftest.py"}
MANIFESTS = {"requirements.txt", "pyproject.toml", "go.mod", "Cargo.toml", "package.json"}
# Lockfiles pin what the (allowlist-checked) manifest next to them resolves to; they carry no code.
LOCKFILES = {"go.sum": "go.mod", "Cargo.lock": "Cargo.toml"}
_HDR = re.compile(r"^(---|\+\+\+) (\S+)")


@dataclass
class ApplyResult:
    ok: bool
    errors: list = field(default_factory=list)
    paths: tuple = ()

    def feedback(self) -> str:
        return "Patch rejected by Aegis patch applier:\n" + "\n".join(f"- {e}" for e in self.errors)


def _strip(p: str) -> str:
    return p[2:] if p.startswith(("a/", "b/")) else p


_HELPER_STEM = os.path.splitext(rollout_helper.FILENAME)[0].lower()


def _shadows_helper(path: str) -> bool:
    """True when any path segment's stem is the helper's name, case-insensitively: the file itself, a package
    directory of that name (which beats the module), a .pyi stub, or any other case or extension."""
    return any(os.path.splitext(seg)[0].lower() == _HELPER_STEM for seg in path.replace("\\", "/").split("/"))


def diff_paths(diff: str) -> tuple[list[tuple[str, str]], list[str]]:
    """Return ([(old, new), ...], errors) from unified diff headers."""
    pairs, errors, old = [], [], None
    for line in diff.splitlines():
        if line.startswith(("GIT binary patch", "Binary files ")):
            errors.append("binary patches are not allowed")
        if re.match(r"^(old mode|new mode|deleted file mode|rename from|rename to|similarity index|copy from)", line):
            errors.append(f"not allowed in a migration patch: {line.split(' ')[0]} {line.split(' ')[1]}")
        if re.match(r"^new file mode 120000", line):
            errors.append("symlinks are not allowed")
        m = _HDR.match(line)
        if not m:
            continue
        if m.group(1) == "---":
            old = m.group(2)
        elif old is not None:
            pairs.append((old, m.group(2))); old = None
    if not pairs:
        errors.append("no file headers found in diff")
    return pairs, errors


def check(diff: str, item: WorkItem, proposal: dict, tree: str) -> ApplyResult:
    pairs, errors = diff_paths(diff)
    paths, allowed_paths = [], workitems.allowed_paths(item, tree)
    for old, new in pairs:
        touched = [_strip(x) for x in (old, new) if x != "/dev/null"]
        helper = next((x for x in touched if _shadows_helper(x)), None)
        if helper is not None:
            errors.append(f"the rollout helper is provided by Aegis and may not be changed: {helper}"); continue
        if new == "/dev/null":
            errors.append(f"deleting files is not allowed: {_strip(old)}"); continue
        p = _strip(new)
        if old != "/dev/null" and _strip(old) != p:
            errors.append(f"renames are not allowed: {_strip(old)} -> {p}")
        norm = os.path.normpath(p).replace("\\", "/")
        if p.startswith("/") or norm.startswith("..") or "/../" in f"/{p}/" or norm != p:
            errors.append(f"unsafe path: {p}"); continue
        paths.append(p)
        base = os.path.basename(p)
        if any(p.startswith(x) for x in FORBIDDEN_PREFIXES) or base in FORBIDDEN_NAMES:
            errors.append(f"CI/build files may not be changed: {p}")
        elif is_test_path(p):
            errors.append(f"test files may not be changed by the refactor: {p}")
        elif base in MANIFESTS:
            errors += _check_manifest(diff, p, item.language)
        elif base in LOCKFILES:
            manifest = os.path.join(os.path.dirname(p), LOCKFILES[base]).replace("\\", "/").lstrip("/")
            if manifest not in {_strip(n) for _, n in pairs}:
                errors.append(f"{p}: lockfile changed without a change to {manifest}")
        elif not any(p.startswith(a) for a in allowed_paths):
            errors.append(f"outside the work item's allowed paths {list(allowed_paths)}: {p}")
        elif item.policy.reach == "workspace" and not p.endswith(".rs"):
            errors.append(f"only .rs files may be changed for this policy: {p}")
    if item.policy.max_patch_files and len(set(paths)) > item.policy.max_patch_files:
        errors.append(f"the patch changes {len(set(paths))} files; at most {item.policy.max_patch_files} are allowed")
    declared = set(proposal.get("touches", []))
    if declared != set(paths):
        errors.append(f"declared touches {sorted(declared)} do not match the diff {sorted(set(paths))}")
    allowed = set(ALLOWED_DEPS.get(item.language, ()))
    for d in proposal.get("new_dependencies", []):
        if d["name"] not in allowed:
            errors.append(f"dependency not on the allowlist: {d['name']}")
    if not errors:
        errors += _git_apply(diff, tree, check_only=True)
    return ApplyResult(not errors, errors, tuple(paths))


_GO_DIRECTIVE = re.compile(r"^go\s+(\d+)\.(\d+)(?:\.(\d+))?$")


def _go_directive_raise(diff: str, path: str) -> set[str]:
    """The `-go X` / `+go Y` pair of a go.mod diff when it is exactly one directive moved to a higher version; else none."""
    removed, added, in_file = [], [], False
    for line in diff.splitlines():
        if line.startswith("+++ "):
            in_file = _strip(line[4:].strip()) == path
        elif in_file and not line.startswith("--- ") and line[:1] in "+-" and _GO_DIRECTIVE.match(line[1:].strip()):
            (added if line[0] == "+" else removed).append(line[1:].strip())
    if len(removed) != 1 or len(added) != 1:
        return set()
    ver = lambda s: tuple(int(x or 0) for x in _GO_DIRECTIVE.match(s).groups())  # noqa: E731
    return {removed[0], added[0]} if ver(added[0]) > ver(removed[0]) else set()


def _check_manifest(diff: str, path: str, language: str, go_raise: bool = False) -> list[str]:
    """Each added manifest line must be structure (a comment, a block/section opener) or a plain
    registry version requirement for an allowlisted name. Sources (git/path/registry/URL/VCS),
    renames (`package =`), go.mod `replace`/`exclude`/`retract` and the like are all rejected.
    go_raise: only for the manifest change Aegis's own `go get` made (never a model's diff, which is checked without it):
    one `go` directive moved to a higher version is accepted, because the allowlisted module requires it (every circl
    release with ML-DSA needs go >= 1.22). GOTOOLCHAIN=local keeps it at or below the sandbox image's toolchain."""
    allowed = {_norm_dep(a) for a in ALLOWED_DEPS.get(language, ())}
    base = os.path.basename(path)
    raised = _go_directive_raise(diff, path) if go_raise and base == "go.mod" else set()
    errs, in_file, section = [], False, None
    for line in diff.splitlines():
        if line.startswith("+++ "):
            in_file, section = _strip(line[4:].strip()) == path, None
            continue
        if line.startswith("--- ") or not in_file:
            continue
        body = line[1:].strip()
        if body in raised:
            continue
        if line.startswith("-") and body:
            errs.append(f"removing lines from {path} is not allowed")
            continue
        if base == "Cargo.toml" and re.match(r"^\[.*\]$", body.split("#")[0].strip()):
            section = body.split("#")[0].strip()  # tracked over context and added lines alike
        if not line.startswith("+") or not body:
            continue
        if base == "go.mod":
            err = _go_mod_line(diff, body, set(ALLOWED_DEPS.get(language, ())))
        elif base == "Cargo.toml":
            err = _cargo_line(body, allowed, section)
        elif base == "requirements.txt":
            err = _requirements_line(body, allowed)
        elif base == "pyproject.toml":
            err = _pyproject_line(body, allowed)
        else:
            err = _package_json_line(body, allowed)
        if err:
            errs.append(f"{path}: {err}: {body[:80]}")
    return errs


_GO_VERSION = r"v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?"
_GO_REQ = re.compile(rf"^(?:require\s+)?(\S+)\s+({_GO_VERSION})(\s+// indirect)?$")
_CARGO_VERSION = re.compile(r"^[0-9A-Za-z.*^~=<>, +-]+$")
_CARGO_SAFE_KEYS = {"version", "features", "default-features", "default_features", "optional"}
_CARGO_DEP_SECTIONS = re.compile(r"^\[(?:target\.[^\]]+\.)?(?:dev-|build-)?dependencies\]$")
_PEP508 = re.compile(
    r"^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(\[[A-Za-z0-9._,\s-]*\])?\s*"
    r"((?:(?:===|==|!=|<=|>=|~=|<|>)\s*[0-9A-Za-z.*+!-]+\s*,?\s*)*)"
    r"(;[^@/\\:]*)?$")
_POETRY_VERSION = re.compile(r"^[0-9A-Za-z.*^~=<>!, |-]+$")
_POETRY_SAFE_KEYS = {"version", "extras", "optional", "markers", "python"}
_NPM_RANGE = re.compile(r'^"(@?[\w.-]+(?:/[\w.-]+)?)"\s*:\s*"([\w.*^~<>=| -]+)",?$')


def _norm_dep(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _go_mod_line(diff: str, body: str, allowed: set) -> str | None:
    if body in ("require (", ")") or body.startswith("//"):
        return None
    m = _GO_REQ.match(body)
    if not m:
        return "only `require <module> <version>` lines may be added"
    module, indirect = m.group(1), bool(m.group(3))
    if module in allowed:
        return None
    if indirect:
        return "`// indirect` requirement is imported by the patch" if _go_imports_added(diff, module) else None
    return "added line is not an allowlisted dependency"


def _cargo_line(body: str, allowed: set, section: str | None) -> str | None:
    if body.startswith("#"):
        return None
    if body == "[dependencies]":
        return None
    if body.startswith("["):
        return "only a `[dependencies]` header may be added"
    if section is not None and not _CARGO_DEP_SECTIONS.match(section):
        return f"dependencies may only be added under a dependencies table, not {section}"
    try:
        doc = tomllib.loads(body)
    except tomllib.TOMLDecodeError:
        return "added line is not a plain `name = \"version\"` dependency"
    if len(doc) != 1:
        return "one dependency per line"
    ((name, spec),) = doc.items()
    if _norm_dep(name) not in allowed:
        return "added line is not an allowlisted dependency"
    if isinstance(spec, str):
        ver = spec
    elif isinstance(spec, dict) and set(spec) <= _CARGO_SAFE_KEYS and isinstance(spec.get("version"), str):
        ver = spec["version"]
    else:
        return "only a registry version requirement is allowed (no git/path/registry/package/workspace)"
    return None if _CARGO_VERSION.match(ver) else "version requirement is not a plain registry version"


def _requirement(req: str, allowed: set) -> str | None:
    m = _PEP508.match(req.strip())
    if not m:
        return "only `name[extras] <version specifiers>` requirements are allowed (no URLs, VCS or options)"
    return None if _norm_dep(m.group(1)) in allowed else "added line is not an allowlisted dependency"


def _requirements_line(body: str, allowed: set) -> str | None:
    if body.startswith("#"):
        return None
    return _requirement(re.sub(r"\s+#.*$", "", body), allowed)


def _pyproject_line(body: str, allowed: set) -> str | None:
    if body.startswith("#") or body in ("[dependencies]", "[tool.poetry.dependencies]", "]", "dependencies = ["):
        return None
    m = re.match(r"""^(["'])([^"']*)\1\s*,?\s*(#.*)?$""", body)  # an item of a PEP 621 `dependencies` array
    if m:
        return _requirement(m.group(2), allowed)
    try:
        doc = tomllib.loads(body)
    except tomllib.TOMLDecodeError:
        return "added line is not a plain dependency requirement"
    if len(doc) != 1:
        return "one dependency per line"
    ((name, spec),) = doc.items()
    if name in ("dependencies", "optional-dependencies") and isinstance(spec, list):  # one-line array
        for r in spec:
            if not isinstance(r, str) or (e := _requirement(r, allowed)):
                return e or "dependency array items must be strings"
        return None
    if _norm_dep(name) not in allowed:
        return "added line is not an allowlisted dependency"
    if isinstance(spec, dict) and set(spec) <= _POETRY_SAFE_KEYS and isinstance(spec.get("version"), str):
        spec = spec["version"]
    if isinstance(spec, str) and _POETRY_VERSION.match(spec):
        return None
    return "only a registry version requirement is allowed (no git/path/url/source)"


def _package_json_line(body: str, allowed: set) -> str | None:
    m = _NPM_RANGE.match(body)
    if not m:
        return "only `\"name\": \"<semver range>\"` lines may be added"
    return None if _norm_dep(m.group(1)) in allowed else "added line is not an allowlisted dependency"


def _go_imports_added(diff: str, module: str) -> bool:
    """Does any line the diff adds to a .go file import `module` (or a package inside it)?"""
    in_go = False
    for line in diff.splitlines():
        if line.startswith("+++ "):
            in_go = line.rstrip().endswith(".go")
        elif in_go and line.startswith("+") and re.search(rf'"{re.escape(module)}(/[^"]*)?"', line):
            return True
    return False


def _git_apply(diff: str, tree: str, check_only: bool) -> list[str]:
    with tempfile.NamedTemporaryFile("w", suffix=".patch", delete=False) as f:
        f.write(diff if diff.endswith("\n") else diff + "\n"); name = f.name
    try:
        env = {**os.environ, "GIT_CEILING_DIRECTORIES": os.path.dirname(os.path.abspath(tree))}
        base = ["git", "apply", "--whitespace=nowarn", "-p1"] + (["--check"] if check_only else [])
        r = subprocess.run(base + [name], cwd=tree, capture_output=True, text=True, timeout=60, check=False, env=env)
        if r.returncode == 0:
            return []
        # Fallback: --recount recomputes hunk line counts from the hunk body, so a miscounted @@ header (a common
        # model error) does not fail an otherwise exact patch. Context and removed lines must still match. Not the
        # first try because git rejects some new-file hunks under --recount.
        r2 = subprocess.run(base[:3] + ["--recount"] + base[3:] + [name], cwd=tree, capture_output=True, text=True,
                            timeout=60, check=False, env=env)
        if r2.returncode == 0:
            return []
        return [f"git apply failed: {r.stderr.strip()[:500]}"] + diagnose_apply_failure(diff, tree, r.stderr)
    finally:
        os.unlink(name)


_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
MAX_DIAG = 3500


def _hunks(diff: str) -> dict[str, list[tuple[int, list[str]]]]:
    """{path: [(old_start, hunk body lines), ...]} from a unified diff."""
    out: dict[str, list] = {}
    path, cur = None, None
    for line in diff.splitlines():
        if line.startswith("+++ "):
            path = _strip(line[4:].strip().split("\t")[0]); cur = None
        elif line.startswith("--- "):
            cur = None
        elif path and (m := _HUNK.match(line)):
            cur = []; out.setdefault(path, []).append((int(m.group(1)), cur))
        elif cur is not None and line[:1] in (" ", "-", "+", "\\"):
            cur.append(line)
        elif cur is not None and line == "":
            cur.append(" ")  # a blank context line whose leading space was stripped
    return out


def diagnose_apply_failure(diff: str, tree: str, stderr: str) -> list[str]:
    """Actionable feedback for a rejected hunk (qualification finding C): what the hunk expected at that line,
    what the file actually has there, where the expected lines really are, and missing-context warnings."""
    notes, hunks = [], _hunks(diff)
    for m in re.finditer(r"patch failed: (.+?):(\d+)", stderr):
        path, start = m.group(1), int(m.group(2))
        cand = [h for h in hunks.get(path, []) if h[0] == start] or hunks.get(path, [])[:1]
        if not cand:
            continue
        body = cand[0][1]
        expected = [x[1:] for x in body if x[:1] in (" ", "-")]
        try:
            with open(os.path.join(tree, path), encoding="utf-8", errors="replace") as fh:
                actual = fh.read().splitlines()
        except OSError:
            notes.append(f"{path}: the file does not exist in the tree; create it with a `--- /dev/null` hunk instead.")
            continue
        msg = [f"{path}, hunk at line {start}:"]
        if body and body[-1][:1] in ("+", "-"):
            msg.append("  the hunk ends without trailing context lines; end every hunk with 1-3 unchanged lines "
                       "copied exactly from the file, or git anchors it to the end of the file.")
        if body and body[0][:1] in ("+", "-") and start > 1:
            msg.append("  the hunk starts without leading context lines; begin it with 1-3 unchanged lines.")
        if not expected:
            msg.append("  the hunk has no context or removed lines, so git cannot locate it.")
        else:
            n = len(expected)
            found = [i + 1 for i in range(len(actual) - n + 1) if actual[i:i + n] == expected]
            if found and start not in found:
                msg.append(f"  its context and removed lines match the file at line {found[0]}, not {start}: "
                           "fix the @@ line numbers.")
            elif not found:
                base = start - 1
                for k, exp in enumerate(expected):
                    got = actual[base + k] if 0 <= base + k < len(actual) else "<end of file>"
                    if got != exp:
                        msg.append(f"  line {start + k} differs. Your hunk has:\n    {exp!r}\n  the file has:\n    {got!r}")
                        stripped = [i + 1 for i, a in enumerate(actual) if a.strip() == exp.strip() and exp.strip()]
                        if stripped and actual[stripped[0] - 1] != exp:
                            msg.append(f"  (the same text with different whitespace/indentation is at line {stripped[0]})")
                        break
                lo, hi = max(0, base - 2), min(len(actual), base + n + 2)
                msg.append(f"  the file at lines {lo + 1}-{hi} is:\n" +
                           "\n".join(f"    {i + 1:>5} | {actual[i]}" for i in range(lo, hi)))
        notes.append("\n".join(msg))
    text = "\n".join(notes)
    if len(text) > MAX_DIAG:
        text = text[:MAX_DIAG] + "\n  ... (truncated)"
    return [text] if text else []


def apply(diff: str, item: WorkItem, proposal: dict, tree: str) -> ApplyResult:
    res = check(diff, item, proposal, tree)
    if res.ok:
        errs = _git_apply(diff, tree, check_only=False)
        if errs:
            return ApplyResult(False, errs, res.paths)
    return res
