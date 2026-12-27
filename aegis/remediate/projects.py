"""Which tests judge a work item. A run used to pick one test command for the whole repository, so a Rust item could be
called READY after an unrelated Python test passed, and a workspace member after `cargo test` ran only the root package.

Each item belongs to one Target: its language and the project (a directory) whose tests cover it. The orchestrator
resolves dependencies and runs the baseline once per target, and judges every item by its own target's tests."""
from __future__ import annotations

import os
import re
import sys
import tomllib
from dataclasses import dataclass

COMPILED = ("Go", "Rust")
_SKIP = {"node_modules", "target", "venv"}
GO_TEST = re.compile(r"Test[A-Za-z0-9_]*")


@dataclass(frozen=True)
class Target:
    language: str      # "Go", "Rust", or "Python" (pytest: every other item, as before)
    project: str = ""  # directory of the Go module or Cargo workspace ("": the repository root)
    problem: str = ""  # why no test command covers the item


def _join(*parts: str) -> str:
    p = os.path.normpath(os.path.join(*parts)).replace("\\", "/")
    return "" if p == "." else p


def _up(directory: str):
    """directory and each parent, down to "" (the repository root)."""
    d = _join(directory or ".")
    while True:
        yield d
        if not d:
            return
        d = _join(os.path.dirname(d) or ".")


def _file(tree: str, d: str, name: str) -> bool:
    p = os.path.join(tree, d, name)
    return os.path.isfile(p) and not os.path.islink(p)


def _cargo(tree: str, d: str) -> dict:
    with open(os.path.join(tree, d, "Cargo.toml"), "rb") as fh:
        return tomllib.loads(fh.read().decode("utf-8"))


def cargo_package(tree: str, directory: str) -> str | None:
    """The directory of the crate that compiles files in `directory`: the nearest Cargo.toml with a [package]."""
    for d in _up(directory):
        try:
            if _file(tree, d, "Cargo.toml") and "package" in _cargo(tree, d):
                return d
        except (OSError, ValueError):
            return None
    return None


def _cargo_workspace(tree: str, pkg: str) -> str:
    """The workspace root cargo uses for the crate: the nearest one at or above it that does not exclude it."""
    for d in _up(pkg):
        if not _file(tree, d, "Cargo.toml"):
            continue
        ws = _cargo(tree, d).get("workspace")
        if isinstance(ws, dict):
            out = [_join(d, e) for e in ws.get("exclude", []) if isinstance(e, str)]
            if any(pkg == e or pkg.startswith(e + "/") for e in out if e != pkg or d != pkg):
                return pkg
            return d
    return pkg


def is_workspace(tree: str, d: str) -> bool:
    try:
        return isinstance(_cargo(tree, d).get("workspace"), dict)
    except (OSError, ValueError):
        return False


def home(tree: str, pkg: str) -> str | None:
    """The workspace a crate belongs to, or None for a crate that is in none."""
    root = _cargo_workspace(tree, pkg)
    return root if is_workspace(tree, root) else None


def owns(tree: str, workspace: str, pkg: str) -> bool:
    try:
        return home(tree, pkg) == workspace
    except (OSError, ValueError):
        return False


def target_of(tree: str, language: str, directory: str) -> Target:
    if language == "Go":
        for d in _up(directory):
            if _file(tree, d, "go.mod"):
                return Target("Go", d)
        return Target("Go", problem="no go.mod at or above " + (directory or "the repository root"))
    if language == "Rust":
        pkg = cargo_package(tree, directory)
        if pkg is None:
            return Target("Rust", problem="no readable Cargo.toml with a [package] at or above "
                                          + (directory or "the repository root"))
        try:
            return Target("Rust", _cargo_workspace(tree, pkg))
        except (OSError, ValueError) as e:
            return Target("Rust", problem=f"a Cargo.toml above {pkg or 'the repository root'} cannot be read "
                                          f"({type(e).__name__})")
    return Target("Python")


def left_out(tree: str, packages, exclude) -> list[str]:
    """The excluded crates that contain a work item: leaving their tests out would judge the item by other code."""
    return sorted({_cargo(tree, p)["package"].get("name") for p in packages if p is not None} & set(exclude))


def excluded_by(tree: str, paths, exclude) -> list[str]:
    """The excluded crates that hold one of `paths`: a patch across a workspace may change more crates than its item's."""
    if not exclude:
        return []
    return left_out(tree, {cargo_package(tree, os.path.dirname(p)) for p in paths if p.endswith(".rs")}, exclude)


def rust_skipped_in(tree: str, packages, names) -> list[str]:
    """The Rust tests named by --test-skip that one of these crates may define: matched by the function's own name."""
    if not names:
        return []
    found = set()
    for pkg in {p for p in packages if p is not None}:
        top = os.path.join(tree, pkg)
        for d, dirs, files in os.walk(top):
            dirs[:] = [x for x in dirs if x != "target" and not x.startswith(".")
                       and not _file(tree, _join(pkg, os.path.relpath(os.path.join(d, x), top)), "Cargo.toml")]
            for f in files:
                if f.endswith(".rs") and not os.path.islink(os.path.join(d, f)):
                    with open(os.path.join(d, f), encoding="utf-8", errors="replace") as fh:
                        defined = set(re.findall(r"\bfn\s+(\w+)", fh.read()))
                    found |= {n for n in names if n.split("::")[-1] in defined}
    return sorted(found)


def skipped_in(tree: str, directories, names) -> list[str]:
    """The Go tests named by --test-skip that a work item's own package defines."""
    found = set()
    for d in directories:
        for f in sorted(os.listdir(os.path.join(tree, d))):
            if f.endswith("_test.go") and _file(tree, d, f):
                with open(os.path.join(tree, d, f), encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
                found |= {n for n in names if re.search(rf"\bfunc\s+{re.escape(n)}\b", text)}
    return sorted(found)


def narrow(tree: str, target: Target, cmd: list[str], paths) -> list[str] | None:
    """cmd cut down to the Go packages or the crates that hold `paths`, or None when it cannot be. These tests are
    part of the whole suite, so a mutant they kill needs no more runs; one they miss still has to face the whole suite."""
    p = target.project
    if any(p and not x.startswith(p + "/") for x in paths):
        return None
    dirs = sorted({os.path.dirname(x) for x in paths})
    if target.language == "Go" and cmd[:2] == ["go", "test"] and cmd[-1] == "./...":
        return [*cmd[:-1], *("./" + os.path.relpath(d or ".", p or ".").replace(os.sep, "/") for d in dirs)]
    if target.language == "Rust" and cmd[:3] == ["cargo", "test", "--quiet"]:
        try:
            names = sorted({_cargo(tree, cargo_package(tree, d))["package"]["name"] for d in dirs})
        except (OSError, TypeError, KeyError, ValueError):
            return None
        # Keep what --test-skip leaves out: such a test fails on any code here, so it would "kill" every mutant.
        rest = cmd[cmd.index("--"):] if "--" in cmd else []
        return ["cargo", "test", "--quiet", *(x for n in names for x in ("-p", n)), "--target-dir", "target", *rest]
    return None


def command(tree: str, target: Target, backend: str, packages=(), exclude=(), skip=()) -> list[str] | None:
    """The test command for a target, run in its project's directory (cargo reads .cargo/config.toml from there) with the
    whole repository in place; None when it has no tests. packages: the crates of
    the items it must cover, so a root package's `cargo test` is widened to its workspace when one is a member.
    exclude: crates of that workspace the operator leaves out of the tests (--test-exclude).
    skip: Go and Rust tests the operator leaves out by exact name (--test-skip)."""
    p = target.project
    if target.problem:
        return None
    if target.language == "Go":
        skip = [t for t in skip if GO_TEST.fullmatch(t)]
        return ["go", "test", *(["-skip", f"^({'|'.join(skip)})$"] if skip else []), "./..."]
    if target.language == "Rust":
        ws = _cargo(tree, p).get("workspace")
        chosen = isinstance(ws, dict) and "default-members" in ws  # may leave out any crate, the root one included
        wide = chosen or isinstance(ws, dict) and "package" in _cargo(tree, p) and any(x != p for x in packages)
        # Per-tree target dir, whatever CARGO_TARGET_DIR says: mutant copies keep their source mtimes, so a target dir
        # shared between trees lets cargo reuse another tree's build (a mutant's, say) as fresh.
        without = [x for name in exclude for x in ("--exclude", name)] if isinstance(ws, dict) else []
        return ["cargo", "test", "--quiet", *(["--workspace"] if wide or without else []), *without,
                "--target-dir", "target", *(["--", *(x for t in skip for x in ("--skip", t)), "--exact"] if skip else [])]
    return pytest_command(tree, backend)


def pytest_command(tree: str, backend: str) -> list[str] | None:
    for _, dirnames, files in os.walk(tree):
        dirnames[:] = [d for d in dirnames if not d.startswith(".") and d not in _SKIP]
        if any(f.startswith("test_") and f.endswith(".py") or f.endswith("_test.py") for f in files):
            return ["python" if backend == "docker" else sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
                    "-rfE", "--continue-on-collection-errors"]
    return None


def default_target(tree: str) -> Target:
    """The repository root's own tests: used for the report when no item is left to run."""
    if os.path.exists(os.path.join(tree, "go.mod")):
        return Target("Go")
    return Target("Rust") if os.path.exists(os.path.join(tree, "Cargo.toml")) else Target("Python")


def missing_submodules(repo: str) -> list[str]:
    """Paths of the git submodules .gitmodules names that are not checked out (absent or empty)."""
    try:
        with open(os.path.join(repo, ".gitmodules"), encoding="utf-8", errors="replace") as fh:
            paths = [ln.split("=", 1)[1].strip() for ln in fh if ln.split("=")[0].strip() == "path" and "=" in ln]
    except OSError:
        return []
    out = []
    for p in paths:
        full = os.path.join(repo, p)
        if not os.path.isdir(full) or not os.listdir(full):
            out.append(p)
    return sorted(out)
