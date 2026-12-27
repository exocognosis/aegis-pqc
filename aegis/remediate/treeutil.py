"""Copying, hashing and describing the tree a run works on. Shared by the orchestrator and the deterministic TLS run."""
from __future__ import annotations

import ctypes
import hashlib
import os
import re
import shutil
import subprocess
import sys

from .. import policy_profile
from ..findings import ranked


def _copy_ignore(repo: str, dangling: bool = False, seen: list | None = None):
    """Names never copied into the run tree. `<repo>/.aegis/mcp` holds earlier MCP runs (their trees, tests and
    records); copying it would nest runs and let old migrated code be scanned and test-discovered.
    dangling: also leave out links whose target does not exist, which copytree cannot follow (and whose own
    `ignore_dangling_symlinks` resolves relative links from the wrong directory); their paths are added to seen."""
    base = shutil.ignore_patterns(".git", "__pycache__", ".venv", "target", "node_modules")
    top = os.path.realpath(os.path.join(repo, ".aegis"))

    def ignore(d, names):
        out = set(base(d, names))
        if os.path.realpath(d) == top and "mcp" in names:
            out.add("mcp")
        for n in names if dangling else ():
            p = os.path.join(d, n)
            if n not in out and os.path.islink(p) and not os.path.exists(p):
                out.add(n)
                if seen is not None:
                    seen.append(os.path.relpath(p, repo).replace(os.sep, "/"))
        return out
    return ignore


_clonefile = getattr(ctypes.CDLL(None, use_errno=True), "clonefile", None) if sys.platform == "darwin" else None


def _clone(src, dst):
    """shutil.copy2, but on macOS an APFS clone where that works: same content, mode and times, and no disk space until
    one side changes. Every mutant gets its own copy of the tree, Cargo's build output (gigabytes) included."""
    if _clonefile is None or _clonefile(os.fsencode(src), os.fsencode(dst), 0) != 0:
        shutil.copy2(src, dst)
    return dst


def copy_tree(src: str, dst: str) -> None:
    shutil.copytree(src, dst, copy_function=_clone)


def _tree_walk(root: str):
    """(tree-relative path, absolute path) in hash order, excluding .aegis/, caches and Cargo build output
    (`target/` next to a Cargo.toml)."""
    for d, dirs, files in os.walk(root):
        build = {"target"} if "Cargo.toml" in files else set()
        dirs[:] = sorted(x for x in dirs if x not in (".aegis", ".git", "__pycache__", ".pytest_cache") and x not in build)
        for f in sorted(files):
            p = os.path.join(d, f)
            yield os.path.relpath(p, root).replace("\\", "/"), p


def tree_files(root: str) -> set[str]:
    """The tree-relative paths tree_sha3 would hash."""
    return {rel for rel, _ in _tree_walk(root)}


def tree_sha3(root: str, files: set[str] | None = None) -> str:
    """Content hash of a tree: SHA3-256 over sorted (path, SHA3-256(content)), so a verifier can recompute it from a
    checkout. files: hash only these tree-relative paths (the run passes the repository's own files plus what the
    patch and its tests changed, so files the test suite wrote during the run are left out)."""
    h = hashlib.sha3_256()
    for rel, p in _tree_walk(root):
        if files is not None and rel not in files:
            continue
        if os.path.islink(p):  # only in trees copied with their links (tls_run.py): the link itself, not its target
            h.update(rel.encode() + b"\0" + hashlib.sha3_256(b"link:" + os.readlink(p).encode()).digest())
            continue
        with open(p, "rb") as fh:
            h.update(rel.encode() + b"\0" + hashlib.sha3_256(fh.read()).digest())
    return h.hexdigest()


def _repo_ref(repo: str) -> tuple[str, str | None]:
    """(repository reference without credentials, HEAD commit or None)."""
    def git(*args):
        try:
            r = subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True, timeout=30, check=False)
            return r.stdout.strip() if r.returncode == 0 else None
        except OSError:
            return None
    top = git("rev-parse", "--show-toplevel")
    if not top or os.path.realpath(top) != os.path.realpath(repo):
        # Not a repository root (or inside someone else's repo): describe the directory only.
        return os.path.basename(os.path.abspath(repo)), None
    remote = git("config", "--get", "remote.origin.url")
    if remote:
        remote = re.sub(r"^(https?://)[^/@]+@", r"\1", remote)  # drop any embedded credentials
    return remote or os.path.basename(os.path.abspath(repo)), git("rev-parse", "HEAD")


def _item_inventory(inv: dict, w: WorkItem) -> dict:
    findings = [f for f in inv["findings"] if f["file"] in w.files]
    counted = ranked(findings)  # as the scanner counts: an unconfirmed finding is listed but plans no work
    algs = sorted({f["algorithm"] for f in counted})
    if inv.get("policy"):  # the item's bundle speaks for its own files only
        pol, own = inv["policy"], lambda sites: [s for s in sites if s.rsplit(":", 1)[0] in w.files]
        sets = {a: own(s) for a, s in pol["parameter_sets"].items() if own(s)}
        inv = {**inv, "policy": policy_profile.evaluate(sets, pol["profile"])}
    return {**inv, "findings": findings, "finding_count": len(findings),
            "by_algorithm": {a: sum(1 for f in counted if f["algorithm"] == a) for a in algs}}
