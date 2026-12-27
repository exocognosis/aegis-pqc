"""Context builder: the minimum code a model needs for one work item.

Deterministic. Includes the target files, files that reference them, and the
existing tests that reference them, within size caps. A target file over MAX_FILE_CHARS is sent as an excerpt
(`excerpt`): the import block plus the minimal enclosing function/class of each finding (Python, via `ast`) or a
±WINDOW-line window (other languages), every shown line prefixed with its real line number. The model still
answers with a unified diff against the real file, which the guarded applier checks as usual. Everything returned is
untrusted repository content; the inference port fences and scrubs it."""
from __future__ import annotations

import os
import re

from ..inference import CodeFile
from ..rules import SKIP_DIRS
from .workitems import WorkItem, is_test_path

MAX_FILE_CHARS = 40_000
MAX_TOTAL_CHARS = 120_000
CODE_EXT = {".py", ".go", ".rs", ".ts", ".js", ".java"}
# Dependency manifests shown to the model so it sees what is already required (lockfiles carry no signal).
MANIFESTS = ("go.mod", "Cargo.toml")


class ContextTooLarge(Exception):
    """A target file exceeds the cap even as an excerpt, or no anchor line was found in it, so the item HOLDs."""


WINDOW = 60            # lines around an anchor for languages without an AST slicer
IMPORT_SCAN_LINES = 200
_IMPORT_LINE = re.compile(r"^\s*($|//|/\*|\*|#(?!\[)|package\b|import\b|from\b|use\b|extern crate\b|mod\b|"
                          r"#include\b|using\b|require\b|const\s+\w+\s*=\s*require\()")
EXCERPT_HEADER = ("[Aegis excerpt of a large file: {lines} lines. Only the regions below are shown. Each shown line "
                  "is prefixed with its real line number and ' | '. Your diff must use the real line numbers and the "
                  "exact line text WITHOUT the prefix, and may only change lines inside the shown regions.]")


def _anchor_lines(text: str, item: WorkItem) -> list[int]:
    pats = [p for p in item.policy.patterns if p.language == item.language]
    return [i for i, ln in enumerate(text.splitlines(), 1) if any(p.matches(ln) for p in pats)]


def _python_regions(text: str, anchors: list[int]) -> list[tuple[int, int, str]] | None:
    import ast
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return None
    regions = [(n.lineno, n.end_lineno or n.lineno, "imports") for n in tree.body
               if isinstance(n, (ast.Import, ast.ImportFrom))]
    scopes_ = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
    for a in anchors:
        enclosing = [n for n in scopes_ if n.lineno <= a <= (n.end_lineno or n.lineno)]
        if enclosing:
            n = min(enclosing, key=lambda x: (x.end_lineno or x.lineno) - x.lineno)
            start = min([d.lineno for d in getattr(n, "decorator_list", [])] + [n.lineno])
            regions.append((start, n.end_lineno or n.lineno, f"{type(n).__name__} {n.name}"))
            for outer in enclosing:  # header line of each enclosing class, so a method is shown in its class
                if outer is not n and isinstance(outer, ast.ClassDef):
                    regions.append((outer.lineno, outer.lineno, f"class {outer.name} header"))
        else:
            regions.append((max(1, a - 10), a + 10, "module level"))
    return regions


def _window_regions(lines: list[str], anchors: list[int]) -> list[tuple[int, int, str]]:
    end, in_block = 0, False
    for i, ln in enumerate(lines[:IMPORT_SCAN_LINES], 1):
        if in_block:  # inside a parenthesized Go import ( ... ) block
            end = i
            in_block = ln.strip() != ")"
            continue
        if not _IMPORT_LINE.match(ln):
            break
        end = i
        in_block = bool(re.match(r"^\s*import\s*\(\s*$", ln))
    regions = [(1, end, "imports")] if end else []
    regions += [(max(1, a - WINDOW), min(len(lines), a + WINDOW), f"around line {a}") for a in anchors]
    return regions


def excerpt(rel: str, text: str, item: WorkItem) -> str:
    """The large-file excerpt sent instead of the whole file (see EXCERPT_HEADER)."""
    anchors = _anchor_lines(text, item)
    if not anchors:
        raise ContextTooLarge(f"{rel} is {len(text)} chars (cap {MAX_FILE_CHARS}) and no finding line was located")
    lines = text.splitlines()
    regions = (_python_regions(text, anchors) if rel.endswith(".py") else None) or _window_regions(lines, anchors)
    regions = sorted((max(1, a), min(len(lines), b), why) for a, b, why in regions if a <= b)
    merged: list[list] = []
    for a, b, why in regions:
        if merged and a <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], b)
            if why not in merged[-1][2]:
                merged[-1][2] += "; " + why
        else:
            merged.append([a, b, why])
    width = len(str(len(lines)))
    out = [EXCERPT_HEADER.format(lines=len(lines))]
    for a, b, why in merged:
        out.append(f"--- lines {a}-{b} ({why}) ---")
        out.extend(f"{i:>{width}} | {lines[i - 1]}" for i in range(a, b + 1))
    body = "\n".join(out) + "\n"
    if len(body) > MAX_FILE_CHARS:
        raise ContextTooLarge(f"{rel}: even the excerpt is {len(body)} chars (cap {MAX_FILE_CHARS})")
    return body


_RUST_PUBLIC = re.compile(r"(?m)^\s*pub\s+(?:async\s+)?(?:fn|struct|enum)\s+(\w+)")
_RUST_EPHEMERAL = re.compile(r"\beph(?:emeral)?_\w+|\w_eph(?:emeral)?(?:_\w+)?\b|\bsecp256k1::PublicKey\b")


def _walk(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("."))
        for fn in sorted(filenames):
            if os.path.splitext(fn)[1] in CODE_EXT:
                yield os.path.relpath(os.path.join(dirpath, fn), root).replace("\\", "/")


def _read(root, rel):
    with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as f:
        return f.read()


def _manifests(root: str, item: WorkItem) -> list[str]:
    """go.mod / Cargo.toml from the item's directory up to the repository root, nearest first."""
    found, d = [], os.path.normpath(item.directory or ".")
    while True:
        for name in MANIFESTS:
            rel = os.path.normpath(os.path.join(d, name)).replace("\\", "/")
            if os.path.isfile(os.path.join(root, rel)) and rel not in found:
                found.append(rel)
        if d in (".", ""):
            return found
        d = os.path.dirname(d) or "."


def build_context(root: str, item: WorkItem) -> tuple[CodeFile, ...]:
    stems = {os.path.splitext(os.path.basename(f))[0] for f in item.files}
    wide = item.policy.reach == "workspace"
    if wide:  # the callers of the exchange, and the messages that carry its keys
        stems = {n for f in item.files for n in _RUST_PUBLIC.findall(_read(root, f))} or stems
    pattern = re.compile(r"\b(" + "|".join(map(re.escape, sorted(stems))) + r")\b") if stems else None
    targets, refs, tests, carriers = list(item.files), [], [], []
    for rel in _walk(root):
        if rel in item.files or pattern is None:
            continue
        if pattern.search(_read(root, rel)):
            (tests if is_test_path(rel) else refs).append(rel)
        elif wide and rel.endswith(".rs") and not is_test_path(rel) and _RUST_EPHEMERAL.search(_read(root, rel)):
            carriers.append(rel)
    if wide:  # smallest first: under the cap, one long file would push out several short ones
        for group in (refs, carriers):
            group.sort(key=lambda rel: (os.path.getsize(os.path.join(root, rel)), rel))
    manifests = _manifests(root, item)
    out, total = [], 0
    for rel in targets + manifests + refs + carriers + tests:
        text = _read(root, rel)
        if rel in targets and len(text) > MAX_FILE_CHARS:
            text = excerpt(rel, text, item)  # imports + enclosing scopes of the findings, real line numbers
        if len(text) > MAX_FILE_CHARS:
            text = text[:MAX_FILE_CHARS] + "\n# [truncated by Aegis context builder]\n"
        if total + len(text) > MAX_TOTAL_CHARS and rel not in targets:
            continue
        out.append(CodeFile(rel, text)); total += len(text)
    return tuple(out)
