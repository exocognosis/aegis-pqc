"""Deterministic Core (core/, ADR 0001) vs the Python reference engine.

1. Rule-table sync: core/rules/rules.json must carry exactly aegis/rules.py's line-pass rules, in order, with the
   one documented regex rewrite (Rust has no lookahead).
2. Raw-line-tier parity: on the scanner corpora the Rust line pass must find the same (file, line, rule) set, file
   count and line count as the Python scanner's own rule selector, `aegis.scanner._winning_rule(line, None)` (the
   raw-line tier, used for files the lexer cannot classify). It is not full-scanner parity: the lexer tiers,
   tree-sitter pass and kex_usage reclassification are Python-only in Phase 1 (ADR 0001, D4).

The parity test needs the built binary (core/target/release/aegis-core, or AEGIS_CORE_BIN) and is skipped without it.
"""
import json
import os
import subprocess

import pytest

from aegis.rules import LANGUAGES, RULES, SKIP_DIRS, TNFL_BASE, TNFL_LONG_LIVED
from aegis.scanner import _winning_rule

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORE_RULES = os.path.join(ROOT, "core", "rules", "rules.json")
REWRITES = {"RSA_KEYGEN": (r"(?!\d)", "(?:[^0-9]|$)"), "JWT_CLASSICAL": ("ES256(?![0-9])", "ES256(?:[^0-9]|$)")}
CORPORA = ["bench/scanner-corpus", "bench/scanner-heldout", "examples", "tests/fixtures", "aegis"]


def _core_rules():
    with open(CORE_RULES, encoding="utf-8") as f:
        return json.load(f)


def test_core_rules_match_python_rules():
    core = _core_rules()
    assert [r["id"] for r in core["rules"]] == [r[0] for r in RULES]
    for (rid, pat, alg, cat, sev, hndl, rep, fips), c in zip(RULES, core["rules"]):
        old, new = REWRITES.get(rid, (None, None))
        assert c["pattern"] == (pat.replace(old, new) if old else pat), rid
        assert (c["algorithm"], c["category"], c["severity"], c["hndl"], c["replacement"], c["standard"]) == \
            (alg, cat, sev, hndl, rep, fips), rid
        assert c["tnfl"] == TNFL_BASE[rid], rid
    assert core["tnfl_long_lived"] == TNFL_LONG_LIVED
    assert core["languages"] == LANGUAGES
    assert sorted(core["skip_dirs"]) == sorted(SKIP_DIRS)


def _python_line_pass(root):
    hits, files, loc = set(), 0, 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            if os.path.splitext(fn)[1].lower() not in LANGUAGES:
                continue
            p = os.path.join(dirpath, fn)
            try:
                text = open(p, encoding="utf-8", errors="ignore").read()
            except OSError:
                continue
            files += 1
            lines = text.splitlines()
            loc += len(lines)
            rel = os.path.relpath(p, root).replace(os.sep, "/")
            for i, line in enumerate(lines, 1):
                if len(line) > 2000:
                    continue
                hit = _winning_rule(line, None)
                if hit is not None:
                    hits.add((rel, i, hit[0]))
    return hits, files, loc


def _core_bin():
    b = os.environ.get("AEGIS_CORE_BIN") or os.path.join(ROOT, "core", "target", "release", "aegis-core")
    return b if os.path.isfile(b) and os.access(b, os.X_OK) else None


@pytest.mark.parametrize("corpus", CORPORA)
def test_rust_line_pass_matches_python_oracle(corpus):
    binary = _core_bin()
    if binary is None:
        pytest.skip("aegis-core not built (cargo build --release in core/)")
    root = os.path.join(ROOT, corpus)
    out = subprocess.run([binary, "scan", root], capture_output=True, check=True).stdout
    inv = json.loads(out)
    rust = {(f["file"], f["line"], f["rule"]) for f in inv["findings"]}
    py, files, loc = _python_line_pass(root)
    assert rust == py, {"only_rust": sorted(rust - py)[:10], "only_python": sorted(py - rust)[:10]}
    assert (inv["files_scanned"], inv["lines_scanned"]) == (files, loc)
    assert inv["finding_count"] == len(rust)
