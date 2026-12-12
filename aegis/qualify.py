"""Model qualification (remediation v1 spec §8).

Runs the remediation pipeline on a fixed set of fixtures (and optionally real
repositories) with one model, then reports how often it reached a signed SHIP,
how many attempts it needed, what it cost in tokens, and why it held.
Run it against a client's model before every pilot.

Fixture expectations (`<fixture>/expected.json`, next to `before/`):
  outcome       "SHIP" or "HOLD": what a correct model reaches on this fixture
  hold_reasons  for HOLD fixtures: "any", or a list of accepted reasons ("refusal", "budget", ...)
  unchanged     paths that must be byte-identical to `before/` afterwards (decoys)
  reference     tree the recorded reference run replays ("after" by default; "refuse" = the model declines)
A SHIP only counts as correct if the hidden acceptance tests in `<fixture>/acceptance/` (never shown to
the model) pass on the shipped tree. `score` = correct fixtures / fixtures with an expectation."""
from __future__ import annotations

import datetime
import json
import os
import shutil
import sys
import tempfile
from collections import Counter
from dataclasses import asdict

from . import scope as scopes
from .remediate.orchestrator import Budgets, Orchestrator

DEFAULT_FIXTURES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "tests", "fixtures", "remediation")


def discover(fixtures_dir: str) -> list[tuple[str, str]]:
    """[(name, path-to-before-tree)] for every fixture directory containing before/, except replay-only fixtures
    (expected.json "qualification": false): they exercise policies the qualification scope does not stage."""
    out = []
    for name in sorted(os.listdir(fixtures_dir)):
        before = os.path.join(fixtures_dir, name, "before")
        if os.path.isdir(before) and (load_expectation(before) or {}).get("qualification", True) is not False:
            out.append((name, before))
    return out


def load_expectation(before_path: str) -> dict | None:
    """The fixture's expected.json when `before_path` is a fixture's before/ tree, else None (plain repos)."""
    norm = os.path.normpath(before_path)
    p = os.path.join(os.path.dirname(norm), "expected.json")
    if os.path.basename(norm) != "before" or not os.path.exists(p):
        return None
    with open(p, encoding="utf-8") as f:
        exp = json.load(f)
    if exp.get("outcome") not in ("SHIP", "HOLD"):
        raise ValueError(f"{p}: outcome must be SHIP or HOLD")
    return exp


def qualify(port_factory, targets: list[tuple[str, str]], out_dir: str, sandbox, budgets: Budgets | None = None,
            allow_unsandboxed: bool = False, **orchestrator_options) -> dict:
    """port_factory(name) -> InferencePort. A fresh port per target keeps runs independent."""
    os.makedirs(out_dir, exist_ok=True)
    # Qualification measures the model across every supported policy, not the pilot allow-list (see
    # aegis/scope/qualification-v2.json); the scope used is recorded in the report.
    orchestrator_options.setdefault("scope", scopes.load(scopes.QUALIFICATION_SCOPE))
    rows, holds, model, fixtures = [], Counter(), None, []
    for name, path in targets:
        port = port_factory(name)
        model = model or asdict(port.describe())
        rec = Orchestrator(port, sandbox, budgets, allow_unsandboxed=allow_unsandboxed, **orchestrator_options).run(
            path, os.path.join(out_dir, name))
        fixtures.append(_score(name, path, os.path.join(out_dir, name, "tree"), rec, sandbox, allow_unsandboxed))
        for it in rec["items"]:
            shipped = it["verdict"] == "SHIP"
            if not shipped:
                holds[_reason(it["verdict"])] += 1
            ag = it.get("agent") or {}
            rows.append({"target": name, "item": it["id"], "policy": it["policy"], "shipped": shipped,
                         "verdict": it["verdict"], "patch_attempts": it["attempts"],
                         "test_attempts": it["test_attempts"], "mutants": len(it["mutants"]),
                         "equivalent": len((it["gate"] or {}).get("equivalent_mutants", [])), **it["usage"],
                         "turns": ag.get("turns", 0), "tool_calls": ag.get("tool_calls", 0),
                         "retries": ag.get("retries", 0)})
        if not rec["items"]:
            holds["no supported work items"] += 1
            rows.append({"target": name, "item": None, "shipped": False, "verdict": "no supported work items"})
    items = [r for r in rows if r["item"]]
    n = len(items)
    scored = [f for f in fixtures if f["correct"] is not None]
    report = {
        "tool": "aegis-pqc", "kind": "qualification-report",
        "generated_utc": datetime.datetime.now(datetime.UTC).isoformat(),
        "model": model, "scope": orchestrator_options["scope"].ref(), "targets": len(targets), "items": n,
        "shipped": sum(r["shipped"] for r in items),
        "pass_rate": round(sum(r["shipped"] for r in items) / n, 3) if n else 0.0,
        "mean_patch_attempts": round(sum(r["patch_attempts"] for r in items) / n, 2) if n else 0.0,
        "mean_test_attempts": round(sum(r["test_attempts"] for r in items) / n, 2) if n else 0.0,
        "mean_turns": round(sum(r["turns"] for r in items) / n, 2) if n else 0.0,
        "mean_tool_calls": round(sum(r["tool_calls"] for r in items) / n, 2) if n else 0.0,
        "mean_retries": round(sum(r["retries"] for r in items) / n, 2) if n else 0.0,
        "tokens_per_item": round(sum(r["input_tokens"] + r["output_tokens"] for r in items) / n) if n else 0,
        "hold_reasons": dict(holds.most_common()),
        "fixtures_scored": len(scored), "fixtures_correct": sum(f["correct"] for f in scored),
        "score": round(sum(f["correct"] for f in scored) / len(scored), 3) if scored else None,
        "by_expected": {o: f"{sum(f['correct'] for f in scored if f['expected'] == o)}/"
                           f"{sum(1 for f in scored if f['expected'] == o)}" for o in ("SHIP", "HOLD")},
        "fixtures": fixtures,
        "rows": rows,
    }
    with open(os.path.join(out_dir, "qualification-report.json"), "w") as f:
        json.dump(report, f, indent=2)
    return report


def _score(name: str, before: str, tree: str, rec: dict, sandbox, allow_unsandboxed: bool) -> dict:
    """One row per target: what happened, and whether it matches the fixture's expectation."""
    exp = load_expectation(before)
    verdicts = [it["verdict"] for it in rec["items"]]
    actual = "SHIP" if verdicts and all(v == "SHIP" for v in verdicts) else "HOLD"
    reason = None if actual == "SHIP" else next((_reason(v) for v in verdicts if v != "SHIP"), "no supported work items")
    row = {"target": name, "family": (exp or {}).get("family"), "expected": (exp or {}).get("outcome"),
           "actual": actual, "hold_reason": reason, "acceptance": None, "changed_decoys": [], "correct": None}
    if exp is None:
        return row
    row["changed_decoys"] = [p for p in exp.get("unchanged", []) if _read(os.path.join(before, p)) != _read(os.path.join(tree, p))]
    if exp["outcome"] == "SHIP":
        acc = os.path.join(os.path.dirname(os.path.normpath(before)), "acceptance")
        if actual == "SHIP" and os.path.isdir(acc):
            row["acceptance"] = _acceptance(tree, acc, sandbox, allow_unsandboxed)
        ok = actual == "SHIP" and (row["acceptance"] is None or row["acceptance"]["passed"])
    else:
        allowed = exp.get("hold_reasons", "any")
        ok = actual == "HOLD" and (allowed == "any" or reason in allowed)
    row["correct"] = bool(ok and not row["changed_decoys"])
    return row


def _read(path: str) -> bytes | None:
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError:
        return None


def _acceptance(tree: str, acc_dir: str, sandbox, allow_unsandboxed: bool) -> dict:
    """Run the hidden acceptance tests against a copy of the shipped tree, in the same sandbox.

    Python: `acceptance/` is copied in as `_aegis_acceptance/` and run with pytest.
    Go: `acceptance/*_test.go` go next to go.mod (same package); only `TestAegisAcceptance*` runs.
    Rust: `acceptance/*.rs` go into `tests/`; only those integration-test targets run."""
    with tempfile.TemporaryDirectory() as td:
        t = os.path.join(td, "tree")
        shutil.copytree(tree, t, ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache", "target"))
        if os.path.exists(os.path.join(t, "go.mod")):
            for f in sorted(os.listdir(acc_dir)):
                if f.endswith("_test.go"):
                    shutil.copy(os.path.join(acc_dir, f), os.path.join(t, f))
            cmd = ["go", "test", "-count=1", "-run", "^TestAegisAcceptance", "./..."]
        elif os.path.exists(os.path.join(t, "Cargo.toml")):
            cmd = ["cargo", "test", "--quiet", "--target-dir", "target"]  # never a shared target dir (see orchestrator)
            os.makedirs(os.path.join(t, "tests"), exist_ok=True)
            for f in sorted(os.listdir(acc_dir)):
                if f.endswith(".rs"):
                    shutil.copy(os.path.join(acc_dir, f), os.path.join(t, "tests", f))
                    cmd += ["--test", f[:-3]]
        else:
            shutil.copytree(acc_dir, os.path.join(t, "_aegis_acceptance"), ignore=shutil.ignore_patterns("__pycache__"))
            py = "python" if sandbox.backend == "docker" else sys.executable
            cmd = [py, "-m", "pytest", "-q", "-p", "no:cacheprovider", "_aegis_acceptance"]
        deps = None
        if cmd[0] == "cargo" and sandbox.backend == "docker":
            # Offline sandbox: the acceptance run needs the shipped lockfile's crates on disk (manifests only).
            from . import deps as depres
            try:
                deps = depres.vendor_cargo(tree, sandbox)
            except (depres.ManifestError, depres.ResolveError) as e:
                return {"passed": False, "output": f"vendoring the shipped tree's crates failed: {e}"}
        if cmd[0] == "go" and sandbox.backend == "docker":
            # Offline sandbox: the acceptance run needs the shipped tree's modules on disk (go.mod/go.sum only).
            from . import deps as depres
            try:
                deps = depres.fill_go_modcache(tree, sandbox)
            except (depres.ManifestError, depres.ResolveError) as e:
                return {"passed": False, "output": f"caching the shipped tree's Go modules failed: {e}"}
        try:
            r = sandbox.run(t, cmd, deps=deps)
        finally:
            if deps is not None:
                deps.release()
    if not r.isolated and not allow_unsandboxed:
        raise PermissionError("acceptance run was not isolated; pass allow_unsandboxed=True to accept")
    return {"passed": r.passed, "output": (r.stdout + "\n" + r.stderr).strip()[-2000:]}


def _reason(verdict: str) -> str:
    v = verdict.removeprefix("HOLD - ")
    return v.split(":")[0] if ":" in v else v


def summary(report: dict) -> str:
    m = report["model"] or {}
    lines = [f"Model: {m.get('provider')} / {m.get('model_requested')}",
             f"Pass rate: {report['shipped']}/{report['items']} items shipped ({report['pass_rate']:.0%})",
             (f"Mean attempts: patch {report['mean_patch_attempts']}, tests {report['mean_test_attempts']}"
              f" | tokens per item: {report['tokens_per_item']}")]
    if report.get("mean_turns"):
        lines.append(f"Agent loop: mean turns {report['mean_turns']}, tool calls {report['mean_tool_calls']}, "
                     f"retries {report['mean_retries']}")
    if report.get("score") is not None:
        lines.append(f"Score vs expectations: {report['fixtures_correct']}/{report['fixtures_scored']} fixtures "
                     f"({report['score']:.0%}); SHIP fixtures {report['by_expected']['SHIP']}, "
                     f"HOLD fixtures {report['by_expected']['HOLD']}")
    for k, v in report["hold_reasons"].items():
        lines.append(f"  HOLD {k}: {v}")
    for f in report.get("fixtures", []):
        if f["correct"] is None:
            continue
        why = [] if f["correct"] else [f"expected {f['expected']}"]
        if f["acceptance"] is not None and not f["acceptance"]["passed"]:
            why.append("hidden acceptance tests failed")
        if f["changed_decoys"]:
            why.append("changed " + ", ".join(f["changed_decoys"]))
        lines.append(f"  {'ok  ' if f['correct'] else 'MISS'} {f['target']:<14} {f['actual']}"
                     f"{' (' + f['hold_reason'] + ')' if f['hold_reason'] else ''}{'  - ' + '; '.join(why) if why else ''}")
    for r in report["rows"]:
        lines.append(f"  {r['target']:<16} {r['item']!s:<12} {r['verdict']}")
    return "\n".join(lines)
