"""The template migrations behind `aegis migrate`, `migrate-kex`, `migrate-go` and `migrate-rs`:
scan -> map -> refactor (one template pattern) -> tests -> real mutation gate -> signed bundle (aegis-run.json).

`--policy` picks the compliance profile (aegis/policy_profile.py): it fixes the parameter sets of the emitted code, of
the mutants that judge it and of the key that signs the bundle. `--crypto-backend` picks the library the emitted code
calls (aegis/providers.py)."""
from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass

from . import levels, policy_profile, providers


@dataclass(frozen=True)
class Migration:
    command: str
    default_out: str
    baseline_label: str
    language: str


MIGRATIONS = {
    "py-ed25519": Migration("migrate", "reports/migrated", "Baseline tests pass", "Python"),
    "py-x25519": Migration("migrate-kex", "reports/migrated-kex", "Baseline tests pass", "Python"),
    "go": Migration("migrate-go", "reports/migrated-go", "Baseline go tests pass", "Go"),
    "rs-ed25519": Migration("migrate-rs", "reports/migrated-rs", "Baseline cargo tests pass", "Rust"),
}


def _installed_cryptography():
    """(major, minor, patch) of the pyca/cryptography this interpreter has, or None."""
    from importlib.metadata import PackageNotFoundError, version
    try:
        return tuple(int(x) for x in version("cryptography").split(".")[:3])
    except (PackageNotFoundError, ValueError):
        return None


def _backend(name, language):
    """The canonical backend for one language. "auto" (Python): pyca when it is installed at a version that has the
    algorithms, else pqcrypto."""
    need = tuple(int(x) for x in providers.CRYPTOGRAPHY_MIN.split("."))
    if name == "auto":
        have = _installed_cryptography()
        name = "pyca" if have and have >= need else "pqcrypto"
    backend = providers.for_language(name or providers.DEFAULT, language)
    if backend == "openssl":
        have = _installed_cryptography()
        if not have or have < need:
            raise SystemExit(f"--crypto-backend pyca needs cryptography >= {providers.CRYPTOGRAPHY_MIN} to test the "
                             f"migrated code (found {'.'.join(map(str, have)) if have else 'none'})")
    return backend


def _refactor(kind, src, out, backend):
    """(refactor record, mutants, test command) for one migration."""
    from . import mutate_run as mr
    pytest = [sys.executable, "-m", "pytest", "-q", "tests/"]
    if kind == "py-ed25519":
        from .refactor import refactor_py_ed25519
        return refactor_py_ed25519(src, out), mr.MUTANTS, pytest
    if kind == "py-x25519":
        from .refactor_kex import refactor_py_x25519
        return refactor_py_x25519(src, out), mr.KEX_MUTANTS, pytest
    if kind == "go":
        from .refactor_go import refactor_go_ed25519, refactor_go_x25519
        cmd = ["go", "test", "./..."]
        shapes = [f for f in ("token_service.go", "key_exchange.go") if os.path.exists(os.path.join(src, f))]
        if len(shapes) != 1:
            raise SystemExit("aegis migrate-go: expected one of token_service.go (GO-ED25519-001) or key_exchange.go "
                             f"(GO-X25519-001) in {src}, found {' and '.join(shapes) or 'neither'}")
        if shapes == ["key_exchange.go"]:
            return refactor_go_x25519(src, out, backend), mr.GO_KEX_MUTANTS, cmd
        return refactor_go_ed25519(src, out, backend), mr.GO_CIRCL_MUTANTS if backend == "circl" else mr.GO_MUTANTS, cmd
    from .refactor_rs import refactor_rs_ed25519
    return (refactor_rs_ed25519(src, out, backend), mr.RS_AWSLC_MUTANTS if backend == "aws-lc-rs" else mr.RS_MUTANTS,
            ["cargo", "test", "--quiet"])


def _emitted(ref):
    """Files the refactorer wrote, without its copy of the original."""
    return [f for f in ref["files_written"] if not f.startswith("reference/")]


def _render(out, files, level, backend):
    for rel in files:
        p = os.path.join(out, rel)
        if rel.endswith((".py", ".go", ".rs")):
            with open(p, encoding="utf-8") as f:
                old = f.read()
            new = levels.render(old, level)
            new = providers.render(new, backend) if rel.endswith(".py") else new
            if new != old:
                with open(p, "w", encoding="utf-8") as f:
                    f.write(new)


def main(kind: str, argv) -> int:
    from .attest import bundle
    from .findings import is_test_path
    from .mapper import map_dependencies
    from .mutate_run import run_mutation_gate_cmd
    from .planner import plan
    from .scanner import scan_path
    m = MIGRATIONS[kind]
    ap = argparse.ArgumentParser(prog=f"aegis {m.command}")
    ap.add_argument("src"); ap.add_argument("out", nargs="?", default=m.default_out)
    ap.add_argument("--policy", choices=list(policy_profile.PROFILES), default=policy_profile.DEFAULT,
                    help="compliance profile of the emitted code and of the signed bundle")
    choices = {"Python": ["pqcrypto", "pyca", "auto"], "Go": ["stdlib", "circl"], "Rust": ["rustcrypto", "aws-lc-rs"]}
    ap.add_argument("--crypto-backend", choices=choices[m.language], default=None,
                    help={"Python": "library the emitted code calls: pqcrypto (default), pyca (pyca/cryptography >= 48 on "
                                    "OpenSSL) or auto (pyca when this environment has it)",
                          "Go": "library the emitted code calls: stdlib (default: crypto/mldsa needs Go 1.27, "
                                "crypto/mlkem Go 1.24) or circl (ML-DSA only)",
                          "Rust": "library the emitted code calls: rustcrypto (default) or aws-lc-rs"}[m.language])
    a = ap.parse_args(argv)
    backend = _backend(a.crypto_backend, m.language)
    level = policy_profile.resolve_level(a.policy)
    inv = scan_path(a.src, policy=a.policy); depmap = map_dependencies(inv)
    ref, mutants, cmd = _refactor(kind, a.src, a.out, backend)
    files = _emitted(ref)
    _render(a.out, files, level, backend)
    mutants = [(n, fn, levels.render(old, level), levels.render(new, level)) for n, fn, old, new in mutants]
    mg = run_mutation_gate_cmd(a.out, mutants, cmd)
    pl = plan(inv)
    gate = {"total_mutants": len(mg["mutants"]), "killed": mg["killed"], "kill_rate": mg["kill_rate"],
            "required_kill_rate": 1.0, "passed": mg["passed"], "detail": mg}
    shipped = [f for f in files if not is_test_path(f)]
    b = bundle(inv, pl, gate, policy=a.policy,
               policy_parameters=policy_profile.output_record(a.out, shipped, a.policy))
    with open(os.path.join(a.out, "aegis-run.json"), "w") as f:
        json.dump({"inventory": inv, "plan": pl, "dependency_map": depmap, "refactor": ref, "mutation_gate": mg,
                   "crypto_backend": backend,
                   "bundle": b}, f, indent=2, default=str)
    print(f"Refactor: {ref['pattern']} -> {a.out}")
    print(f"Crypto backend: {backend}")
    print(f"Dependency map order: {depmap['migration_order']}")
    print(f"Policy: {a.policy} | parameter sets emitted: {', '.join(b['policy_parameters']['used']) or 'none'}")
    print(f"{m.baseline_label}: {mg['baseline_tests_pass']}")
    for x in mg["mutants"]:
        print(f"  mutant {x['mutant']}: {x['status']}")
    print(f"Mutation gate: {'PASSED' if mg['passed'] else 'FAILED'} ({mg['killed']}/{len(mg['mutants'])})")
    print(f"Bundle: verdict {b['verdict']} | signature {b['signature']['status']} | merkle {b['merkle_root'][:16]}...")
    print(f"Full run record: {a.out}/aegis-run.json")
    return 0 if mg["passed"] and b["verdict"] == "SHIP" else 1


