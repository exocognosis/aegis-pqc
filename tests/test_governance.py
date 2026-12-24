"""ADR 0001 Phase 4 governance: advisory-plane commits carry `Advisory-Generated: true`, CI rejects such commits on
core/**, and the dependency manifest is current. The trailer is self-asserted: a tripwire, not a control."""
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHECK = os.path.join(ROOT, "scripts", "advisory-trailer-check.sh")
ENV = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid", GIT_COMMITTER_NAME="t",
           GIT_COMMITTER_EMAIL="t@example.invalid", GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")


def git(*a, cwd):
    return subprocess.run(["git", *a], cwd=cwd, env=ENV, check=True, capture_output=True, text=True).stdout.strip()


def commit(repo, path, msg, trailer=False):
    p = repo / path
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(msg + "\n")
    git("add", path, cwd=repo)
    git("commit", "-q", "-m", msg, *(["-m", "Advisory-Generated: true"] if trailer else []), cwd=repo)
    return git("rev-parse", "HEAD", cwd=repo)


def check(repo, rng):
    return subprocess.run([CHECK, rng, str(repo)], capture_output=True, text=True, env=ENV)


def test_trailer_check_rejects_only_advisory_commits_on_core(tmp_path):
    repo = tmp_path / "r"
    repo.mkdir()
    git("init", "-q", "-b", "main", cwd=repo)
    base = commit(repo, "README", "base")
    commit(repo, "core/src/a.rs", "human core change")              # human: fine
    commit(repo, "aegis/x.py", "advisory outside core", trailer=True)  # advisory, not core: fine
    assert check(repo, f"{base}..HEAD").returncode == 0
    bad = commit(repo, "core/policy/p.json", "advisory core change", trailer=True)
    r = check(repo, f"{base}..HEAD")
    assert r.returncode == 1 and bad in r.stdout and "core/policy/p.json" in r.stdout
    # A co-authored human commit (no Advisory-Generated trailer) is not rejected.
    p = repo / "core" / "b.rs"
    p.write_text("x\n")
    git("add", "core/b.rs", cwd=repo)
    git("commit", "-q", "-m", "assisted", "-m", "Co-Authored-By: someone <x@example.invalid>", cwd=repo)
    assert check(repo, f"{bad}..HEAD").returncode == 0


def test_fleet_commits_carry_the_trailer(tmp_path):
    from aegis.fleet.forge import ADVISORY_TRAILER, _git_push_branch
    bare = tmp_path / "o.git"
    git("init", "-q", "--bare", "-b", "main", str(bare), cwd=tmp_path)
    co = tmp_path / "co"
    git("clone", "-q", str(bare), str(co), cwd=tmp_path)
    commit(co, "README", "seed")
    git("push", "-q", "origin", "main", cwd=co)
    (co / "svc.py").write_text("x = 1\n")
    old = dict(os.environ)
    os.environ.update({k: v for k, v in ENV.items() if k.startswith("GIT_")})
    try:
        sha = _git_push_branch(str(co), "aegis/svc/pqc-staged", "Aegis PQC: staged", ["svc.py"], None)
    finally:
        os.environ.clear()
        os.environ.update(old)
    trailers = git("log", "-1", "--format=%(trailers:key=Advisory-Generated,valueonly)", sha, cwd=co)
    assert ADVISORY_TRAILER == "Advisory-Generated: true" and trailers == "true"


def test_dependency_manifest_covers_the_lockfiles_and_is_deterministic():
    """The manifest is generated (CI artifact, release asset), never committed: it lists every crates.io package in
    core/Cargo.lock with its checksum and every pin in requirements.txt, byte-identically across runs."""
    import tomllib
    gen = [sys.executable, os.path.join(ROOT, "scripts", "gen-dependency-manifest.py")]
    a = subprocess.run(gen, capture_output=True, text=True, check=True).stdout
    assert a == subprocess.run(gen, capture_output=True, text=True, check=True).stdout
    with open(os.path.join(ROOT, "core", "Cargo.lock"), "rb") as f:
        for p in tomllib.load(f)["package"]:
            if "source" in p:
                assert f"| `{p['name']}` | {p['version']} | `{p['checksum']}` |" in a, p["name"]
    with open(os.path.join(ROOT, "requirements.txt")) as f:
        for ln in f:
            if ln.strip() and not ln.lstrip().startswith("#"):
                assert f"| `{ln.strip()}` |" in a, ln.strip()
    assert not os.path.exists(os.path.join(ROOT, "docs", "audit", "DEPENDENCY-MANIFEST.md")), \
        "generated, not committed: a committed copy goes stale on every lockfile bump"
