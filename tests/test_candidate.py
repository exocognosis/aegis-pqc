"""ADR 0001 Phase 3: candidate export (aegis/candidate.py) is accepted by the Core, its patches are what `git apply`
accepts, and both sides compute the same aegis-tree/v1 hash."""
import json
import os
import shutil
import subprocess
import sys

import pytest

from aegis.candidate import IGNORE_V1, ROLLBACK_SH, diff, export, export_trees, ignored_v1, load_tree, tree_hash

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORE = os.environ.get("AEGIS_CORE_BIN", os.path.join(ROOT, "core", "target", "release", "aegis-core"))
needs_core = pytest.mark.skipif(not os.access(CORE, os.X_OK) and "AEGIS_CORE_BIN" not in os.environ,
                                reason="aegis-core not built")
FIXT = os.path.join(ROOT, "core", "tests", "fixtures", "candidate")


def _trees(tmp_path):
    base, post = tmp_path / "base", tmp_path / "post"
    (base / "svc").mkdir(parents=True)
    (base / "svc" / "sign.py").write_bytes(b"from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\n")
    (base / "svc" / "win.txt").write_bytes(b"a\r\nb\r\n")
    (base / "svc" / "tail.txt").write_bytes(b"no newline")
    (base / "old.txt").write_bytes(b"gone\n")
    (base / "empty.txt").write_bytes(b"")
    shutil.copytree(base, post)
    (post / "svc" / "sign.py").write_bytes(b"from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\n"
                                           b"from pqcrypto.sign import ml_dsa_65\n")
    (post / "svc" / "win.txt").write_bytes(b"a\r\nc\r\n")
    (post / "svc" / "tail.txt").write_bytes(b"no newline, changed")
    (post / "old.txt").unlink()
    (post / "empty.txt").unlink()
    (post / "svc" / "test_dual.py").write_bytes(b"from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\n"
                                                b"from pqcrypto.sign import ml_dsa_65\n")
    (post / "run.sh").write_bytes(b"#!/bin/sh\n")
    os.chmod(post / "run.sh", 0o755)
    return base, post


def test_git_apply_accepts_both_directions(tmp_path):
    if not shutil.which("git"):
        pytest.skip("git not installed")
    base, post = _trees(tmp_path)
    a, b = load_tree(str(base)), load_tree(str(post))
    work = tmp_path / "work"
    shutil.copytree(base, work)
    subprocess.run(["git", "init", "-q"], cwd=work, check=True)
    (tmp_path / "c.patch").write_bytes(diff(a, b))
    (tmp_path / "r.patch").write_bytes(diff(b, a))
    subprocess.run(["git", "apply", str(tmp_path / "c.patch")], cwd=work, check=True)
    assert tree_hash(load_tree(str(work))) == tree_hash(b)
    subprocess.run(["git", "apply", str(tmp_path / "r.patch")], cwd=work, check=True)
    assert tree_hash(load_tree(str(work))) == tree_hash(a)


def test_refusals(tmp_path):
    base, post = _trees(tmp_path)
    os.chmod(post / "svc" / "sign.py", 0o755)
    with pytest.raises(ValueError, match="mode change"):
        diff(load_tree(str(base)), load_tree(str(post)))
    os.symlink("sign.py", post / "svc" / "link.py")
    with pytest.raises(ValueError, match="symlink"):
        load_tree(str(post))


@needs_core
def test_core_accepts_export_and_hashes_agree(tmp_path):
    base, post = _trees(tmp_path)
    man = export(str(base), str(post), str(tmp_path / "cand"),
                 [{"test": "svc/test_dual.py", "classical": "Ed25519", "pqc": "ML-DSA-65"}])
    assert (tmp_path / "cand" / "rollback.sh").read_text() == ROLLBACK_SH
    r = subprocess.run([CORE, "candidate", str(tmp_path / "cand"), "--base", str(base)], capture_output=True)
    rep = json.loads(r.stdout)
    assert r.returncode == 0, rep["violations"]
    assert rep["base_tree"] == man["base_tree"] and rep["post_tree"] == man["post_tree"]


@needs_core
def test_core_rejects_rollback_that_misses_a_file(tmp_path):
    base, post = _trees(tmp_path)
    export(str(base), str(post), str(tmp_path / "cand"),
           [{"test": "svc/test_dual.py", "classical": "Ed25519", "pqc": "ML-DSA-65"}])
    partial = dict(load_tree(str(base)))
    partial["svc/win.txt"] = load_tree(str(post))["svc/win.txt"]  # rollback "forgets" one file
    (tmp_path / "cand" / "rollback.patch").write_bytes(diff(load_tree(str(post)), partial))
    r = subprocess.run([CORE, "candidate", str(tmp_path / "cand"), "--base", str(base)], capture_output=True)
    assert r.returncode == 1 and b"E_ROLLBACK_NOT_INVERSE" in r.stdout


def test_binary_content_refused(tmp_path):
    base, post = _trees(tmp_path)
    (post / "blob.bin").write_bytes(b"a\0b")
    with pytest.raises(ValueError, match="NUL"):
        diff(load_tree(str(base)), load_tree(str(post)))


def _core(cand, base):
    r = subprocess.run([CORE, "candidate", str(cand), "--base", str(base)], capture_output=True)
    return r.returncode, (json.loads(r.stdout) if r.stdout else {}), r.stderr.decode()


@needs_core
def test_ignore_v1_lets_a_working_repo_verify(tmp_path):
    """Caches (__pycache__, .pyc, a .venv full of symlinks) in --base are ignored only when the manifest declares
    aegis-ignore/v1; without it the Core sees them (base mismatch, or exit 2 on the symlink)."""
    base, post = _trees(tmp_path)
    skip = ignored_v1
    filt = tmp_path / "filtered"
    export_trees(load_tree(str(base), skip), load_tree(str(post), skip), str(filt),
                 [{"test": "svc/test_dual.py", "classical": "Ed25519", "pqc": "ML-DSA-65"}], tree_filter=IGNORE_V1)
    plain = tmp_path / "plain"
    export(str(base), str(post), str(plain), [{"test": "svc/test_dual.py", "classical": "Ed25519", "pqc": "ML-DSA-65"}])
    (base / "svc" / "__pycache__").mkdir()
    (base / "svc" / "__pycache__" / "sign.cpython-312.pyc").write_bytes(b"\x00junk")
    (base / ".venv" / "bin").mkdir(parents=True)
    os.symlink("/usr/bin/python3", base / ".venv" / "bin" / "python")
    code, rep, _ = _core(filt, base)
    assert code == 0 and rep["tree_filter"] == IGNORE_V1, rep.get("violations")
    assert _core(plain, base)[0] == 2  # the .venv symlink: aegis-tree/v1 without a filter refuses it
    os.unlink(base / ".venv" / "bin" / "python")
    code, rep, _ = _core(plain, base)
    assert code == 1 and any(v.startswith("E_BASE_MISMATCH") for v in rep["violations"])


@needs_core
def test_unknown_tree_filter_and_ignored_path_patch(tmp_path):
    base, post = _trees(tmp_path)
    d = tmp_path / "c"
    export_trees(load_tree(str(base)), load_tree(str(post)), str(d),
                 [{"test": "svc/test_dual.py", "classical": "Ed25519", "pqc": "ML-DSA-65"}], tree_filter=IGNORE_V1)
    m = json.load(open(d / "candidate.json"))
    m["tree_filter"] = "everything-but-deploy"
    (d / "candidate.json").write_text(json.dumps(m))
    assert _core(d, base)[0] == 2
    with pytest.raises(ValueError, match="excluded by"):
        (post / "node_modules").mkdir()
        (post / "node_modules" / "x.js").write_bytes(b"x\n")
        export_trees(load_tree(str(base)), load_tree(str(post)), str(tmp_path / "c2"), [], tree_filter=IGNORE_V1)


def test_good_fixture_dual_verify_test_runs(tmp_path):
    """The committed good fixture's dual-verify test is real: after git apply it passes (Ed25519 and ML-DSA-65 both
    verify the same message; each rejects another)."""
    pytest.importorskip("pqcrypto")
    w = tmp_path / "w"
    shutil.copytree(os.path.join(FIXT, "base"), w)
    subprocess.run(["git", "init", "-q", str(w)], check=True)
    subprocess.run(["git", "-C", str(w), "apply", os.path.join(FIXT, "good", "change.patch")], check=True)
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--rootdir", str(w),
                        str(w / "svc" / "test_dual.py")], capture_output=True, text=True, cwd=str(w))
    assert r.returncode == 0 and "2 passed" in r.stdout, r.stdout[-500:]
