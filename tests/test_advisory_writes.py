"""ADR 0001 Phase 3: the Advisory plane produces candidates only. It never writes to the repository it was given.

A full orchestrator run (recorded model, no network, ending in a signed SHIP bundle) happens under a CPython audit
hook that records every write-mode open, rename, remove, mkdir, chmod, link and subprocess launch. The test then
asserts that every write landed under the run's out_dir (or the process temp dir, which holds the isolated key store
and pytest's own files), that the input repository's aegis-tree/v1 hash is unchanged, and that no subprocess pushed
or merged anything. A control write proves the hook sees writes to the repository.
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

import pytest

pytest.importorskip("jsonschema")

sys.path.insert(0, os.path.dirname(__file__))
from test_remediate import FIX, WRAPPER_STRONG, good_script, make_test_proposal  # noqa: E402

from aegis.candidate import load_tree, tree_hash  # noqa: E402
from aegis.inference.adapters import RecordedPort  # noqa: E402
from aegis.remediate.orchestrator import Budgets, Orchestrator  # noqa: E402
from aegis.sandbox import SandboxRunner  # noqa: E402

_LOG: list | None = None  # active only inside a recording() window; audit hooks cannot be removed
_WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND


def _fd_dir(fd):
    """The directory an fd refers to (for dir_fd-relative calls such as shutil.rmtree's)."""
    if sys.platform == "darwin":
        import fcntl
        return os.fsdecode(fcntl.fcntl(fd, fcntl.F_GETPATH, bytes(1024)).rstrip(b"\0"))
    return os.readlink(f"/proc/self/fd/{fd}")


# event -> index of its dir_fd argument
_DIR_FD = {"os.remove": 1, "os.rmdir": 1, "os.mkdir": 2, "os.chmod": 2, "os.rename": 3, "os.link": 3, "os.symlink": 2}


def _hook(event, args):
    log = _LOG
    if log is None:
        return
    fd = args[_DIR_FD[event]] if event in _DIR_FD and len(args) > _DIR_FD[event] else None
    def path(p):
        if isinstance(p, bytes):
            p = os.fsdecode(p)
        if not isinstance(p, str):
            return None
        if isinstance(fd, int) and fd >= 0 and not os.path.isabs(p):
            p = os.path.join(_fd_dir(fd), p)
        return os.path.realpath(p)
    if event == "open":
        p, mode, flags = (list(args) + [None, None])[:3]
        writes = (isinstance(mode, str) and any(c in mode for c in "wax+")) or \
                 (mode is None and isinstance(flags, int) and flags & _WRITE_FLAGS)
        if writes and path(p):
            log.append(("write", path(p)))
    elif event in ("os.remove", "os.rmdir", "os.mkdir", "os.chmod", "os.truncate", "shutil.rmtree"):
        if path(args[0]):
            log.append((event, path(args[0])))
    elif event in ("os.rename", "os.link", "os.symlink", "shutil.copyfile", "shutil.copytree", "shutil.move"):
        if path(args[1]):
            log.append((event, path(args[1])))
    elif event == "subprocess.Popen":
        exe, argv, cwd = args[0], args[1], args[2]
        log.append(("exec", " ".join(map(os.fsdecode, argv)) if isinstance(argv, (list, tuple)) else str(argv),
                    path(cwd or os.getcwd())))


sys.addaudithook(_hook)


class recording:
    def __enter__(self):
        global _LOG
        self.log = []
        _LOG = self.log
        return self.log

    def __exit__(self, *exc):
        global _LOG
        _LOG = None


def _under(p, roots):
    return any(p == r or p.startswith(r + os.sep) for r in roots)


def test_hook_sees_a_write_to_the_repository(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    with recording() as log:
        (repo / "x.txt").write_text("control")
    assert ("write", os.path.realpath(repo / "x.txt")) in log


def test_orchestrator_writes_only_under_out_dir(tmp_path, aegis_home):
    repo = tmp_path / "repo"
    shutil.copytree(os.path.join(FIX, "wrapper", "before"), repo)
    # A working repo has caches: aegis-ignore/v1 must keep them out of the candidate's base and the Core's --base.
    (repo / "__pycache__").mkdir()
    (repo / "__pycache__" / "x.cpython-312.pyc").write_bytes(b"\x00cache")
    out = tmp_path / "out"
    before = tree_hash(load_tree(str(repo)))
    w, p = good_script("wrapper")
    o = Orchestrator(RecordedPort([p, make_test_proposal(w.id, WRAPPER_STRONG)]), SandboxRunner(backend="none"),
                     Budgets(patch_attempts=4, test_attempts=3), allow_unsandboxed=True, rollout="cutover")
    with recording() as log:
        rec = o.run(str(repo), str(out))
    (it,) = rec["items"]
    assert it["verdict"] == "SHIP", it["transitions"]  # the run really migrated something

    assert tree_hash(load_tree(str(repo))) == before, "the advisory plane modified its input repository"
    allowed = [os.path.realpath(out), os.path.realpath(tempfile.gettempdir())]
    # Interpreter bytecode caching (stdlib imported during the run) writes into a __pycache__ directory, including
    # CPython's atomic temp form `<name>.pyc.<id>`, so match the directory, not the suffix. A write into the input
    # repo's own __pycache__ is still caught by the repo_real assertion below.
    stray = [e for e in log if e[0] != "exec" and not _under(e[1], allowed)
             and "__pycache__" not in e[1].split(os.sep)]
    assert not stray, f"writes outside out_dir: {stray[:10]}"
    repo_real = os.path.realpath(repo)
    assert not [e for e in log if e[0] != "exec" and _under(e[1], [repo_real])]
    for _, argv, cwd in (e for e in log if e[0] == "exec"):
        assert not _under(cwd, [repo_real]), f"subprocess ran inside the input repo: {argv}"
        assert not re.search(r"\bgit\b.*\b(push|merge|commit)\b", argv), f"advisory run changed git history: {argv}"

    # The SHIPped change leaves as a Core-verifiable candidate: exact rollback, declared dual-verify test.
    cand = o.last_candidate
    assert cand and "error" not in cand, cand
    assert cand["dual_verify"] and cand["dual_verify"][0]["test"] in it["gate"]["new_tests"]
    assert _under(os.path.realpath(cand["dir"]), [os.path.realpath(out)])
    core = os.environ.get("AEGIS_CORE_BIN", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                                         "core", "target", "release", "aegis-core"))
    ev = json.load(open(os.path.join(cand["dir"], "candidate.json")))["source"]["test_evidence"]
    with open(os.path.join(out, "remediation-run.json"), "rb") as f:
        assert ev["run_record_sha256"] == hashlib.sha256(f.read()).hexdigest()
    if not os.access(core, os.X_OK):
        assert "AEGIS_CORE_BIN" not in os.environ, f"AEGIS_CORE_BIN={core} is not executable"
        pytest.skip("aegis-core not built: Core acceptance of the orchestrator's candidate not checked")
    r = subprocess.run([core, "candidate", cand["dir"], "--base", str(repo)], capture_output=True)
    assert r.returncode == 0, json.loads(r.stdout)["violations"]
    assert json.loads(r.stdout)["tree_filter"] == "aegis-ignore/v1"
