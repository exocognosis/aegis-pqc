import json
import subprocess

import pytest

from aegis.fleet import forge as forge_mod
from aegis.fleet.forge import FakeForge, ForgeConflict, ForgeError, GhCliForge

BR = "aegis/svc-a/pqc-staged"


def _git(*a, cwd):
    return subprocess.run(["git", *a], cwd=cwd, check=True, capture_output=True, text=True).stdout


@pytest.fixture
def repo(tmp_path):
    bare = tmp_path / "origin.git"
    _git("init", "--bare", "-b", "main", str(bare), cwd=tmp_path)
    co = tmp_path / "co"
    _git("clone", str(bare), str(co), cwd=tmp_path)
    for k, v in (("user.name", "T"), ("user.email", "t@example.com"), ("commit.gpgsign", "false")):
        _git("config", k, v, cwd=co)
    (co / "a.txt").write_text("1\n")
    _git("add", "-A", cwd=co)
    _git("commit", "-m", "init", cwd=co)
    _git("push", "origin", "HEAD:main", cwd=co)
    return bare, co


def test_find_create_state_merge_roundtrip(tmp_path):
    f = FakeForge(str(tmp_path / "forge"))
    assert f.find_pr("o/r", BR) is None
    url = f.create_pr("o/r", BR, "main", "t" * 300, "body")
    assert f.find_pr("o/r", BR) == {"url": url, "state": "open"}
    assert f.pr_state(url) == "open"
    f.merge(url)
    assert f.pr_state(url) == "merged"
    assert f.find_pr("o/r", BR) is None
    assert len(json.load(open(tmp_path / "forge" / "prs.json"))[0]["title"]) == 256


def test_fake_push_reaches_bare_repo_and_is_repeatable(tmp_path, repo):
    bare, co = repo
    f = FakeForge(str(tmp_path / "forge"))
    (co / "b.txt").write_text("new\n")
    sha = f.push_branch(str(co), BR, "msg", ["b.txt"], None)
    assert sha == _git("rev-parse", BR, cwd=bare).strip()
    assert BR in _git("branch", "--list", cwd=bare)
    assert "b.txt" in _git("ls-tree", "-r", "--name-only", BR, cwd=bare)
    (co / "b.txt").write_text("newer\n")
    f.push_branch(str(co), BR, "msg2", ["b.txt"], sha)
    assert _git("show", f"{BR}:b.txt", cwd=bare) == "newer\n"


@pytest.mark.parametrize("bad", ["main", "aegis/../x/pqc-staged", "aegis/-x/pqc-staged", "aegis/a/pqc-staged;rm",
                                 "--upload-pack=x", "aegis/A/pqc-staged", "aegis/a/pqc-mode-evil"])
def test_bad_branch_refused(tmp_path, bad):
    with pytest.raises(ValueError):
        FakeForge(str(tmp_path)).push_branch(str(tmp_path), bad, "m", [], None)
    with pytest.raises(ValueError):
        GhCliForge().find_pr("o/r", bad)


def test_gh_calls_are_argument_lists(monkeypatch):
    calls = []

    def fake_run(argv, **kw):
        calls.append((argv, kw))
        out = {"list": "[]", "create": "https://x/pull/1\n", "view": '{"state": "MERGED"}'}[argv[2]]
        return subprocess.CompletedProcess(argv, 0, out, "")

    monkeypatch.setattr(forge_mod.subprocess, "run", fake_run)
    g = GhCliForge()
    assert g.find_pr("o/r", BR) is None
    assert g.create_pr("o/r", BR, "main", "T", "B") == "https://x/pull/1"
    assert g.pr_state("https://x/pull/1") == "merged"
    for argv, kw in calls:
        assert isinstance(argv, list) and kw["shell"] is False and kw["timeout"] and kw["check"] is False
    create = calls[1][0]
    assert "--body-file" in create and "B" not in create
    assert calls[0][0][:3] == ["gh", "pr", "list"] and "--head" in calls[0][0]


def test_reviewer_commit_survives_stale_lease(tmp_path, repo):
    bare, co = repo
    f = FakeForge(str(tmp_path / "forge"))
    (co / "b.txt").write_text("1\n")
    sha1 = f.push_branch(str(co), BR, "m", ["b.txt"], None)
    rv = tmp_path / "rv"
    _git("clone", "-b", BR, str(bare), str(rv), cwd=tmp_path)
    for k, v in (("user.name", "R"), ("user.email", "r@example.com"), ("commit.gpgsign", "false")):
        _git("config", k, v, cwd=rv)
    (rv / "r.txt").write_text("review\n")
    _git("add", "-A", cwd=rv)
    _git("commit", "-m", "review", cwd=rv)
    _git("push", "origin", BR, cwd=rv)
    reviewer_sha = _git("rev-parse", "HEAD", cwd=rv).strip()
    (co / "b.txt").write_text("2\n")
    with pytest.raises(ForgeConflict):
        f.push_branch(str(co), BR, "m2", ["b.txt"], sha1)
    assert _git("rev-parse", BR, cwd=bare).strip() == reviewer_sha
    with pytest.raises(ForgeConflict):  # branch exists remotely but caller expects none
        f.push_branch(str(co), BR, "m3", ["b.txt"], None)


def test_only_listed_paths_committed_and_hooks_not_run(tmp_path, repo):
    bare, co = repo
    hook = co / ".git" / "hooks" / "pre-commit"
    hook.write_text(f"#!/bin/sh\ntouch {tmp_path}/hook-ran\nexit 1\n")
    hook.chmod(0o755)
    (co / "ok.txt").write_text("ok\n")
    (co / "secret.key").write_text("s3cret\n")
    FakeForge(str(tmp_path / "forge")).push_branch(str(co), BR, "m", ["ok.txt"], None)
    files = _git("ls-tree", "-r", "--name-only", BR, cwd=bare)
    assert "ok.txt" in files and "secret.key" not in files
    assert not (tmp_path / "hook-ran").exists()


def test_bad_paths_refused(tmp_path, repo):
    bare, co = repo
    f = FakeForge(str(tmp_path / "forge"))
    (tmp_path / "outside.txt").write_text("x")
    (co / "ln").symlink_to(tmp_path / "outside.txt")
    for bad in ["../outside.txt", "/etc/passwd", "ln", "--all"]:
        with pytest.raises(ValueError):
            f.push_branch(str(co), BR, "m", [bad], None)


def _gh(monkeypatch, out):
    monkeypatch.setattr(forge_mod.subprocess, "run",
                        lambda argv, **kw: subprocess.CompletedProcess(argv, 0, out, ""))


def test_find_pr_drops_cross_repo_and_rejects_ambiguity(monkeypatch):
    one = {"url": "https://x/1", "state": "OPEN", "isCrossRepository": False, "headRepositoryOwner": {"login": "o"}}
    fork = {"url": "https://x/2", "state": "OPEN", "isCrossRepository": True, "headRepositoryOwner": {"login": "evil"}}
    _gh(monkeypatch, json.dumps([fork, one]))
    assert GhCliForge().find_pr("o/r", BR) == {"url": "https://x/1", "state": "open"}
    _gh(monkeypatch, json.dumps([fork]))
    assert GhCliForge().find_pr("o/r", BR) is None
    _gh(monkeypatch, json.dumps([one, dict(one, url="https://x/3")]))
    with pytest.raises(ForgeError):
        GhCliForge().find_pr("o/r", BR)


def test_create_pr_empty_output_and_pr_state_url(monkeypatch):
    _gh(monkeypatch, "\n")
    with pytest.raises(ForgeError):
        GhCliForge().create_pr("o/r", BR, "main", "T", "B")
    with pytest.raises(ValueError):
        GhCliForge().pr_state("--repo=evil")


def test_prestaged_unrelated_file_not_committed(tmp_path, repo):
    bare, co = repo
    (co / "ok.txt").write_text("ok\n")
    (co / "pre.txt").write_text("staged earlier\n")
    _git("add", "pre.txt", cwd=co)
    FakeForge(str(tmp_path / "forge")).push_branch(str(co), BR, "m", ["ok.txt"], None)
    files = _git("ls-tree", "-r", "--name-only", BR, cwd=bare)
    assert "ok.txt" in files and "pre.txt" not in files
    FakeForge(str(tmp_path / "f2")).push_branch(str(co), "aegis/svc-b/pqc-staged", "m", [], None)
    assert "pre.txt" not in _git("ls-tree", "-r", "--name-only", "aegis/svc-b/pqc-staged", cwd=bare)


@pytest.mark.parametrize("repo", ["/srv/git/r.git", "./r", "../r", "~/r", "file:///srv/r.git"])
def test_gh_forge_refuses_local_path_repos(monkeypatch, repo):
    monkeypatch.setattr(forge_mod, "_run", lambda argv: pytest.fail("gh must not be called"))
    with pytest.raises(ForgeError, match="local path.*not supported by gh"):
        GhCliForge().find_pr(repo, BR)
    with pytest.raises(ForgeError, match="local path"):
        GhCliForge().create_pr(repo, BR, "main", "t", "b")


def _gh_checks(monkeypatch, rc, out, err=""):
    """gh pr view answers the head sha; gh pr checks answers (rc, out, err); gh run view answers a log."""
    calls = []

    def fake(argv, **kw):
        calls.append(argv)
        if argv[:3] == ["gh", "pr", "view"]:
            return subprocess.CompletedProcess(argv, 0, json.dumps({"headRefOid": "abc"}), "")
        if argv[:3] == ["gh", "pr", "checks"]:
            return subprocess.CompletedProcess(argv, rc, out, err)
        return subprocess.CompletedProcess(argv, 0, "LOG", "")
    monkeypatch.setattr(forge_mod.subprocess, "run", fake)
    return calls


def test_gh_pr_checks_exit_codes(monkeypatch):
    """Roadmap 1.4: gh exits 1 on failing checks and 8 on pending ones, still printing JSON."""
    from aegis.fleet.forge import GhCliForge
    url = "https://github.com/o/r/pull/1"
    rows = [{"name": "t", "bucket": "fail", "link": "https://github.com/o/r/actions/runs/42/job/7"}]
    _gh_checks(monkeypatch, 1, json.dumps(rows))
    s = GhCliForge().pr_checks(url)
    assert s["state"] == "failure" and s["head_sha"] == "abc"
    _gh_checks(monkeypatch, 8, json.dumps([{"name": "t", "bucket": "pending"}]))
    assert GhCliForge().pr_checks(url)["state"] == "pending"
    _gh_checks(monkeypatch, 1, "", "no checks reported on the 'x' branch")
    assert GhCliForge().pr_checks(url)["state"] == "none"
    _gh_checks(monkeypatch, 4, "", "auth required")
    with pytest.raises(ForgeError, match="gh pr checks failed \\(4\\)"):
        GhCliForge().pr_checks(url)
    calls = _gh_checks(monkeypatch, 0, "[]")
    assert GhCliForge().failed_log(url, rows[0]) == "LOG"
    assert calls[-1] == ["gh", "run", "view", "42", "--log-failed", "--repo", "o/r"]
    assert GhCliForge().failed_log(url, {"name": "ext", "link": "https://ci.example/1"}) == ""
