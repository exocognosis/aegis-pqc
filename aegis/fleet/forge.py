"""Forge client: the only code that pushes branches and opens pull requests (spec sections 4 and 9).

`GhCliForge` shells out to `git` and `gh` with the operator's own login and git identity. Every subprocess call
uses an argument list, no shell, an explicit return-code check and a timeout; tokens and the environment are never
logged. `FakeForge` keeps pull requests in `root/prs.json` and pushes to the checkout's real (local bare) origin.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
from typing import Protocol

BRANCH_RE = re.compile(
    r"^aegis/[a-z0-9][a-z0-9._-]{0,62}/pqc-(staged|mode-(classical|accept-both|sign-hybrid|hybrid-only)|peer-keys)$"
)
TITLE_MAX = 256
TIMEOUT = 120


# ADR 0001 Phase 4: every commit the advisory plane makes carries this trailer; CI (scripts/advisory-trailer-check.sh)
# rejects trailer-bearing commits that touch core/**. Self-asserted, so a tripwire, not a control: the control is
# required code-owner review on core/** (a repository setting).
ADVISORY_TRAILER = "Advisory-Generated: true"


class ForgeError(RuntimeError):
    pass


class ForgeConflict(ForgeError):
    """The remote branch moved since the caller last saw it; nothing was pushed."""


class ForgeClient(Protocol):
    def find_pr(self, repo: str, branch: str) -> dict | None: ...
    def push_branch(self, checkout: str, branch: str, message: str, paths: list[str],
                    expected_remote_sha: str | None) -> str: ...
    def create_pr(self, repo: str, branch: str, base: str, title: str, body: str) -> str: ...
    def pr_state(self, url: str) -> str: ...
    def pr_checks(self, url: str) -> dict: ...
    def failed_log(self, url: str, check: dict) -> str: ...
    def find_issue(self, repo: str, key: str) -> str | None: ...
    def create_issue(self, repo: str, title: str, body: str) -> str: ...


def validate_branch(branch: str) -> str:
    if not isinstance(branch, str) or not BRANCH_RE.match(branch):
        raise ValueError(f"refusing branch name: {branch!r}")
    return branch


def _run(argv: list[str], cwd: str | None = None) -> str:
    try:
        p = subprocess.run(argv, cwd=cwd, shell=False, check=False, capture_output=True, text=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired as e:
        raise ForgeError(f"{argv[0]} {argv[1] if len(argv) > 1 else ''} timed out") from e
    if p.returncode != 0:
        raise ForgeError(f"{argv[0]} {argv[1] if len(argv) > 1 else ''} failed ({p.returncode}): {(p.stderr or '').strip()[:500]}")
    return p.stdout


# Never execute repository-controlled code (hooks, fsmonitor) while handling an untrusted checkout.
_GIT_SAFE = ["-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false"]


def _validate_paths(checkout: str, paths: list[str]) -> list[str]:
    root = os.path.realpath(checkout)
    out = []
    for rel in paths:
        if not isinstance(rel, str) or not rel or rel.startswith(("-", "/")) or "\0" in rel:
            raise ValueError(f"bad path: {rel!r}")
        full = os.path.join(root, rel)
        if os.path.commonpath([root, os.path.abspath(full)]) != root or os.path.abspath(full) == root:
            raise ValueError(f"path escapes checkout: {rel!r}")
        if os.path.islink(full) or os.path.realpath(full) != os.path.abspath(full):
            raise ValueError(f"symlink path refused: {rel!r}")
        if os.path.isdir(full):
            for dp, dns, fns in os.walk(full):
                if any(os.path.islink(os.path.join(dp, n)) for n in dns + fns):
                    raise ValueError(f"symlink inside directory refused: {rel!r}")
        out.append(rel)
    return out


def _git_push_branch(checkout: str, branch: str, message: str, paths: list[str],
                     expected_remote_sha: str | None) -> str:
    """Create/reset `branch` at HEAD, commit only `paths`, lease-push to origin; return the pushed commit sha."""
    validate_branch(branch)
    if expected_remote_sha and not re.fullmatch(r"[0-9a-f]{40,64}", expected_remote_sha):
        raise ValueError("bad expected_remote_sha")
    paths = _validate_paths(checkout, paths)
    git = ["git", "-C", checkout] + _GIT_SAFE
    _run(git + ["switch", "-C", branch])
    if paths:
        _run(git + ["add", "--"] + paths)
    if paths:
        staged = subprocess.run(git + ["diff", "--cached", "--quiet", "--"] + paths, shell=False, check=False,
                                capture_output=True, timeout=TIMEOUT)
        if staged.returncode == 1:
            # `-- paths` commits only these paths, even if other entries were staged beforehand
            _run(git + ["commit", "--no-verify", "-m", message, "-m", ADVISORY_TRAILER, "--"] + paths)
        elif staged.returncode != 0:
            raise ForgeError("git diff failed")
    sha = _run(git + ["rev-parse", "HEAD"]).strip()
    lease = f"--force-with-lease=refs/heads/{branch}:{expected_remote_sha or ''}"
    try:
        _run(git + ["push", "--no-verify", lease, "origin", f"refs/heads/{branch}:refs/heads/{branch}"])
    except ForgeError as e:
        if "stale info" in str(e) or "rejected" in str(e):
            raise ForgeConflict(f"remote branch {branch} moved; nothing pushed") from e
        raise
    return sha


def _gh_repo(repo: str) -> str:
    """gh addresses a repository by OWNER/REPO, HOST/OWNER/REPO or URL; a local-path repo has no pull requests."""
    if repo.startswith(("/", ".", "~", "file:")) or os.path.isdir(repo):
        raise ForgeError(f"repo {repo!r} is a local path: pull requests need a forge-hosted repository "
                         "(local-path repos are not supported by gh)")
    return repo


_RUN_ID = re.compile(r"^https://[^/]+/([^/]+/[^/]+)/actions/runs/(\d+)")


def checks_summary(checks: list[dict], head_sha: str | None) -> dict:
    """Fold `gh pr checks --json name,bucket,link` rows: any fail/cancel -> failure; else any pending -> pending;
    else success (none when there are no rows)."""
    failed = [{"name": c.get("name"), "link": c.get("link")} for c in checks if c.get("bucket") in ("fail", "cancel")]
    if failed:
        state = "failure"
    elif any(c.get("bucket") == "pending" for c in checks):
        state = "pending"
    else:
        state = "success" if checks else "none"
    return {"state": state, "head_sha": head_sha, "failed": failed}


class GhCliForge:
    def find_pr(self, repo: str, branch: str) -> dict | None:
        repo = _gh_repo(repo)
        validate_branch(branch)
        out = _run(["gh", "pr", "list", "--repo", repo, "--head", branch, "--state", "open",
                    "--json", "url,state,isCrossRepository,headRepositoryOwner"])
        items = [i for i in json.loads(out or "[]") if not i.get("isCrossRepository")]
        if len(items) > 1:
            raise ForgeError(f"ambiguous: {len(items)} open pull requests for {branch}")
        if not items:
            return None
        return {"url": items[0]["url"], "state": str(items[0]["state"]).lower()}

    def push_branch(self, checkout: str, branch: str, message: str, paths: list[str],
                    expected_remote_sha: str | None) -> str:
        return _git_push_branch(checkout, branch, message, paths, expected_remote_sha)

    def create_pr(self, repo: str, branch: str, base: str, title: str, body: str) -> str:
        repo = _gh_repo(repo)
        validate_branch(branch)
        if not base or base.startswith("-"):
            raise ValueError("bad base branch")
        title = title[:TITLE_MAX]
        fd, tmp = tempfile.mkstemp(prefix="aegis-pr-", suffix=".md")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(body)
            out = _run(["gh", "pr", "create", "--repo", repo, "--head", branch, "--base", base,
                        "--title", title, "--body-file", tmp])
        finally:
            os.unlink(tmp)
        lines = out.strip().splitlines()
        if not lines or not lines[-1].strip().startswith("https://"):
            raise ForgeError("gh pr create returned no pull request URL")
        return lines[-1].strip()

    def pr_state(self, url: str) -> str:
        if not isinstance(url, str) or not url.startswith("https://"):
            raise ValueError("pull request url must be https://")
        out = _run(["gh", "pr", "view", "--json", "state", "--", url])
        return str(json.loads(out)["state"]).lower()

    def pr_checks(self, url: str) -> dict:
        """{"state": "pending"|"success"|"failure"|"none", "head_sha", "failed": [{"name", "link"}]} for the PR's head."""
        if not isinstance(url, str) or not url.startswith("https://"):
            raise ValueError("pull request url must be https://")
        head = json.loads(_run(["gh", "pr", "view", "--json", "headRefOid", "--", url]))["headRefOid"]
        # gh exits non-zero while checks fail (1) or are pending (8), and still prints the JSON; any other exit, or
        # no JSON, is an error. "no checks reported" is a repository without CI.
        try:
            p = subprocess.run(["gh", "pr", "checks", "--json", "name,bucket,link", "--", url], shell=False,
                               check=False, capture_output=True, text=True, timeout=TIMEOUT)
        except subprocess.TimeoutExpired as e:
            raise ForgeError("gh pr checks timed out") from e
        out = p.stdout or ""
        if p.returncode not in (0, 1, 8) or not out.strip():
            if "no checks reported" in (p.stderr or "").lower():
                return {"state": "none", "head_sha": head, "failed": []}
            raise ForgeError(f"gh pr checks failed ({p.returncode}): {(p.stderr or '').strip()[:500]}")
        return checks_summary(json.loads(out or "[]"), head)

    def failed_log(self, url: str, check: dict) -> str:
        """The failed-step log of a GitHub Actions check (`gh run view --log-failed`), "" for other checks."""
        m = _RUN_ID.match(str(check.get("link") or ""))
        if not m:
            return ""
        return _run(["gh", "run", "view", m.group(2), "--log-failed", "--repo", m.group(1)])

    def find_issue(self, repo: str, key: str) -> str | None:
        """URL of an open issue whose title carries key. Matched here, not by GitHub search (its index lags, so
        back-to-back runs would open duplicates)."""
        repo = _gh_repo(repo)
        out = _run(["gh", "issue", "list", "--repo", repo, "--state", "open", "--limit", "500",
                    "--json", "url,title"])
        return next((i["url"] for i in json.loads(out or "[]") if key in str(i.get("title", ""))), None)

    def create_issue(self, repo: str, title: str, body: str) -> str:
        repo = _gh_repo(repo)
        fd, tmp = tempfile.mkstemp(prefix="aegis-issue-", suffix=".md")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(body)
            out = _run(["gh", "issue", "create", "--repo", repo, "--title", title[:TITLE_MAX], "--body-file", tmp])
        finally:
            os.unlink(tmp)
        lines = out.strip().splitlines()
        if not lines or not lines[-1].strip().startswith("https://"):
            raise ForgeError("gh issue create returned no issue URL")
        return lines[-1].strip()


class FakeForge:
    def __init__(self, root: str):
        self.root = root
        os.makedirs(root, exist_ok=True)
        self._path = os.path.join(root, "prs.json")

    def _load(self) -> list[dict]:
        if not os.path.exists(self._path):
            return []
        with open(self._path, encoding="utf-8") as f:
            return json.load(f)

    def _save(self, prs: list[dict]) -> None:
        fd, tmp = tempfile.mkstemp(dir=self.root, prefix=".prs-", suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(prs, f, indent=2)
        os.replace(tmp, self._path)

    def find_pr(self, repo: str, branch: str) -> dict | None:
        validate_branch(branch)
        for p in self._load():
            if p["repo"] == repo and p["branch"] == branch and p["state"] == "open":
                return {"url": p["url"], "state": p["state"]}
        return None

    def push_branch(self, checkout: str, branch: str, message: str, paths: list[str],
                    expected_remote_sha: str | None) -> str:
        return _git_push_branch(checkout, branch, message, paths, expected_remote_sha)

    def create_pr(self, repo: str, branch: str, base: str, title: str, body: str) -> str:
        validate_branch(branch)
        prs = self._load()
        url = f"fake://{repo}/pull/{len(prs) + 1}"
        prs.append({"url": url, "repo": repo, "branch": branch, "base": base,
                    "title": title[:TITLE_MAX], "body": body, "state": "open"})
        self._save(prs)
        return url

    def pr_state(self, url: str) -> str:
        for p in self._load():
            if p["url"] == url:
                return p["state"]
        raise ForgeError(f"unknown pull request: {url}")

    def pr_checks(self, url: str) -> dict:
        for p in self._load():
            if p["url"] == url:
                return checks_summary(p.get("checks") or [], p.get("head_sha"))
        raise ForgeError(f"unknown pull request: {url}")

    def failed_log(self, url: str, check: dict) -> str:
        for p in self._load():
            if p["url"] == url:
                return (p.get("logs") or {}).get(check.get("name"), "")
        raise ForgeError(f"unknown pull request: {url}")

    def set_checks(self, url: str, checks: list[dict], logs: dict | None = None, head_sha: str | None = None) -> None:
        """Test helper: what CI reports for a pull request (rows as `gh pr checks --json name,bucket,link`)."""
        prs = self._load()
        for p in prs:
            if p["url"] == url:
                p.update(checks=checks, logs=logs or {}, head_sha=head_sha)
                self._save(prs)
                return
        raise ForgeError(f"unknown pull request: {url}")

    def _issues(self) -> list[dict]:
        p = os.path.join(self.root, "issues.json")
        if not os.path.exists(p):
            return []
        with open(p, encoding="utf-8") as f:
            return json.load(f)

    def find_issue(self, repo: str, key: str) -> str | None:
        return next((i["url"] for i in self._issues()
                     if i["repo"] == repo and i["state"] == "open" and key in i["title"]), None)

    def create_issue(self, repo: str, title: str, body: str) -> str:
        issues = self._issues()
        url = f"fake://{repo}/issues/{len(issues) + 1}"
        issues.append({"url": url, "repo": repo, "title": title[:TITLE_MAX], "body": body, "state": "open"})
        with open(os.path.join(self.root, "issues.json"), "w", encoding="utf-8") as f:
            json.dump(issues, f, indent=2)
        return url

    def merge(self, url: str) -> None:
        prs = self._load()
        for p in prs:
            if p["url"] == url:
                p["state"] = "merged"
                self._save(prs)
                return
        raise ForgeError(f"unknown pull request: {url}")
