"""Sandbox runner for executing a target repository's build and tests.

Backends:
- "docker" (default for remediation): container with no network, read-only
  root filesystem, all capabilities dropped, no-new-privileges, pid/memory/CPU
  limits, a size-limited /tmp, running as the invoking user. The tree is
  mounted read-write at /work, so always pass a disposable copy.
- "none": plain subprocess with a timeout. NOT isolated; results carry
  isolated=False, and the remediation orchestrator refuses them unless the
  operator explicitly allows unsandboxed runs.

Two phases (see aegis/deps.py):
- resolve (phase a): `resolve(staging, pip_args)` runs `python -m pip` in the same
  image WITH network, mounting only a staging directory that holds the generated
  requirements file (never the repository tree). Same hardening otherwise.
- test (phase b): `run(tree, cmd, deps=...)` is unchanged (`--network none`) and
  additionally mounts the resolved site read-only at /deps/site on PYTHONPATH.

Commands are argv lists only, never shell strings.
"""
from __future__ import annotations

import os
import secrets
import shutil
import subprocess
import sys
from dataclasses import dataclass


@dataclass(frozen=True)
class SandboxResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool
    isolated: bool
    backend: str

    @property
    def passed(self) -> bool:
        return self.returncode == 0 and not self.timed_out


@dataclass(frozen=True)
class SandboxLimits:
    timeout_s: int = 600
    memory: str = "2g"
    cpus: str = "2"
    pids: int = 512
    tmp_size: str = "512m"
    resolve_timeout_s: int = 900


def docker_available() -> bool:
    if not shutil.which("docker"):
        return False
    try:
        return subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"], capture_output=True,
                              timeout=15, check=False).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _hardening(limits: SandboxLimits) -> list[str]:
    return ["--read-only",
            "--tmpfs", f"/tmp:rw,nosuid,size={limits.tmp_size}",
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--pids-limit", str(limits.pids),
            "--memory", limits.memory,
            "--cpus", limits.cpus]


def _user() -> list[str]:
    return ["--user", f"{os.getuid()}:{os.getgid()}"] if hasattr(os, "getuid") else []


def docker_argv(tree: str, image: str, cmd: list[str], limits: SandboxLimits, name: str,
                deps_site: str | None = None) -> list[str]:
    """Phase (b): no network. deps_site (host path) is mounted read-only and put on PYTHONPATH."""
    tree = os.path.abspath(tree)
    argv = ["docker", "run", "--rm", "--name", name,
            "--network", "none",
            *_hardening(limits),
            "-e", "HOME=/tmp",
            "-v", f"{tree}:/work:rw"]
    if deps_site:
        argv += ["-v", f"{os.path.abspath(deps_site)}:/deps/site:ro",
                 "-e", "PYTHONPATH=/deps/site", "-e", "PYTHONNOUSERSITE=1", "-e", "PYTHONDONTWRITEBYTECODE=1"]
    argv += ["-w", "/work"]
    return argv + _user() + [image, *cmd]


def docker_resolve_argv(staging: str, image: str, pip_args: list[str], limits: SandboxLimits, name: str) -> list[str]:
    """Phase (a): network on, only the staging directory mounted (never the repository tree)."""
    staging = os.path.abspath(staging)
    return ["docker", "run", "--rm", "--name", name,
            "--network", "bridge",
            *_hardening(limits),
            "-e", "HOME=/deps/tmp", "-e", "TMPDIR=/deps/tmp", "-e", "PIP_CONFIG_FILE=/dev/null",
            "-e", "PYTHONNOUSERSITE=1",
            "-v", f"{staging}:/deps:rw",
            "-w", "/deps", *_user(), image, "python", "-m", "pip", *pip_args]


class SandboxRunner:
    def __init__(self, backend: str = "docker", image: str = "python:3.12-slim-bookworm",
                 limits: SandboxLimits | None = None):
        if backend not in ("docker", "none"):
            raise ValueError("backend must be 'docker' or 'none'")
        self.backend, self.image, self.limits = backend, image, limits or SandboxLimits()

    def image_id(self) -> str:
        """Immutable identity of the image (content digest), used to key the dependency cache."""
        if self.backend == "none":
            from .deps import host_image_id
            return host_image_id()
        from .deps import ResolveError
        try:
            for attempt in range(2):
                r = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", self.image],
                                   capture_output=True, text=True, timeout=60, check=False)
                if r.returncode == 0 and r.stdout.strip():
                    return r.stdout.strip()
                if attempt == 0:
                    subprocess.run(["docker", "pull", "--quiet", self.image], capture_output=True, timeout=600, check=False)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise ResolveError(f"sandbox image {self.image!r}: docker unavailable ({type(e).__name__})") from None
        raise ResolveError(f"sandbox image {self.image!r} is not available")

    def resolve(self, staging: str, pip_args: list[str]) -> SandboxResult:
        """Phase (a): `python -m pip <pip_args>` with network, staging mounted at /deps. Never mounts a repo tree."""
        name = f"aegis-res-{secrets.token_hex(6)}"
        staging = os.path.abspath(staging)
        if self.backend == "docker":
            argv, env = docker_resolve_argv(staging, self.image, pip_args, self.limits, name), None
        else:
            argv = [sys.executable, "-m", "pip"] + [staging + a[len("/deps"):] if a.startswith("/deps/") else a
                                                    for a in pip_args]
            tmp = os.path.join(staging, "tmp")
            env = {**os.environ, "TMPDIR": tmp, "HOME": tmp, "PIP_CONFIG_FILE": os.devnull}
        return self._exec(argv, staging, env, self.limits.resolve_timeout_s, name)

    def run(self, tree: str, cmd: list[str], deps=None) -> SandboxResult:
        """Phase (b). deps: a deps.ResolvedDeps (or None), mounted read-only; the network stays off."""
        if isinstance(cmd, str) or not cmd:
            raise TypeError("cmd must be a non-empty argv list")
        name = f"aegis-sbx-{secrets.token_hex(6)}"
        site = getattr(deps, "site_dir", None)
        env = None
        if self.backend == "docker":
            argv, cwd = docker_argv(tree, self.image, cmd, self.limits, name, deps_site=site), None
        else:
            argv, cwd = cmd, tree
            if site:
                env = {**os.environ, "PYTHONPATH": os.pathsep.join(x for x in (site, os.environ.get("PYTHONPATH")) if x),
                       "PYTHONDONTWRITEBYTECODE": "1"}
        return self._exec(argv, cwd, env, self.limits.timeout_s, name)

    def _exec(self, argv, cwd, env, timeout, name) -> SandboxResult:
        try:
            r = subprocess.run(argv, cwd=cwd if self.backend != "docker" else None, env=env, capture_output=True,
                               text=True, timeout=timeout, check=False)
            return SandboxResult(r.returncode, r.stdout[-20000:], r.stderr[-20000:], False,
                                 self.backend == "docker", self.backend)
        except subprocess.TimeoutExpired as e:
            if self.backend == "docker":
                # Killing the docker CLI does not stop the container. `docker rm -f` kills it by name and returns
                # only once it is removed (`docker kill` returns before --rm's asynchronous removal, so the
                # container could still be listed, and still hold the work dir, right after a timeout).
                subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=60, check=False)
            out = (e.stdout or b"")[-20000:] if isinstance(e.stdout, bytes) else (e.stdout or "")[-20000:]
            return SandboxResult(124, out if isinstance(out, str) else out.decode(errors="replace"), "timeout",
                                 True, self.backend == "docker", self.backend)
