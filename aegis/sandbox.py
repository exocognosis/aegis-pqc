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

import contextlib
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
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


GO_EXEC_TMP = "/goexec"
RUST_EXEC_TMP = "/rsexec"
BUILD_MOUNT = "/aegis-build"  # build output of a run that rebuilds one tree many times (SandboxRunner.build_volume)


def docker_argv(tree: str, image: str, cmd: list[str], limits: SandboxLimits, name: str,
                deps_site: str | None = None, cargo_vendor: str | None = None, cargo_home: str | None = None,
                go_modcache: str | None = None, workdir: str = "", env: dict | None = None,
                build_volume: str | None = None) -> list[str]:
    """Phase (b): no network. deps_site (host path) is mounted read-only and put on PYTHONPATH; cargo_vendor (host
    path) is mounted read-only at /deps/vendor with a fresh CARGO_HOME in /tmp (the caller adds --offline);
    go_modcache (host path) is mounted read-only at /deps/gomod with GOPROXY=off and -mod=readonly (Go's caches
    live in the /tmp tmpfs, so `go test` never needs to write into the module cache). workdir: a directory inside the
    tree to run in; env: extra variables for the command; build_volume: a Docker volume mounted at BUILD_MOUNT."""
    if workdir and (os.path.isabs(workdir) or ".." in workdir.replace("\\", "/").split("/")):
        raise ValueError(f"workdir must be inside the tree: {workdir!r}")
    tree = os.path.abspath(tree)
    argv = ["docker", "run", "--rm", "--name", name,
            "--network", "none",
            *_hardening(limits),
            "-e", "HOME=/tmp",
            "-v", f"{tree}:/work:rw"]
    if deps_site:
        argv += ["-v", f"{os.path.abspath(deps_site)}:/deps/site:ro",
                 "-e", "PYTHONPATH=/deps/site", "-e", "PYTHONNOUSERSITE=1", "-e", "PYTHONDONTWRITEBYTECODE=1"]
    if cargo_vendor or cargo_home:  # cargo_home: cargo's own filled cache instead of a vendored directory
        argv += [*(["-v", f"{os.path.abspath(cargo_home)}:/deps/cargo:ro", "-e", "CARGO_HOME=/deps/cargo"] if cargo_home else
                   ["-v", f"{os.path.abspath(cargo_vendor)}:/deps/vendor:ro", "-e", "CARGO_HOME=/tmp/cargo-home"]),
                 "-e", "CARGO_NET_OFFLINE=true", "-e", "CARGO_TERM_COLOR=never",
                 # No debug info and no incremental state: a fraction of the disk and link time, the same tests.
                 "-e", "CARGO_PROFILE_DEV_DEBUG=0", "-e", "CARGO_INCREMENTAL=0",
                 # rustdoc links and runs each doc test in TMPDIR, and /tmp is noexec: same exec tmpfs as Go's below.
                 "--tmpfs", f"{RUST_EXEC_TMP}:rw,nosuid,exec,size={limits.tmp_size}", "-e", f"TMPDIR={RUST_EXEC_TMP}"]
    if go_modcache:
        from .deps import GoModules, go_offline_env
        goenv = go_offline_env(GoModules.CACHE_MOUNT, "/tmp")
        # `go test` executes the test binary it builds, and Docker mounts every --tmpfs noexec: the binaries get their
        # own exec-enabled tmpfs (GOTMPDIR). Same size cap, still nosuid, caps dropped, no network, read-only root;
        # /work is already an exec-able mount, so this grants nothing new.
        argv += ["-v", f"{os.path.abspath(go_modcache)}:{GoModules.CACHE_MOUNT}:ro",
                 "--tmpfs", f"{GO_EXEC_TMP}:rw,nosuid,exec,size={limits.tmp_size}", "-e", f"GOTMPDIR={GO_EXEC_TMP}",
                 *[a for k, v in sorted(goenv.items()) if k != "HOME" for a in ("-e", f"{k}={v}")]]
    if build_volume:
        argv += ["-v", f"{build_volume}:{BUILD_MOUNT}:rw"]
    argv += [a for k, v in sorted((env or {}).items()) for a in ("-e", f"{k}={v}")]
    argv += ["-w", f"/work/{workdir}" if workdir else "/work"]
    return argv + _user() + [image, *cmd]


PROXY_PORT = 3128
PROXY_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "egress_proxy.py")


def docker_resolve_argv(staging: str, image: str, pip_args: list[str], limits: SandboxLimits, name: str,
                        network: str = "bridge", proxy_url: str | None = None, cmd: list[str] | None = None,
                        env: dict | None = None) -> list[str]:
    """Phase (a): only the staging directory mounted (never the repository tree). `network` is the per-resolve
    --internal network whose only way out is the allowlisting proxy at `proxy_url`."""
    staging = os.path.abspath(staging)
    cmd = cmd or ["python", "-m", "pip", *pip_args, *(["--proxy", proxy_url] if proxy_url else [])]
    return ["docker", "run", "--rm", "--name", name,
            "--network", network,
            *_hardening(limits),
            "-e", "HOME=/deps/tmp", "-e", "TMPDIR=/deps/tmp", "-e", "PIP_CONFIG_FILE=/dev/null",
            "-e", "PYTHONNOUSERSITE=1",
            *(["-e", f"AEGIS_PROXY={proxy_url}"] if proxy_url else []),
            *[a for k, v in sorted((env or {}).items()) for a in ("-e", f"{k}={v}")],
            "-v", f"{staging}:/deps:rw",
            "-w", "/deps", *_user(), image, *cmd]


def docker_proxy_argv(name: str, image: str, allow_hosts: list[str], limits: SandboxLimits) -> list[str]:
    """The egress proxy container: on the default bridge (its own way out), hardened like the sandbox."""
    return ["docker", "run", "-d", "--rm", "--name", name,
            "--network", "bridge",
            *_hardening(limits),
            "-v", f"{PROXY_SCRIPT}:/aegis-proxy/egress_proxy.py:ro",
            *_user(), image, "python", "-I", "/aegis-proxy/egress_proxy.py",
            "--allow", ",".join(sorted(set(allow_hosts))), "--port", str(PROXY_PORT)]


class SandboxRunner:
    def __init__(self, backend: str = "docker", image: str | None = None,
                 limits: SandboxLimits | None = None):
        if backend not in ("docker", "none"):
            raise ValueError("backend must be 'docker' or 'none'")
        from .sandbox_image import default_image
        self.backend, self.image, self.limits = backend, image or default_image(), limits or SandboxLimits()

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
        from .sandbox_image import missing_image_hint
        raise ResolveError(missing_image_hint(self.image))

    @contextlib.contextmanager
    def egress(self, allow_hosts: list[str]):
        """Per-resolve egress: an --internal network plus an allowlisting CONNECT proxy attached to it and to the
        bridge. Yields (network, proxy_url, logs) where logs() returns the proxy's ALLOW/DENY lines."""
        from .deps import ResolveError
        tag = secrets.token_hex(6)
        net, proxy = f"aegis-egress-{tag}", f"aegis-proxy-{tag}"

        def docker(*args, timeout=60):
            return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout, check=False)

        def logs() -> str:
            r = docker("logs", proxy)
            return (r.stdout or "") + (r.stderr or "")
        try:
            if docker("network", "create", "--internal", net).returncode != 0:
                raise ResolveError("could not create the resolve network")
            r = docker(*docker_proxy_argv(proxy, self.image, allow_hosts, self.limits)[1:])
            if r.returncode != 0:
                raise ResolveError(f"egress proxy did not start: {(r.stderr or '').strip()[-200:]}")
            if docker("network", "connect", net, proxy).returncode != 0:
                raise ResolveError("could not attach the egress proxy to the resolve network")
            deadline = time.monotonic() + 30
            while "READY" not in logs():
                if time.monotonic() > deadline:
                    raise ResolveError("egress proxy did not become ready")
                time.sleep(0.2)
            yield net, f"http://{proxy}:{PROXY_PORT}", logs
        except (OSError, subprocess.TimeoutExpired) as e:
            raise ResolveError(f"egress setup failed ({type(e).__name__})") from None
        finally:
            for args in (("rm", "-f", proxy), ("network", "rm", net)):
                try:
                    docker(*args)
                except (OSError, subprocess.TimeoutExpired):
                    pass

    def run_in_resolve_network(self, staging: str, cmd: list[str], allow_hosts: list[str], watchdog=None,
                               timeout: int | None = None, env: dict | None = None) -> SandboxResult:
        """Run `cmd` in a phase-(a) container (staging at /deps, proxy URL in $AEGIS_PROXY). Docker only.
        The proxy's DENY lines are appended to stderr as `[egress] DENY host:port why`."""
        name = f"aegis-res-{secrets.token_hex(6)}"
        with self.egress(allow_hosts) as (net, url, logs):
            argv = docker_resolve_argv(staging, self.image, [], self.limits, name, network=net, proxy_url=url,
                                       cmd=[a.replace("{proxy}", url) for a in cmd],
                                       env={k: v.replace("{proxy}", url) for k, v in (env or {}).items()})
            r = self._exec(argv, None, None, timeout or self.limits.resolve_timeout_s, name, watchdog)
            denied = [ln for ln in logs().splitlines() if ln.startswith("DENY ")]
        if denied:
            r = SandboxResult(r.returncode, r.stdout, r.stderr + "".join(f"\n[egress] {d}" for d in denied),
                              r.timed_out, r.isolated, r.backend)
        return r

    def resolve(self, staging: str, pip_args: list[str], allow_hosts: list[str] | None = None,
                watchdog=None) -> SandboxResult:
        """Phase (a): `python -m pip <pip_args>`, staging mounted at /deps. Never mounts a repo tree. On Docker the
        only way out is the proxy, which reaches `allow_hosts` only (decision 6). watchdog() is polled while pip
        runs; a non-None return kills the run (used for the size cap)."""
        name = f"aegis-res-{secrets.token_hex(6)}"
        staging = os.path.abspath(staging)
        if self.backend == "docker":
            if not allow_hosts:
                raise ValueError("a Docker resolve needs a non-empty egress allowlist")
            return self.run_in_resolve_network(staging, ["python", "-m", "pip", *pip_args, "--proxy", "{proxy}"],
                                               allow_hosts, watchdog)
        else:
            argv = [sys.executable, "-m", "pip"] + [staging + a[len("/deps"):] if a.startswith("/deps/") else a
                                                    for a in pip_args]
            tmp = os.path.join(staging, "tmp")
            env = {**os.environ, "TMPDIR": tmp, "HOME": tmp, "PIP_CONFIG_FILE": os.devnull}
        return self._exec(argv, staging, env, self.limits.resolve_timeout_s, name, watchdog)

    # Host variables that could point the Go/Cargo dependency step at another registry or proxy.
    _DEP_ENV_DROP = ("GO", "CARGO_REGISTR", "CARGO_SOURCE", "CARGO_HTTP", "CARGO_NET", "HTTP_PROXY", "HTTPS_PROXY",
                     "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy")
    _DEP_ENV_KEEP = ("GOPATH", "GOMODCACHE", "GOROOT", "GOCACHE")

    def add_dependencies(self, staging: str, argv: list[str], allow_hosts: list[str], env: dict) -> SandboxResult:
        """Phase (a) for Go/Rust: run `argv` (`go get ...` / `cargo add ...`) in `staging`, which holds only the
        repository's manifest and lockfile plus an Aegis stub, never the repository tree. On Docker the only way
        out is the allowlisting proxy (the image must carry the toolchain). On "none" the host's module caches
        are used so the offline test phase finds what was fetched; registry/proxy overrides are dropped."""
        staging = os.path.abspath(staging)
        if self.backend == "docker":
            if not allow_hosts:
                raise ValueError("a Docker dependency step needs a non-empty egress allowlist")
            proxied = {**env, "HTTPS_PROXY": "{proxy}", "HTTP_PROXY": "{proxy}", "GOPATH": "/deps/tmp/go",
                       "CARGO_HOME": "/deps/tmp/cargo"}
            return self.run_in_resolve_network(staging, argv, allow_hosts, env=proxied)
        base = {k: v for k, v in os.environ.items()
                if k in self._DEP_ENV_KEEP or not k.startswith(self._DEP_ENV_DROP)}
        tmp = os.path.join(staging, "tmp")
        full = {**base, "TMPDIR": tmp, **{k: v for k, v in env.items() if v != ""}}
        name = f"aegis-dep-{secrets.token_hex(6)}"
        return self._exec(argv, staging, full, self.limits.resolve_timeout_s, name)

    @contextlib.contextmanager
    def build_volume(self):
        """A Docker volume for build output, removed at the end: it keeps gigabytes of artifacts off the host file
        system and lets runs share compiled dependencies. None on other backends (the tree is used)."""
        if self.backend != "docker":
            yield None
            return
        name = f"aegis-build-{secrets.token_hex(6)}"

        def docker(*args):
            subprocess.run(["docker", *args], capture_output=True, timeout=120, check=True)
        docker("volume", "create", name)
        try:
            # A new volume belongs to root; the command runs as the caller's uid. Nothing from the repository runs here.
            docker("run", "--rm", "--network", "none", "--user", "0:0", "--entrypoint", "install", "-v",
                   f"{name}:{BUILD_MOUNT}", self.image, "-d", "-m", "1777", BUILD_MOUNT, f"{BUILD_MOUNT}/tmp")
            yield name
        finally:
            subprocess.run(["docker", "volume", "rm", "-f", name], capture_output=True, timeout=120, check=False)

    def run(self, tree: str, cmd: list[str], deps=None, workdir: str = "", extra_env: dict | None = None,
            build_volume: str | None = None) -> SandboxResult:
        """Phase (b). deps: a deps.ResolvedDeps (or None), mounted read-only; the network stays off. workdir: a
        directory inside the tree to run in; extra_env: variables added for this command."""
        if isinstance(cmd, str) or not cmd:
            raise TypeError("cmd must be a non-empty argv list")
        name = f"aegis-sbx-{secrets.token_hex(6)}"
        site = getattr(deps, "site_dir", None)
        vendor, home = getattr(deps, "vendor_dir", None), getattr(deps, "cargo_home", None)
        if vendor and os.path.basename(cmd[0]) == "cargo":
            cmd = [cmd[0], *deps.cargo_args(self.backend == "docker"), *cmd[1:]]
        gomod = getattr(deps, "cache_dir", None) if os.path.basename(cmd[0]) == "go" else None
        env = None
        if self.backend == "docker":
            argv, cwd = docker_argv(tree, self.image, cmd, self.limits, name, deps_site=site,
                                    cargo_vendor=vendor, cargo_home=home, go_modcache=gomod, workdir=workdir, env=extra_env,
                                    build_volume=build_volume), None
        else:
            argv, cwd = cmd, os.path.join(tree, workdir) if workdir else tree
            if gomod:
                from .deps import go_offline_env
                goenv = go_offline_env(os.path.abspath(gomod), os.path.join(tempfile.gettempdir(), "aegis-go"))
                goenv.pop("HOME")  # the host's own HOME stays; only Go's caches move
                env = {**{k: v for k, v in os.environ.items() if not k.startswith("GO")}, **goenv}
            if site:
                env = {**os.environ, "PYTHONPATH": os.pathsep.join(x for x in (site, os.environ.get("PYTHONPATH")) if x),
                       "PYTHONDONTWRITEBYTECODE": "1"}
            if home:
                env = {**(env or os.environ), "CARGO_HOME": os.path.abspath(home)}
            if extra_env:
                env = {**(env or os.environ), **extra_env}
        return self._exec(argv, cwd, env, self.limits.timeout_s, name)

    def _kill(self, proc, name):
        if self.backend == "docker":
            # Killing the docker CLI does not stop the container. `docker rm -f` kills it by name and returns
            # only once it is removed (`docker kill` returns before --rm's asynchronous removal, so the
            # container could still be listed, and still hold the work dir, right after a timeout).
            subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=60, check=False)
        if proc is not None and proc.poll() is None:
            proc.kill()

    def _exec(self, argv, cwd, env, timeout, name, watchdog=None) -> SandboxResult:
        if watchdog is not None:
            return self._exec_watched(argv, cwd, env, timeout, name, watchdog)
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

    def _exec_watched(self, argv, cwd, env, timeout, name, watchdog, interval: float = 1.0) -> SandboxResult:
        """Like _exec, but polls watchdog() every `interval` s; a non-None return kills the run (exit 125)."""
        proc = subprocess.Popen(argv, cwd=cwd if self.backend != "docker" else None, env=env, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        deadline = time.monotonic() + timeout
        out_parts, err_parts = [], []
        while True:
            try:
                out, err = proc.communicate(timeout=interval)
                out_parts.append(out or ""); err_parts.append(err or "")
                break
            except subprocess.TimeoutExpired:
                why = watchdog()
                if why is not None or time.monotonic() > deadline:
                    self._kill(proc, name)
                    out, err = proc.communicate()
                    out_parts.append(out or ""); err_parts.append(err or "")
                    timed_out = why is None
                    return SandboxResult(124 if timed_out else 125, "".join(out_parts)[-20000:],
                                         ("timeout" if timed_out else f"killed: {why}") + "\n" + "".join(err_parts)[-20000:],
                                         timed_out, self.backend == "docker", self.backend)
        why = watchdog()  # a final check: the cap holds even if the run finished between polls
        rc = 125 if why is not None else proc.returncode
        err = (f"killed: {why}\n" if why is not None else "") + "".join(err_parts)
        return SandboxResult(rc, "".join(out_parts)[-20000:], err[-20000:], False, self.backend == "docker", self.backend)
