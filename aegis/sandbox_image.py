"""The test sandbox image for remediation runs.

Default: the signed, published image for this Aegis version (`.github/workflows/container.yml` pushes and
cosign-signs it on every release tag). Override with `--image` or `AEGIS_SANDBOX_IMAGE`, for example to use a
partner-internal registry mirror pinned by digest, or a locally built image (`aegis sandbox build`).

A bare `python:*` image does NOT work: tests run with no network, so pytest and the approved PQC libraries must
already be in the image. The Dockerfile below is the same as `docker/sandbox-python.Dockerfile` (a test keeps them in
sync) and has no COPY, so it builds without a context directory."""
from __future__ import annotations

import os
import re
import subprocess

from . import __version__

REGISTRY_IMAGE = "ghcr.io/exocognosis/aegis-sandbox-python"
LOCAL_TAG = "aegis-sandbox-python:local"
DOCKERFILE_REL = "docker/sandbox-python.Dockerfile"


DEFAULT_PYTHON = "3.12"  # the interpreter of the default image (data/sandbox-python.Dockerfile)
VERSION_LABEL = "org.aegis-pqc.version"  # set on images `aegis sandbox build` / `aegis setup` build


def default_image() -> str:
    return os.environ.get("AEGIS_SANDBOX_IMAGE") or f"{REGISTRY_IMAGE}:{__version__}"


def python_for(repo: str) -> str | None:
    """The sandbox Python for a repository: None when the default image's interpreter satisfies its requires-python
    (or it declares none), else the lowest pinned base that does. ValueError when no pinned base satisfies it."""
    from .deps import python_satisfies, requires_python
    spec = requires_python(repo)
    if not spec or python_satisfies(spec, DEFAULT_PYTHON + ".0") is not False:
        return None
    for v in sorted(PYTHON_BASES, key=lambda x: tuple(int(n) for n in x.split("."))):
        if python_satisfies(spec, v + ".0") is not False:
            return v
    raise ValueError(f"the project requires Python {spec}; pinned sandbox bases: "
                     f"{', '.join([DEFAULT_PYTHON] + sorted(PYTHON_BASES))}")


def image_present(tag: str) -> bool:
    try:
        r = subprocess.run(["docker", "image", "inspect", tag], capture_output=True, check=False)
    except OSError:  # no docker on this machine
        return False
    return r.returncode == 0


def image_version(tag: str) -> str | None:
    """The Aegis version a local image was built by (its label), or None (absent, unlabelled, or no docker)."""
    try:
        r = subprocess.run(["docker", "image", "inspect", "--format",
                            "{{ index .Config.Labels \"%s\" }}" % VERSION_LABEL, tag],
                           capture_output=True, text=True, check=False)
    except OSError:
        return None
    v = r.stdout.strip() if r.returncode == 0 else ""
    return v if v and v != "<no value>" else None


def is_cargo(repo: str) -> bool:
    """Same rule as orchestrator.test_command: a root Cargo.toml (and no go.mod) means the tests are `cargo test`."""
    return os.path.isfile(os.path.join(repo, "Cargo.toml")) and not os.path.exists(os.path.join(repo, "go.mod"))


def missing_image_hint(image: str) -> str:
    if "sandbox-go" in image:
        return (f"sandbox image {image} is not available locally. Build it with `aegis sandbox build --go` "
                f"(tag aegis-sandbox-go:local) or point AEGIS_SANDBOX_IMAGE / --image at a mirror.")
    if "rust" in image:
        return (f"sandbox image {image} is not available locally. Build it with `aegis sandbox build --rust` "
                f"(tag aegis-sandbox-rust:local) or point AEGIS_SANDBOX_IMAGE / --image at a mirror.")
    return (f"sandbox image {image} is not available locally and could not be pulled. Pull the signed image, "
            f"point AEGIS_SANDBOX_IMAGE / --image at a mirror, or build the one this repository needs with "
            f"`aegis setup <repo>` (or `aegis sandbox build`, tag {LOCAL_TAG}). A bare python image cannot run the "
            f"tests offline.")


# Other interpreters for projects whose requires-python excludes the default image's. Same Dockerfile, same tools and
# isolation; only the base changes, pinned by multi-arch index digest (docker buildx imagetools inspect <tag>).
PYTHON_BASES = {
    "3.13": "python:3.13-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3",
}


def local_tag(python: str | None = None) -> str:
    return LOCAL_TAG if python is None else f"aegis-sandbox-python{python}:local"


def dockerfile_text(python: str | None = None) -> str:
    from importlib.resources import files
    text = files("aegis").joinpath("data/sandbox-python.Dockerfile").read_text(encoding="utf-8")
    if python is None:
        return text
    if python not in PYTHON_BASES:
        raise ValueError(f"no pinned base for Python {python}; known: {', '.join(sorted(PYTHON_BASES))}")
    lines = text.splitlines(keepends=True)
    (i,) = [n for n, line in enumerate(lines) if line.startswith("FROM ")]
    lines[i] = f"FROM {PYTHON_BASES[python]}\n"
    return "".join(lines)


def build(tag: str = LOCAL_TAG, python: str | None = None, rust: bool = False, go: bool = False,
          toolchain: str | None = None, native_libs: bool = False) -> int:
    """docker build from the packaged Dockerfile (stdin, no context). Returns the docker exit code."""
    text = go_dockerfile_text() if go else rust_dockerfile_text(toolchain, native_libs) if rust else dockerfile_text(python)
    r = subprocess.run(["docker", "build", "--label", f"{VERSION_LABEL}={__version__}", "-t", tag, "-"],
                       input=text, text=True, check=False)
    return r.returncode


# Rust: no published image yet; build it locally with `aegis sandbox build --rust`.
RUST_LOCAL_TAG = "aegis-sandbox-rust:local"
RUST_DOCKERFILE_REL = "docker/sandbox-rust.Dockerfile"


# What crates with C code commonly need at build time, plus the trust store TLS clients read at run time.
RUST_NATIVE_PACKAGES = ("ca-certificates", "clang", "cmake", "libclang-dev", "libssl-dev", "pkg-config",
                        "protobuf-compiler")


def rust_dockerfile_text(toolchain: str | None = None, native_libs: bool = False) -> str:
    """toolchain: the version a project pins in rust-toolchain(.toml), installed at build time and always used (test
    runs have no network, so rustup could not fetch it). native_libs: also install RUST_NATIVE_PACKAGES."""
    from importlib.resources import files
    text = files("aegis").joinpath("data/sandbox-rust.Dockerfile").read_text(encoding="utf-8")
    if native_libs:
        assert text.count("--no-install-recommends python3 ") == 1
        text = text.replace("--no-install-recommends python3 ",
                            f"--no-install-recommends python3 {' '.join(RUST_NATIVE_PACKAGES)} ")
    if toolchain is not None:
        if not re.fullmatch(r"\d+\.\d+(?:\.\d+)?", toolchain):
            raise ValueError(f"not a stable Rust version: {toolchain!r}")
        text = text.replace("RUN useradd", f"RUN rustup toolchain install {toolchain} --profile minimal --component rustfmt\n"
                            f"ENV RUSTUP_TOOLCHAIN={toolchain}\nRUN useradd", 1)
    return text


def rust_tag(toolchain: str | None = None, native_libs: bool = False) -> str:
    return "aegis-sandbox-rust" + (toolchain or "") + ("-native" if native_libs else "") + ":local"


def pinned_toolchain(repo: str, project: str = "") -> str | None:
    """The stable version the nearest rust-toolchain(.toml) between the project and the repository root pins."""
    import tomllib
    d = os.path.normpath(os.path.join(repo, project))
    while True:
        for name in ("rust-toolchain.toml", "rust-toolchain"):
            p = os.path.join(d, name)
            if os.path.isfile(p):
                with open(p, encoding="utf-8") as f:
                    text = f.read()
                try:
                    text = str(tomllib.loads(text).get("toolchain", {}).get("channel", ""))
                except tomllib.TOMLDecodeError:
                    pass  # the old one-line form
                return text.strip() if re.fullmatch(r"\d+\.\d+(?:\.\d+)?", text.strip()) else None
        if d == os.path.normpath(repo):
            return None
        d = os.path.dirname(d)


# Go: no published image yet; build it locally with `aegis sandbox build --go`.
GO_LOCAL_TAG = "aegis-sandbox-go:local"
GO_DOCKERFILE_REL = "docker/sandbox-go.Dockerfile"


def go_dockerfile_text() -> str:
    from importlib.resources import files
    return files("aegis").joinpath("data/sandbox-go.Dockerfile").read_text(encoding="utf-8")


def is_go(repo: str) -> bool:
    """Same rule as orchestrator.test_command: a root go.mod means the tests are `go test`."""
    return os.path.isfile(os.path.join(repo, "go.mod"))


def image_for_project(repo: str, language: str, project: str = "") -> str | None:
    """The image for one project's tests. Rust: the build with the toolchain the project pins, when `aegis sandbox build
    --rust --toolchain` made one (the sandbox downloads none), else the default Rust image."""
    if language == "Go":
        return GO_LOCAL_TAG
    if language == "Rust":
        tc = pinned_toolchain(repo, project)
        return next((t for t in (rust_tag(tc), rust_tag(tc, True)) if tc and image_present(t)), RUST_LOCAL_TAG)
    try:
        tag = local_tag(python_for(repo))
    except ValueError:
        return None
    return tag if image_present(tag) else None


def image_for(repo: str | None) -> str | None:
    """The image for a repository when neither --image nor AEGIS_SANDBOX_IMAGE is set, chosen per repository at run
    time (no global state): the Go image for a root go.mod; the Rust image for a Cargo workspace (cargo is not in the Python image); else the local
    build whose Python matches the repository's requires-python (`aegis setup` builds it), when present; else None
    (SandboxRunner's default, the published image)."""
    if os.environ.get("AEGIS_SANDBOX_IMAGE") or not repo:
        return None
    if is_go(repo):
        return GO_LOCAL_TAG
    if is_cargo(repo):
        return RUST_LOCAL_TAG
    try:
        tag = local_tag(python_for(repo))
    except ValueError:  # no pinned base fits: the preflight's Python check says so precisely
        return None
    return tag if image_present(tag) else None
