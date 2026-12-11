"""The test sandbox image for remediation runs.

Default: the signed, published image for this Aegis version (`.github/workflows/container.yml` pushes and
cosign-signs it on every release tag). Override with `--image` or `AEGIS_SANDBOX_IMAGE`, for example to use a
partner-internal registry mirror pinned by digest, or a locally built image (`aegis sandbox build`).

A bare `python:*` image does NOT work: tests run with no network, so pytest and the approved PQC libraries must
already be in the image. The Dockerfile below is the same as `docker/sandbox-python.Dockerfile` (a test keeps them in
sync) and has no COPY, so it builds without a context directory."""
from __future__ import annotations

import os
import subprocess

from . import __version__

REGISTRY_IMAGE = "ghcr.io/exocognosis/aegis-sandbox-python"
LOCAL_TAG = "aegis-sandbox-python:local"
DOCKERFILE_REL = "docker/sandbox-python.Dockerfile"


DEFAULT_PYTHON = "3.12"  # the interpreter of the default image (data/sandbox-python.Dockerfile)
SAVED_FILE = "sandbox.json"


def default_image() -> str:
    """--image is handled by callers; then AEGIS_SANDBOX_IMAGE, then the choice `aegis setup` saved, then the
    published image for this version."""
    return os.environ.get("AEGIS_SANDBOX_IMAGE") or saved_image() or f"{REGISTRY_IMAGE}:{__version__}"


def _saved_path() -> str:
    from .keystore import home
    return os.path.join(home(), SAVED_FILE)


def saved_image() -> str | None:
    import json
    try:
        with open(_saved_path(), encoding="utf-8") as f:
            img = json.load(f).get("image")
    except (OSError, ValueError, AttributeError):
        return None
    return img if isinstance(img, str) and img else None


def save_image(tag: str) -> None:
    import json
    path = _saved_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"image": tag}, f)
    os.replace(tmp, path)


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
    r = subprocess.run(["docker", "image", "inspect", tag], capture_output=True, check=False)
    return r.returncode == 0


def missing_image_hint(image: str) -> str:
    if "rust" in image:
        return (f"sandbox image {image} is not available locally. Build it with `aegis sandbox build --rust` "
                f"(tag aegis-sandbox-rust:local) or point AEGIS_SANDBOX_IMAGE / --image at a mirror.")
    return (f"sandbox image {image} is not available locally and could not be pulled. Pull the signed image, "
            f"point AEGIS_SANDBOX_IMAGE / --image at a mirror, or build one with `aegis sandbox build` "
            f"(tag {LOCAL_TAG}). A bare python image cannot run the tests offline.")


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


def build(tag: str = LOCAL_TAG, python: str | None = None, rust: bool = False) -> int:
    """docker build from the packaged Dockerfile (stdin, no context). Returns the docker exit code."""
    text = rust_dockerfile_text() if rust else dockerfile_text(python)
    r = subprocess.run(["docker", "build", "-t", tag, "-"], input=text, text=True, check=False)
    return r.returncode


# Rust: no published image yet; build it locally with `aegis sandbox build --rust`.
RUST_LOCAL_TAG = "aegis-sandbox-rust:local"
RUST_DOCKERFILE_REL = "docker/sandbox-rust.Dockerfile"


def rust_dockerfile_text() -> str:
    from importlib.resources import files
    return files("aegis").joinpath("data/sandbox-rust.Dockerfile").read_text(encoding="utf-8")


def image_for(repo: str | None) -> str | None:
    """The default image for a repository when neither --image nor AEGIS_SANDBOX_IMAGE is set: the Rust image for a
    Cargo workspace (cargo is not in the Python image), else None (SandboxRunner's default)."""
    if os.environ.get("AEGIS_SANDBOX_IMAGE") or not repo:
        return None
    # Same rule as orchestrator.test_command: a root Cargo.toml (and no go.mod) means the tests are `cargo test`.
    cargo = os.path.isfile(os.path.join(repo, "Cargo.toml")) and not os.path.exists(os.path.join(repo, "go.mod"))
    return RUST_LOCAL_TAG if cargo else None
