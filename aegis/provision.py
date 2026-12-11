"""Dynamic sandbox provisioning (roadmap 1.2): turn an environment-mismatch HOLD into the sandbox image that fixes it.

Only what the project already allows is provisioned: a pinned Python base (sandbox_image.PYTHON_BASES), or the Rust
image for a Cargo workspace. A missing C header is diagnosed but never provisioned: sdist-only dependencies are not
built in the sandbox (decision 5), so a header cannot be the fix; it stays a human decision."""
from __future__ import annotations

import re
from dataclasses import dataclass

from . import sandbox_image as si
from .holds import explain_hold

_HEADER = re.compile(r"fatal error: ([\w./+-]+\.h): No such file", re.I)


@dataclass(frozen=True)
class Diagnosis:
    runtime: str | None      # "python3.13", "rust"; None when nothing can be provisioned
    tag: str | None          # the local image tag that fixes it
    python: str | None = None
    rust: bool = False
    reason: str = ""         # why nothing can be provisioned (runtime None), or what was detected

    @property
    def provisionable(self) -> bool:
        return self.tag is not None


def diagnose(verdict: str, repo: str, log: str = "") -> Diagnosis | None:
    """None when the HOLD is not an environment mismatch. Otherwise what to build (or why nothing can be built)."""
    m = _HEADER.search(f"{verdict}\n{log}")
    if m:
        return Diagnosis(None, None, reason=f"missing C header {m.group(1)}: source builds are not run in the "
                                            "sandbox (decision 5); use a dependency with a wheel, or decide by hand")
    if explain_hold(verdict)["kind"] != "sandbox":
        return None
    if si.is_cargo(repo):
        return Diagnosis("rust", si.RUST_LOCAL_TAG, rust=True, reason="Cargo workspace")
    try:
        py = si.python_for(repo)
    except ValueError as e:  # no pinned base satisfies requires-python: never build an unpinned one
        return Diagnosis(None, None, reason=str(e))
    if py is None:
        return Diagnosis(None, None, reason="the default sandbox Python already satisfies requires-python; the "
                                            "mismatch came from an overridden image (AEGIS_SANDBOX_IMAGE / --image)")
    return Diagnosis(f"python{py}", si.local_tag(py), python=py, reason=f"requires Python {py}")


def ensure_image(d: Diagnosis, build=si.build, present=si.image_present) -> tuple[str | None, str]:
    """Build d's image unless it is present. (tag, note); tag None when it cannot be provisioned or the build failed."""
    if not d.provisionable:
        return None, d.reason
    if present(d.tag):
        return d.tag, f"{d.tag} present"
    rc = build(d.tag, python=d.python, rust=d.rust)
    return (d.tag, f"built {d.tag}") if rc == 0 else (None, f"docker build of {d.tag} exited {rc}")
