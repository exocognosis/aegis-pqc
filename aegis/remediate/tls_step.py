"""The TLS step of `aegis remediate` and `aegis preflight`: every Rust crate with a TLS client the templates know goes
through the tls-hybrid engine (tls_run.py), and the results are signed into the same run record under `tls`.

The engine keeps its own scope, ClientHello test and signed record (<out>/tls/<crate>/). A row here cites that record by
hash. No model is called. Other TLS findings (Python, Go, reqwest and so on) stay inventoried only."""
from __future__ import annotations

import os
import re

from .. import runrecord
from ..deps import ManifestError, _cargo_closure
from ..findings import is_test_path
from . import projects, tls_rust
from .tls_run import LIMITS, TlsRun
from .tls_rust import TlsHold

READY = "READY"
_SKIP = {"target", "vendor", "node_modules"}


def docker_runner(sandbox: str):
    """runner_for(repo, project) -> (runner, None) or (None, why): the project's pinned Rust toolchain in Docker."""
    from .. import sandbox_image as si
    from ..sandbox import SandboxRunner

    def runner_for(repo, project):
        if sandbox != "docker":
            return None, "the TLS step builds and connects the crate, and needs --sandbox docker"
        tc = si.pinned_toolchain(repo, project)
        image = si.rust_tag(tc, True)
        if not si.image_present(image):
            return None, (f"sandbox image {image} is not built. Build it with: aegis sandbox build --rust --native-libs"
                          + (f" --toolchain {tc}" if tc else ""))
        return SandboxRunner(image=image, limits=LIMITS), None
    return runner_for


class TlsStep:
    def __init__(self, runner_for, drivers: dict | None = None, features: dict | None = None,
                 policy: str = "nist-default", git_hosts=(), extra_hosts=(), skip_tests: dict | None = None,
                 log=lambda s: print("  " + s, flush=True)):
        """drivers: {package: driver source}; features: {package: cargo features to turn on}; skip_tests: {package: exact
        names of its own tests to leave out}."""
        self.skip_tests = dict(skip_tests or {})
        self.runner_for, self.drivers, self.features = runner_for, dict(drivers or {}), dict(features or {})
        self.policy, self.git_hosts, self.extra_hosts, self.log = policy, tuple(git_hosts), tuple(extra_hosts), log

    # -------------------------------------------------------------- plan
    def plan(self, repo: str) -> list[dict]:
        """One row per crate the templates may apply to: READY, or HOLD with the reason. Builds and runs nothing."""
        rows, seen = [], set()
        for project, members, why in _projects(repo):
            if why:
                rows.append({"package": "", "project": project, "directory": project, "pattern": None,
                             "verdict": f"HOLD - {why}"})
            shared: dict = {}
            for rel in members:
                try:
                    crate = _crate(repo, project, rel)
                except (OSError, ValueError) as e:
                    rows.append({"package": "", "project": project, "directory": rel, "pattern": None,
                                 "verdict": f"HOLD - {rel or '.'}/Cargo.toml cannot be read ({type(e).__name__})"})
                    continue
                row = self._row(repo, crate) if crate else None
                if row is None:
                    continue
                seen.add(crate.name)
                raw = (crate.manifest.get("dependencies") or {}).get("rustls")
                if row["pattern"] == tls_rust.PREFER and isinstance(raw, dict) and raw.get("workspace"):
                    shared.setdefault(crate.root_manifest, []).append(row)  # one manifest line serves them all
                else:
                    rows.append(row)
            for group in shared.values():
                group.sort(key=lambda r: (r["package"] not in self.drivers, r["verdict"] != READY))
                if group[1:]:
                    group[0]["also_covers"] = sorted(r["package"] for r in group[1:])
                rows.append(group[0])
                seen |= {r["package"] for r in group}
        for name in sorted((set(self.drivers) | set(self.features) | set(self.skip_tests)) - seen):
            rows.append({"package": name, "project": "", "directory": "", "pattern": None,
                         "verdict": f"HOLD - tls crate not found: no Rust package {name} with a TLS client in this repository"})
        return rows

    def _engine(self, name: str, runner=None) -> TlsRun:
        return TlsRun(runner, git_hosts=self.git_hosts, extra_hosts=self.extra_hosts,
                      log=lambda s: self.log(f"{name}: " + s.split("\n")[0]),
                      driver_flag=f"--tls-driver {name}=FILE", features_flag=f"--tls-features {name}=NAME",
                      skip_tests=self.skip_tests.get(name, ()))

    def _row(self, repo: str, crate) -> dict | None:
        try:
            pattern = tls_rust.pick(repo, crate)
        except TlsHold:
            pattern = None
            if crate.name not in self.drivers:  # with a driver, the ClientHello can still show it is hybrid already
                return None
        features = self.features.get(crate.name, ())
        row = {"package": crate.name, "project": crate.project, "directory": crate.directory, "pattern": pattern,
               **({"features": list(features)} if features else {}),
               **({"tests_skipped": sorted(self.skip_tests[crate.name])} if self.skip_tests.get(crate.name) else {}), "verdict": READY}
        try:
            if self.policy != "nist-default":
                raise TlsHold(f"policy {self.policy}: X25519MLKEM768 uses ML-KEM-768, which this profile does not accept")
            if not os.path.isfile(os.path.join(repo, crate.project, "Cargo.lock")):
                raise TlsHold(f"no Cargo.lock at {crate.project or 'the repository root'}: commit one, so the build is "
                              "the one that was tested")
            self._engine(crate.name).ready(repo, crate, self.drivers.get(crate.name), pattern, features)
        except (TlsHold, ManifestError, OSError) as e:
            row["verdict"] = f"HOLD - {e}"
        return row

    # -------------------------------------------------------------- run
    def run(self, repo: str, out: str) -> list[dict]:
        rows, used = self.plan(repo), set()
        for row in rows:
            if row["verdict"] != READY:
                continue
            slug = re.sub(r"[^A-Za-z0-9_.-]", "-", row["package"])
            if slug in used:
                slug = re.sub(r"[^A-Za-z0-9_.-]", "-", f"{row['directory']}-{slug}")
            used.add(slug)
            try:
                runner, why = self.runner_for(repo, row["project"])
                if why:
                    raise TlsHold(why)
                self._one(repo, out, os.path.join("tls", slug), row, runner)
            except Exception as e:  # the other results and the signed record must survive one crate's failure
                row["verdict"] = f"HOLD - {e if isinstance(e, TlsHold) else f'the TLS step failed: {type(e).__name__}: {e}'}"
        return rows

    def _one(self, repo, out, rel, row, runner):
        name = row["package"]
        rec = self._engine(name, runner).run(repo, os.path.join(out, rel), name, row["project"], self.drivers.get(name),
                                             row["pattern"], features=self.features.get(name, ()))
        it = rec["items"][0]
        row.update(verdict=it["verdict"], record=f"{rel}/remediation-run.json", record_sha3=runrecord.record_sha3(rec))
        shakes = it.get("handshake") or {}
        row["key_share"] = {k: shakes[k]["key_share"] for k in ("original", "patched") if "key_share" in shakes.get(k, {})}
        if it["verdict"] == "SHIP":
            row.update(patch=f"{rel}/change.patch", attestation=f"{rel}/attestation.json")


# ------------------------------------------------------------------ finding crates

def _projects(repo: str):
    """(project, member directories, why it cannot be read or None) for each Cargo workspace or lone package."""
    covered, broken = set(), set()
    for d, dirs, files in os.walk(repo):
        dirs[:] = sorted(x for x in dirs if x not in _SKIP and not x.startswith(".")
                         and not os.path.islink(os.path.join(d, x)))
        rel = os.path.relpath(d, repo).replace("\\", "/")
        rel = "" if rel == "." else rel
        if "Cargo.toml" not in files or (rel in covered and not projects.is_workspace(repo, rel)) or is_test_path(f"{rel}/Cargo.toml"):
            continue
        if any(projects.owns(repo, b, rel) for b in broken):
            continue  # a member of a workspace already reported as unreadable: cargo cannot build it alone
        try:
            members = ["" if m == "." else m.replace("\\", "/") for m in _cargo_closure(repo, rel)]
        except (ManifestError, OSError, ValueError) as e:
            broken.add(rel)
            yield rel, [], str(e)
            continue
        # A path dependency that belongs to another workspace is built, and locked, there.
        fresh = [m for m in members if m not in covered and not is_test_path(f"{m}/Cargo.toml")
                 and (m == rel or projects.home(repo, m) in (rel, None))]
        covered |= set(fresh)
        yield rel, fresh, None


def _crate(repo: str, project: str, rel: str):
    import tomllib
    doc = tomllib.loads(tls_rust._read(repo, tls_rust._join(rel, "Cargo.toml")))
    name = (doc.get("package") or {}).get("name")
    top = tomllib.loads(tls_rust._read(repo, tls_rust._join(project, "Cargo.toml")))
    return tls_rust.Crate(name, rel, project, doc, (top.get("workspace") or {}).get("dependencies") or {}) if name else None


__all__ = ["TlsStep", "docker_runner", "READY"]
