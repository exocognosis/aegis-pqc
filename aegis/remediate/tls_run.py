"""`aegis tls-hybrid`: move one crate's outgoing TLS to hybrid X25519MLKEM768, or show that it already is.

Everything here is deterministic; no model is called. The patch is a fixed template (tls_rust.py). The judge is Aegis's
own test, which reads the key shares in the ClientHello on the wire. Only the driver, a small
`fn drive(port: u16)` that makes the crate connect, may come from the operator, and it is not trusted: a driver that
does not reach the changed code cannot tell the original from the patch, or leaves a mutant alive, and the item HOLDs.

    own tests pass -> ClientHello of the original -> template patch -> own tests pass -> ClientHello is hybrid
    -> every mutant changes the ClientHello -> signed bundle

Verdicts: SHIP, HOLD with the reason, or ALREADY-HYBRID, which is evidence and never a SHIP. For Go, `--go-package`
runs an operator's test with and without `GODEBUG=tlsmlkem=0`: it must pass, and fail once ML-KEM is switched off."""
from __future__ import annotations

import argparse
import contextlib
import datetime
import filecmp
import hashlib
import json
import os
import re
import shutil
import tempfile
import time

from .. import attest, runrecord
from .. import deps as depres
from .. import scope as scopes
from .. import tls_template as tpl
from ..planner import plan as make_plan
from ..sandbox import BUILD_MOUNT, SandboxLimits, SandboxRunner
from ..scanner import scan_path
from . import eligibility as elig
from . import rule_first, tls_rust
from .tls_rust import TlsHold
from .treeutil import _copy_ignore, _item_inventory, _repo_ref, tree_files, tree_sha3
from .workitems import TLS_POLICY, WorkItem, policy_definition

LIMITS = SandboxLimits(timeout_s=3600, memory="8g", cpus="6", pids=2048, tmp_size="1g", resolve_timeout_s=1800)
HYBRID = [0x11EC, 0x1D]
_MARK = re.compile(r"aegis-kx key_share=\[([\d, ]*)\] supported_groups=\[([\d, ]*)\]")
_BUILD_FAILED = re.compile(r"error: could not compile|^error\[E\d+\]|\[build failed\]|\[setup failed\]", re.M)
_PEEKING = re.compile(r"include_(?:str|bytes)!|CARGO_MANIFEST_DIR|file!|\bfs::|File::open")
ALREADY = "ALREADY-HYBRID"


def _sha3(text: str) -> str:
    return hashlib.sha3_256(text.encode()).hexdigest()


def _compile_error(stderr: str) -> str:
    """": <first compiler error> (<file:line>)", so the record says whose code does not fit a version; "" if none."""
    m = re.search(r"^(error(?:\[E\d+\])?: .+)\n\s*--> (\S+)", stderr, re.M)
    return f": {m.group(1)[:200]} ({m.group(2)})" if m else ""


def _tail(r, n: int = 1500) -> str:
    return "\n".join(x for x in (r.stdout[-n:].strip(), r.stderr[-n:].strip()) if x)


class TlsRun:
    def __init__(self, runner, scope=None, git_hosts=(), extra_hosts=(), log=lambda s: None,
                 driver_flag="--driver FILE", features_flag="--features NAME", skip_tests=()):
        """skip_tests: exact names of the crate's own tests the sandbox cannot run (say, a TPM); never the TLS test."""
        self.skip_tests = tuple(sorted(skip_tests))
        self.runner, self.log = runner, log
        self.driver_flag, self.features_flag, self.features = driver_flag, features_flag, ()  # flags: HOLD texts only
        self.scope = scope or scopes.load(scopes.RUST_TLS_SCOPE)
        self.git_hosts, self.extra_hosts = tuple(git_hosts), tuple(extra_hosts)
        self.clock = 0.0

    # -------------------------------------------------------------- shared
    def _start(self, repo: str, out: str):
        self.repo, self.out = os.path.abspath(repo), os.path.abspath(out)
        os.makedirs(self.out, exist_ok=True)
        self.tree = os.path.join(self.out, "tree")
        shutil.rmtree(self.tree, ignore_errors=True)
        shutil.copytree(self.repo, self.tree, ignore=_copy_ignore(self.repo), symlinks=True)
        self.source_files = tree_files(self.tree)
        self.base_sha3 = tree_sha3(self.tree, self.source_files)
        self.ref, self.commit = _repo_ref(self.repo)
        self.item = {"language": "Rust", "attempts": 0, "transitions": [], "state": "PLANNED", "verdict": ""}
        self.record = {"tool": "aegis-pqc", "kind": runrecord.KIND, "mode": "tls-hybrid", "policy_profile": "nist-default",
                       "started_utc": _now(), "model": None, "sandbox": self.runner.backend, "repo": self.ref,
                       "base_commit": self.commit, "base_tree_sha3": self.base_sha3,
                       "scope": self.scope.ref(), "items": [self.item]}

    def _to(self, state: str, note: str = ""):
        self.item["state"] = state
        self.item["transitions"].append({"state": state, "note": note[:300]})
        self.log(f"{state}{': ' + note if note else ''}")

    def _finish(self) -> dict:
        self.record["finished_utc"] = _now()
        self.record = runrecord.sign(self.record)
        with open(os.path.join(self.out, "remediation-run.json"), "w", encoding="utf-8") as f:
            json.dump(self.record, f, indent=2)
        return self.record

    def _hold(self, reason: str):
        self._to("HOLD", reason)
        self.item["verdict"] = f"HOLD - {reason}"

    def _toolchain(self, *cmd):
        """The compiler that really ran: a hybrid default can come from the toolchain, not from the repository."""
        # rustup's wrapper writes to its cargo home, and the image is read-only
        r = self.runner.run(self.tree, list(cmd), extra_env={"CARGO_HOME": "/tmp/cargo-home"})
        if not r.passed or not r.stdout.strip():
            raise TlsHold(f"`{' '.join(cmd)}` gave no version in the sandbox: {_tail(r, 300)}")
        self.item["toolchain"] = {"version": r.stdout.strip()[:200], "image_id": self.runner.image_id()}

    def _put(self, files: dict):
        """Write files with a strictly newer, slightly future mtime, so cargo never takes an old build for fresh."""
        self.clock = max(self.clock + 1, time.time() + 2)
        for rel, text in files.items():
            p = os.path.join(self.tree, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="utf-8") as f:
                f.write(text)
            os.utime(p, (self.clock, self.clock))

    # -------------------------------------------------------------- Rust
    def _own_tests(self):
        return ("--", *(x for t in self.skip_tests for x in ("--skip", t)), "--exact") if self.skip_tests else ()

    def _cargo(self, *args, deps=None, sub="test"):
        # --config goes before the subcommand: after it, cargo would drop the offline source settings given there.
        chosen = self.features if "--no-default-features" not in args else ()
        cmd = ["cargo", "--config", "profile.dev.debug=0", "--config", 'profile.dev.strip="debuginfo"',
               sub, "--locked", "-p", self.crate.name, *(["--features", ",".join(chosen)] if chosen else []),
               *(["--target-dir", BUILD_MOUNT] if self.volume else []), *args]
        self.commands.add(" ".join(cmd))
        # No incremental files, so a large tree fits the disk. Each doc test links its own program (1.5 GB of memory for a
        # large workspace), and doc tests run as many at a time as there are test threads.
        env = {"CARGO_INCREMENTAL": "0", "RUST_TEST_THREADS": "2"}
        if self.volume:  # doc tests are linked and run in the temporary directory, and /tmp is mounted noexec
            env["TMPDIR"] = f"{BUILD_MOUNT}/tmp"
        return self.runner.run(self.tree, cmd, deps=deps or self.deps, workdir=self.crate.project,
                               build_volume=self.volume, extra_env=env)

    def _optional(self) -> bool:
        """The crate can be built without its WebSocket dependency, so the edit must not make it mandatory."""
        raw = (self.crate.manifest.get("dependencies") or {}).get("tokio-tungstenite")
        return isinstance(raw, dict) and raw.get("optional") is True

    def _probe(self, deps=None) -> tuple[str, dict]:
        """(outcome, handshake) of the ClientHello test: hybrid, not-hybrid, build-failed, timeout or no-hello."""
        r = self._cargo("--test", tpl.HARNESS_NAME, "--", "--nocapture", "--test-threads=1", deps=deps)
        m = _MARK.search(r.stdout + r.stderr)
        seen = {k: [int(x) for x in g.split(",") if x.strip()] for k, g in
                zip(("key_share", "supported_groups"), m.groups())} if m else {}
        self.last = r
        if m and r.passed and seen["key_share"] == HYBRID:
            return "hybrid", seen
        if m and not r.passed and "parser_reads_a_classical_client_hello ... ok" in r.stdout:
            return "not-hybrid", seen
        return ("timeout" if r.timed_out else "build-failed" if _BUILD_FAILED.search(r.stdout + r.stderr) else
                "no-hello"), seen

    def run(self, repo: str, out: str, package: str, project: str = "", driver: str | None = None,
            pattern: str | None = None, features=()) -> dict:
        """features: cargo features to turn on, beside the default ones, in every build and test of the crate."""
        self._start(repo, out)
        self.features = tuple(features)
        self.item.update(policy=TLS_POLICY.id, package=package, project=project)
        self.deps, self.vendors, self.commands, kept = None, [], set(), None
        try:
            with self.runner.build_volume() as self.volume:
                self._run(package, project.strip("/"), driver, pattern)
        except (TlsHold, depres.ManifestError, depres.ResolveError) as e:
            self._hold(str(e))
        finally:
            for v in self.vendors:
                v.release()
            self.item["commands"] = sorted(self.commands)
        if self.item["state"] == "HOLD":
            kept = {p: None for p in getattr(self, "written", {})}
            for rel, text in getattr(self, "written", {}).items():  # out/tree only ever holds a shipped change
                p = os.path.join(self.tree, rel)
                if text is None and os.path.exists(p):
                    os.remove(p)
                elif text is not None:
                    self._put({rel: text})
        self.item["restored_files"] = sorted(kept or ())
        return self._finish()

    def _vendor(self, locked: bool = True):
        v = depres.vendor_cargo(self.tree, self.runner, self.extra_hosts, project=self.crate.project,
                                git_hosts=self.git_hosts, locked=locked)
        self.vendors.append(v)
        return v

    def _write(self, files: dict):
        """_put, remembering what each file was before the run first touched it."""
        for rel in files:
            if rel not in self.written:
                p = os.path.join(self.tree, rel)
                self.written[rel] = tls_rust._read(self.tree, rel) if os.path.exists(p) else None
        self._put(files)

    def _item_scan(self) -> dict:
        """Scan the crate and the project manifests only, at their repository paths, so finding ids are the usual ones."""
        with tempfile.TemporaryDirectory() as td:
            for rel in {self.crate.root_manifest, self.crate.manifest_path}:
                os.makedirs(os.path.join(td, os.path.dirname(rel)), exist_ok=True)
                shutil.copyfile(os.path.join(self.tree, rel), os.path.join(td, rel))
            src = os.path.join(self.tree, self.crate.directory, "src")
            if os.path.isdir(src):
                shutil.copytree(src, os.path.join(td, self.crate.directory, "src"), symlinks=True)
            return scan_path(td)

    def _plan(self, pattern: str | None):
        """(pattern, work item, inventory, eligibility); TlsHold when the crate is not eligible."""
        pattern = pattern or tls_rust.pick(self.tree, self.crate)
        inv = self._item_scan()
        raw = (self.crate.manifest.get("dependencies") or {}).get("rustls")
        rel = (self.crate.root_manifest if pattern == tls_rust.PREFER and isinstance(raw, dict) and raw.get("workspace")
               else self.crate.manifest_path)
        want = next(p for p in TLS_POLICY.patterns if p.id == pattern)
        ids = tuple(sorted(f["id"] for f in inv["findings"] if f["file"] == rel and f["rule"] == TLS_POLICY.rule
                           and want.matches(f["matched_text"])))
        if not ids:
            raise TlsHold(f"no {pattern} finding in {rel}")
        digest = _sha3(f"{TLS_POLICY.id}|Rust|{self.crate.directory}")[:8]
        w = WorkItem(f"wi-{digest}", TLS_POLICY, "Rust", self.crate.directory, (rel,), ids)
        e = elig.check(w, inv, self.scope)
        if not e["eligible"]:
            raise TlsHold(e["verdict"].removeprefix("HOLD - "))
        if pattern == tls_rust.WEBSOCKET:  # refuse an unknown call shape now, not after a long build
            tls_rust.websocket(self.tree, self.crate, tls_rust.websocket_versions(self.tree, self.crate)[0])
        return pattern, w, inv, e

    def ready(self, tree: str, crate, driver=None, pattern=None, features=()):
        """(plan or None, why there is none, driver): every check that needs no build. TlsHold when one fails. A plan may
        be missing with a driver given: the ClientHello can still show that the crate is hybrid already."""
        self.tree, self.crate, self.features = tree, crate, tuple(features)
        if (self.crate.manifest.get("package") or {}).get("autotests") is False:
            raise TlsHold("the crate turns off automatic integration tests, which the ClientHello test needs")
        lib = (self.crate.manifest.get("lib") or {}).get("path", "src/lib.rs")
        if not os.path.exists(os.path.join(self.tree, self.crate.directory, lib)):
            raise TlsHold("the package has no library target, so an integration test cannot make it open a connection")
        driver = driver or tls_rust.default_driver(self.tree, self.crate)
        try:
            planned, why = self._plan(pattern), None
        except TlsHold as e:
            planned, why = None, str(e)
        dep = {tls_rust.PREFER: "rustls", tls_rust.WEBSOCKET: "tokio-tungstenite"}.get(planned[0] if planned else pattern)
        tls_rust.check_features(self.crate, self.features, dep, self.features_flag)
        if driver is None:
            raise TlsHold(why or "a driver is needed: a file with `fn drive(port: u16)` that makes the crate open "
                          f"wss://localhost:<port> through its public API ({self.driver_flag})")
        if not re.search(r"^(?:pub )?fn drive\(port: u16\)", driver, re.M):
            raise TlsHold("the driver must define `fn drive(port: u16)`")
        if peek := _PEEKING.search(driver):
            raise TlsHold(f"the driver may only use the crate's API, not read its source ({peek.group(0)})")
        return planned, why, driver

    def _run(self, package, project, driver, pattern):
        self.written, self.commands = {}, set()
        crate = tls_rust.find_crate(self.tree, project, package)
        self.item.update(directory=crate.directory, id="", files=[])
        given = driver is not None
        planned, why, driver = self.ready(self.tree, crate, driver, pattern, self.features)
        self.log("vendoring crates")
        self.deps = self._vendor()
        self._toolchain("rustc", "--version")
        self._to("DEPENDENCIES", f"{len(self.deps.crates)} crates, {len(self.deps.git_sources)} git sources")
        r = self._cargo(*self._own_tests())
        if not r.passed:
            raise TlsHold("the crate's own tests do not pass in the sandbox before any change:\n" + _tail(r))
        self._to("BASELINE_TESTS_PASS")
        test_rel = tls_rust._join(self.crate.directory, "tests", tpl.HARNESS_NAME + ".rs")
        if os.path.exists(os.path.join(self.tree, test_rel)):
            raise TlsHold(f"{test_rel} already exists")
        # The driver uses an API these features build, so without them the shipped test must be skipped, not broken.
        on = [f'feature = "{f}"' for f in self.features]
        only = (f"#![cfg({on[0]})]\n" if len(on) == 1 else f"#![cfg(all({', '.join(on)}))]\n") if on else ""
        test_text = only + tpl.HARNESS + driver.rstrip("\n") + "\n"
        self._write({test_rel: test_text})
        outcome, before = self._probe()
        shakes = {"original": before, "driver": "operator" if given else "aegis: rustls default provider",
                  "driver_sha3": _sha3(driver),
                  "test_sha3": _sha3(test_text)}
        if self.features:
            shakes["cargo_features"] = list(self.features)
        if self.skip_tests:
            shakes["tests_skipped"] = list(self.skip_tests)
        self.item["handshake"] = shakes
        if outcome == "hybrid":
            self._to(ALREADY, f"key shares {before['key_share']}")
            self.item["verdict"] = f"{ALREADY} - the crate's ClientHello prefers X25519MLKEM768 already; nothing to change"
            return
        if outcome != "not-hybrid":
            raise TlsHold(f"the driver gives no ClientHello from the original code ({outcome}):\n" + _tail(self.last))
        self._to("ORIGINAL_CLASSICAL", f"key shares {before['key_share']}")
        if planned is None:
            raise TlsHold(why)
        pattern, w, inv, eligibility = planned
        self.item.update(id=w.id, eligibility=eligibility, findings=list(w.findings), pattern=pattern)

        bare = (pattern == tls_rust.WEBSOCKET and self._optional()
                and self._cargo("--no-default-features", sub="check").passed)
        edit = self._apply(pattern)
        changed = {**edit.files, **self.lock_change}
        if bare and not self._cargo("--no-default-features", sub="check", deps=self.patched).passed:
            raise TlsHold("tokio-tungstenite is optional, and with the patch the crate no longer builds without it")
        r = self._cargo(*self._own_tests(), deps=self.patched)
        if not r.passed:
            raise TlsHold("tests fail with the patch:\n" + _tail(r))
        self._to("TESTS_PASS")
        outcome, after = self._probe(self.patched)
        shakes["patched"] = after
        if outcome != "hybrid":
            raise TlsHold(f"the patched ClientHello is not hybrid ({outcome}): key shares {after.get('key_share')}")
        self._to("DIFF_TESTS_PASS", f"key shares {before['key_share']} -> {after['key_share']}")
        gate = self._mutants(edit, shakes, w, test_rel)
        self._ship(w, inv, eligibility, edit, changed, test_rel, test_text, gate, driver, given)

    def _apply(self, pattern):
        """Write the template edit, update the lockfile when dependencies change, and make sure it compiles."""
        self.patched, self.lock_change = self.deps, {}
        if pattern == tls_rust.PREFER:
            edit = tls_rust.prefer(self.tree, self.crate, self.deps.vendor_dir)
            self._write(edit.files)
            self._to("PATCH_APPLIED", ", ".join(sorted(edit.files)))
            return edit
        lock_rel, tried = tls_rust._join(self.crate.project, "Cargo.lock"), []
        old_lock = tls_rust._read(self.tree, lock_rel)
        for version in tls_rust.websocket_versions(self.tree, self.crate):
            edit = tls_rust.websocket(self.tree, self.crate, version)
            originals = {rel: tls_rust._read(self.tree, rel) for rel in edit.files
                         if os.path.exists(os.path.join(self.tree, rel))}
            self._write(edit.files)
            self.item["attempts"] += 1
            try:
                self.patched = self._vendor(locked=False)
                self._write({lock_rel: self.patched.lock_text})
                r = self._cargo("--no-run", deps=self.patched)
                why = None if r.passed else "does not compile" + _compile_error(r.stderr)
            except depres.ResolveError as e:
                why = f"does not resolve ({str(e)[:200]})"
            if why is None:
                if self.patched.lock_text != old_lock:
                    self.lock_change = {lock_rel: self.patched.lock_text}
                old, new = (set(re.findall(r'name = "([^"]+)"\nversion = "([^"]+)"', t))
                            for t in (old_lock, self.patched.lock_text))
                self.item["dependency_change"] = {
                    "tokio-tungstenite": version, "tried": tried, "vendor": self.patched.record(),
                    "lock_added": sorted(" ".join(x) for x in new - old),
                    "lock_removed": sorted(" ".join(x) for x in old - new)}
                self._to("PATCH_APPLIED", f"tokio-tungstenite {version}; " + ", ".join(sorted(edit.files)))
                return edit
            tried.append({"version": version, "result": why})
            if self.patched is not self.deps:  # a vendored set can be a gigabyte: keep only the ones in use
                self.vendors.remove(self.patched)
                self.patched.release()
                self.patched = self.deps
            self.log(f"tokio-tungstenite {version} {why}")
            for rel in edit.files:
                if rel not in originals:
                    os.remove(os.path.join(self.tree, rel))
            self._put({**originals, lock_rel: old_lock})
        raise TlsHold("no tokio-tungstenite version fits the crate's code: "
                      + "; ".join(f"{t['version']} {t['result']}" for t in tried))

    def _mutants(self, edit, shakes, w, test_rel) -> dict:
        killed, shakes["mutants"] = [], []
        for m in edit.mutants:
            keep = tls_rust._read(self.tree, m.path)
            self._put({m.path: m.source})
            outcome, seen = self._probe(self.patched)
            self._put({m.path: keep})
            shakes["mutants"].append({"id": m.id, "fingerprint": m.fingerprint, "path": m.path, "line": m.line,
                                      "description": m.description, "outcome": outcome, **seen})
            self.log(f"mutant {m.id} {m.path}: {outcome} {seen.get('key_share')}")
            if outcome == "hybrid":
                raise TlsHold(f"mutation gate: mutant survived ({m.description}); the driver does not exercise "
                              f"{m.path}")
            if outcome != "not-hybrid":
                raise TlsHold(f"mutation gate: mutant could not be judged ({outcome}): {m.description}")
            killed.append(m)
        outcome, seen = self._probe(self.patched)  # guards against a stale build having killed the mutants
        if outcome != "hybrid" or seen != shakes["patched"]:
            raise TlsHold(f"the restored patch no longer gives the same ClientHello ({outcome})")
        self._to("MUTANTS_KILLED", f"{len(killed)}/{len(edit.mutants)}")
        ops: dict = {}
        for m in killed:
            ops[m.operator] = ops.get(m.operator, 0) + 1
        return {"work_item": w.id, "total_mutants": len(edit.mutants), "killed": len(killed), "kill_rate": 1.0,
                "required_kill_rate": 1.0, "passed": True, "operators": ops,
                "mutants": [m.fingerprint for m in killed], "equivalent_mutants": [], "new_tests": [test_rel],
                "handshake": shakes}

    def _undo_build_writes(self, files: dict) -> list:
        """Put back repository files that a build script rewrote, so the signed head is exactly baseline + patch."""
        touched = []
        for rel in sorted(self.source_files - set(files)):
            a, b = os.path.join(self.repo, rel), os.path.join(self.tree, rel)
            if os.path.islink(a) or not os.path.isfile(a):
                continue
            if not os.path.isfile(b) or not filecmp.cmp(a, b, shallow=False):
                shutil.copyfile(a, b)
                touched.append(rel)
        return touched

    def _formatted(self, rels) -> bool | None:
        """`rustfmt --check` on the changed sources; None when the image has no rustfmt. Reported, not a gate."""
        rs = [os.path.relpath(r, self.crate.project or ".") for r in sorted(rels) if r.endswith(".rs")]
        ed = (self.crate.manifest.get("package") or {}).get("edition", "2021")
        r = self.runner.run(self.tree, ["rustfmt", "--check", "--edition", ed if isinstance(ed, str) else "2021", *rs],
                            workdir=self.crate.project)
        return None if "not installed" in r.stderr or r.returncode == 127 else r.passed

    def _ship(self, w, inv, eligibility, edit, changed, test_rel, test_text, gate, driver, given):
        files = {**changed, test_rel: test_text}
        self.item["rewritten_by_build"] = self._undo_build_writes(files)
        patch = rule_first.unified_diff(self.repo, files)
        with open(os.path.join(self.out, "change.patch"), "w", encoding="utf-8") as f:
            f.write(patch)
        gate["patch_sha256"] = hashlib.sha256(patch.encode()).hexdigest()
        item_inv = _item_inventory(inv, w)
        item_plan = make_plan(item_inv)
        none = {"work_item": w.id, "model_requested": "", "model_answered": "", "schema_id": "", "prompt_sha3": None,
                "redactions": 0}
        leaves = [{**none, "op": "propose_patch", "provider": f"rule:{edit.pattern}", "response_sha3": _sha3(patch)},
                  {**none, "op": "propose_tests", "provider": "operator-driver" if given else "rule:default-driver",
                   "response_sha3": _sha3(driver)}]
        used = self.patched
        subject = {"repo": self.ref, "work_item": w.id, "policy": TLS_POLICY.id,
                   "base": {"git_commit": self.commit, "tree_sha3": self.base_sha3},
                   "head": {"tree_sha3": tree_sha3(self.tree, self.source_files | set(files))},
                   "dependencies": used.subject()}
        b = attest.bundle(item_inv, item_plan, gate, inference=leaves, subject=subject,
                          eligibility={"findings": eligibility["findings"], "policy": eligibility["policy"],
                                       "scope": self.scope.ref()})
        self.item.update(files=sorted(files), gate=gate, bundle=b, verdict=b["verdict"],
                         call_sites=list(edit.call_sites), patch_source=f"rule:{edit.pattern}", note=edit.note,
                         formatted=self._formatted(files))
        record = {"inventory": item_inv, "plan": item_plan, "inference": leaves,
                  "policy_definition": policy_definition(TLS_POLICY, "Rust"), "scope_document": self.scope.document,
                  "bundle": b, "dependencies": used.record()}
        if "dependency_change" in self.item:
            record["dependency_change"] = self.item["dependency_change"]
        with open(os.path.join(self.out, "attestation.json"), "w", encoding="utf-8") as f:
            json.dump(record, f, indent=2)
        self._to("ATTESTED" if b["verdict"] == "SHIP" else "HOLD", b["verdict"])

    # -------------------------------------------------------------- Go
    def verify_go(self, repo: str, out: str, go_package: str, test: str, test_rel: str, project: str = "") -> dict:
        """Go's crypto/tls prefers X25519MLKEM768 by default. The operator's test asserts it for this package's own
        connections; the same test must fail when the runtime switches ML-KEM off."""
        self._start(repo, out)
        project = project.strip("/")
        del self.record["scope"]  # the scope file lists what may be changed in Rust; nothing is changed here
        self.record["mode"] = "tls-hybrid-check"
        self.item.update(language="Go", policy="", id="", package=go_package, project=project,
                         directory=os.path.normpath(os.path.join(project, go_package)))
        names = re.findall(r"^func (Test\w+)\(", test, re.M)
        cache, volumes = None, contextlib.ExitStack()
        # cgo on: the module's own build, not the pure-Go variant, is what is being judged. Still offline.
        env = {"CGO_ENABLED": "1"}
        try:
            if not names or not test_rel.endswith("_test.go"):
                raise TlsHold("the test file must be a _test.go file with at least one Test function")
            dst = os.path.join(self.tree, project, go_package, os.path.basename(test_rel))
            if os.path.exists(dst):
                raise TlsHold(f"{os.path.relpath(dst, self.tree)} already exists")
            cache = depres.fill_go_modcache(self.tree, self.runner, self.extra_hosts, project=project, local_replace=True)
            self._toolchain("go", "version")
            self._to("DEPENDENCIES", f"{len(cache.modules)} modules")

            volume = volumes.enter_context(self.runner.build_volume())
            if volume:
                env["GOCACHE"] = f"{BUILD_MOUNT}/go-build"

            def go(*args, off=False):
                return self.runner.run(self.tree, ["go", "test", "-count=1", *args, go_package], deps=cache,
                                       workdir=project, build_volume=volume,
                                       extra_env={**env, **({"GODEBUG": "tlsmlkem=0"} if off else {})})
            r = go()
            if not r.passed:
                raise TlsHold("the package's own tests do not pass in the sandbox:\n" + _tail(r))
            self._to("BASELINE_TESTS_PASS")
            self._put({os.path.relpath(dst, self.tree): test})
            only = ["-v", "-run", f"^({'|'.join(names)})$"]
            on, off = go(*only), go(*only, off=True)
            ok = on.passed and all(f"--- PASS: {n}" in on.stdout for n in names)
            fails = [n for n in names if f"--- FAIL: {n}" in off.stdout]
            self.item["handshake"] = {
                "tests": names, "test_sha3": _sha3(test), "driver": "operator", "default": "pass" if ok else "fail",
                "GODEBUG=tlsmlkem=0": "fail" if fails else "pass" if off.passed else "not judged",
                "dependencies": cache.subject()}
            if not ok:
                raise TlsHold("the test does not see a hybrid key exchange:\n" + _tail(on))
            if sorted(fails) != sorted(names):
                raise TlsHold("control failed: the test does not fail with ML-KEM switched off (GODEBUG=tlsmlkem=0), so "
                              "it proves nothing:\n" + _tail(off))
            r = go()
            if not r.passed:
                raise TlsHold("the package's tests fail with the new test added:\n" + _tail(r))
            patch = rule_first.unified_diff(self.repo, {os.path.relpath(dst, self.tree): test})
            with open(os.path.join(self.out, "regression-test.patch"), "w", encoding="utf-8") as f:
                f.write(patch)
            self.item["regression_test_patch_sha256"] = hashlib.sha256(patch.encode()).hexdigest()
            self._to(ALREADY)
            self.item["verdict"] = (f"{ALREADY} - this package's connections negotiate X25519MLKEM768, and stop doing so "
                                    "when ML-KEM is switched off; no production change is needed")
        except (TlsHold, depres.ManifestError, depres.ResolveError) as e:
            self._hold(str(e))
        finally:
            volumes.close()
            if cache is not None:
                cache.release()
        return self._finish()


def _now() -> str:
    return datetime.datetime.now(datetime.UTC).isoformat(timespec="seconds")


def cli_main(argv) -> int:
    from .. import sandbox_image as si
    ap = argparse.ArgumentParser(prog="aegis tls-hybrid", description=__doc__.split("\n\n")[0])
    ap.add_argument("repo")
    ap.add_argument("--out", required=True)
    ap.add_argument("--project", default="", help="directory of the Cargo workspace or Go module inside the repository")
    what = ap.add_mutually_exclusive_group(required=True)
    what.add_argument("--package", help="the Cargo package to migrate")
    what.add_argument("--go-package", metavar="./PATH", help="check that this Go package's connections are already hybrid")
    ap.add_argument("--driver", metavar="FILE", help="Rust: a file with `fn drive(port: u16)` that makes the crate open "
                    "wss://localhost:<port>. Go: the _test.go file with the check")
    ap.add_argument("--features", default="", metavar="NAME[,NAME]",
                    help="Rust: cargo features to turn on beside the default ones, for a client behind an optional feature")
    ap.add_argument("--pattern", choices=[p.id for p in TLS_POLICY.patterns])
    ap.add_argument("--allow-git-host", action="append", default=[], metavar="HOST",
                    help="accept git dependencies from HOST when Cargo.lock pins them to a full commit (default: none)")
    ap.add_argument("--egress-host", action="append", default=[], metavar="HOST")
    ap.add_argument("--image", help="sandbox image (default for Rust: the project's pinned toolchain with native libraries)")
    a = ap.parse_args(argv)
    if a.go_package and not a.driver:
        ap.error("--go-package needs --driver")
    driver = None
    if a.driver:
        with open(a.driver, encoding="utf-8") as f:
            driver = f.read()
    if a.go_package:
        image, build = a.image or si.GO_LOCAL_TAG, "aegis sandbox build --go"
    else:
        tc = si.pinned_toolchain(a.repo, a.project)
        image = a.image or si.rust_tag(tc, True)
        build = "aegis sandbox build --rust --native-libs" + (f" --toolchain {tc}" if tc else "")
    if not si.image_present(image):
        print(f"sandbox image {image} is not built. Build it with: {build}")
        return 2
    run = TlsRun(SandboxRunner(image=image, limits=LIMITS), git_hosts=a.allow_git_host, extra_hosts=a.egress_host,
                 log=lambda s: print("  " + s.split("\n")[0], flush=True))
    rec = (run.verify_go(a.repo, a.out, a.go_package, driver, a.driver, a.project) if a.go_package else
           run.run(a.repo, a.out, a.package, a.project, driver, a.pattern,
                   features=tuple(f for f in a.features.split(",") if f)))
    verdict = rec["items"][0]["verdict"]
    print(verdict)
    print(f"Run record: {a.out}/remediation-run.json ({(rec.get('signature') or {}).get('status', 'UNSIGNED')})")
    return 0 if verdict == "SHIP" or verdict.startswith(ALREADY) else 1


__all__ = ["TlsRun", "cli_main"]
