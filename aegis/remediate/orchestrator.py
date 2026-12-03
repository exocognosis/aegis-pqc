"""Remediation orchestrator: one deterministic state machine per work item.

    PLANNED -> CONTEXT_BUILT -> PATCH_PROPOSED -> PATCH_APPLIED -> TESTS_PASS -> PATCHED
    PATCHED -> HOLD when a post-patch re-scan finds a classical sign/verify path left without a PQC companion
    any failure -> RETRY (deterministic feedback only, within budget) -> HOLD

After PATCHED: MUTANTS_GENERATED -> TESTS_PROPOSED -> DIFF_TESTS_PASS ->
MUTANTS_KILLED -> ATTESTED. New tests must pass on the migrated code, FAIL on
the original classical code, and kill every mutant derived from the patch.
Only then is a signed bundle produced; its verdict is SHIP only when signed.

The model is called only through the InferencePort. The orchestrator owns the
loop: it builds context, applies proposals through the patch applier, runs the
repository's own tests in the sandbox, and decides.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass, field

from .. import attest
from .. import deps as depres
from .. import scope as scopes
from ..inference import PatchRequest, PRRequest, TestRequest, call_or_hold
from ..inference.port import CodeFile
from ..planner import plan as make_plan
from ..sandbox import SandboxResult, SandboxRunner
from ..scanner import scan_path
from . import eligibility as elig
from . import mutants as mutgen
from . import patch as patcher
from . import rescan
from .context import ContextTooLarge, build_context
from .workitems import ALLOWED_DEPS, WorkItem, is_test_path, policy_definition
from .workitems import plan as plan_items

TEST_EXT = {"Python": (".py",), "Go": ("_test.go",), "Rust": (".rs",)}
FORBIDDEN_TEST_FILES = {"conftest.py", "pytest.ini", "setup.cfg", "tox.ini", "__init__.py"}
# Tests must judge behaviour, not read or fingerprint the source under test.
SOURCE_PEEKING = ("import inspect", "inspect.", "getsource", "__code__", "co_code", "import dis", "read_text", "read_bytes",
                  "spec_from_file_location")
SOURCE_PEEKING_BY_LANG = {
    "Python": SOURCE_PEEKING,
    "Go": ("os.ReadFile", "ioutil.ReadFile", "os.Open", "os.DirFS", "go:embed", "go/parser", "go/ast", "go/token",
           "runtime.Caller", "debug.ReadBuildInfo", "os/exec", "exec.Command"),
    "Rust": ("include_str!", "include_bytes!", "fs::read", "read_to_string", "File::open", "CARGO_MANIFEST_DIR",
             "file!()", "Command::new", "std::fs", "syn::"),
}


@dataclass
class Budgets:
    patch_attempts: int = 4
    test_attempts: int = 3


@dataclass
class ItemRun:
    id: str
    policy: str
    language: str
    directory: str
    files: list
    state: str = "PLANNED"
    attempts: int = 0
    verdict: str = ""
    transitions: list = field(default_factory=list)
    inference: list = field(default_factory=list)
    applied_diff: str = ""
    test_attempts: int = 0
    mutants: list = field(default_factory=list)
    survivors: list = field(default_factory=list)
    gate: dict | None = None
    bundle: dict | None = None
    pr: dict | None = None
    findings: list = field(default_factory=list)
    eligibility: dict | None = None
    findings_left: list = field(default_factory=list)
    usage: dict = field(default_factory=lambda: {"calls": 0, "input_tokens": 0, "output_tokens": 0, "latency_ms": 0})

    def to(self, state: str, note: str = ""):
        self.state = state
        self.transitions.append({"state": state, "attempt": self.attempts, "note": note[:300]})


def test_command(tree: str, backend: str) -> list[str] | None:
    py = "python" if backend == "docker" else sys.executable
    if os.path.exists(os.path.join(tree, "go.mod")):
        return ["go", "test", "./..."]
    if os.path.exists(os.path.join(tree, "Cargo.toml")):
        # Per-tree target dir, whatever CARGO_TARGET_DIR says: mutant copies keep their source mtimes, so a
        # target dir shared between trees lets cargo reuse another tree's build (a mutant's, say) as fresh.
        return ["cargo", "test", "--quiet", "--target-dir", "target"]
    for dirpath, dirnames, files in os.walk(tree):
        dirnames[:] = [d for d in dirnames if not d.startswith(".") and d not in ("node_modules", "target", "venv")]
        if any(f.startswith("test_") and f.endswith(".py") or f.endswith("_test.py") for f in files):
            return [py, "-m", "pytest", "-q", "-p", "no:cacheprovider"]
    return None


BUILD_FAILED = re.compile(r"\[build failed\]|\[setup failed\]|error: could not compile|^error\[E\d+\]", re.MULTILINE)


def _build_failed(r: SandboxResult, cmd: list[str]) -> bool:
    """True when a compiled-language test run failed before any test ran (Go/Rust build errors)."""
    if not cmd or os.path.basename(cmd[0]) not in ("go", "cargo"):
        return False
    return bool(BUILD_FAILED.search(r.stdout + "\n" + r.stderr))


def _tail(r: SandboxResult, n: int = 4000) -> str:
    text = (r.stdout + "\n" + r.stderr).strip()
    return ("timed out\n" if r.timed_out else "") + text[-n:]


class Orchestrator:
    def __init__(self, port, sandbox: SandboxRunner, budgets: Budgets | None = None,
                 allow_unsandboxed: bool = False, equivalent_mutants: dict[str, str] | None = None,
                 deps_cache: str | None = None, index_url: str = depres.DEFAULT_INDEX, resolve_deps: bool = True,
                 require_locked: bool = False,
                 scope: scopes.Scope | None = None, scope_override: str | None = None):
        """equivalent_mutants: {mutant fingerprint: human justification}. A surviving mutant listed here is
        recorded as equivalent (with its justification, inside the signed gate result) instead of a survivor.
        scope: pilot allow-list (default: aegis/scope/pilot-v2.json). scope_override: a non-empty reason lets
        out-of-scope items proceed (never failed policy preconditions); it is logged and signed."""
        if scope_override is not None and not scope_override.strip():
            raise ValueError("a scope override needs a non-empty reason")
        self.scope = scope or scopes.load()
        self.scope_override = (scope_override or "").strip()
        self.port, self.sandbox = port, sandbox
        self.equivalent = dict(equivalent_mutants or {})
        self.budgets = budgets or Budgets()
        self.allow_unsandboxed = allow_unsandboxed
        self.deps_cache, self.index_url, self.resolve_deps = deps_cache, index_url, resolve_deps
        self.require_locked = require_locked
        self.deps: depres.ResolvedDeps | None = None

    # -- sandbox wrapper: refuse unisolated results unless the operator opted in
    def _run_tests(self, tree: str, cmd: list[str]) -> SandboxResult:
        r = self.sandbox.run(tree, cmd, deps=self.deps)
        if not r.isolated and not self.allow_unsandboxed:
            raise PermissionError("test run was not isolated; pass allow_unsandboxed=True to accept")
        return r

    def _resolve_deps(self, repo: str) -> tuple[dict, str | None]:
        """Phase (a). Reads manifests from the ORIGINAL repository (never a patched tree, and before the copy
        dereferences symlinks). Returns (run-record entry, HOLD reason or None). Sets self.deps on success."""
        if not self.resolve_deps:
            return {"status": "disabled"}, None
        try:
            plan = depres.plan_dependencies(repo)
            if plan is None:
                return {"status": "none", "note": "no dependency manifest at the repository root"}, None
            if self.require_locked and plan.mode != "locked-hashes":
                raise depres.ManifestError(f"dependencies are {plan.mode}, and this run requires hash-locked "
                                           "dependencies (uv.lock, poetry.lock or requirements with --hash)")
            if self.sandbox.backend != "docker" and not self.allow_unsandboxed:
                raise PermissionError("dependency resolution was not isolated; pass allow_unsandboxed=True to accept")
            self.deps = depres.resolve(plan, self.sandbox, self.deps_cache, self.index_url)
            return self.deps.record(), None
        except depres.ManifestError as e:
            reason = f"dependency manifest not resolvable: {e}"
        except depres.ResolveError as e:
            reason = f"dependency resolution failed: {e}"
        return {"status": "failed", "reason": reason, "index_url": depres.redact_url(self.index_url)}, reason

    def run(self, repo: str, out_dir: str) -> dict:
        os.makedirs(out_dir, exist_ok=True)
        tree = os.path.join(out_dir, "tree")
        if os.path.exists(tree):
            shutil.rmtree(tree)
        shutil.copytree(repo, tree, ignore=shutil.ignore_patterns(".git", "__pycache__", ".venv", "target", "node_modules"))
        self.repo_ref, self.base_commit = _repo_ref(repo)
        inv = scan_path(tree)
        planned, unplanned = plan_items(inv)
        items = [ItemRun(w.id, w.policy.id, w.language, w.directory, list(w.files), findings=list(w.findings))
                 for w in planned]
        works = {w.id: w for w in planned}
        record = {"tool": "aegis-pqc", "kind": "remediation-run", "started_utc": _now(),
                  "model": asdict(self.port.describe()), "sandbox": self.sandbox.backend, "items": items,
                  "scope": self.scope.ref(bool(self.scope_override), self.scope_override),
                  "finding_ids": sorted(f["id"] for f in inv["findings"]), "unplanned": unplanned}
        # Eligibility before anything else: an ineligible item never reaches a model.
        for it in items:
            it.eligibility = elig.check(works[it.id], inv, self.scope, bool(self.scope_override))
            if not it.eligibility["eligible"]:
                it.to("HOLD", it.eligibility["verdict"]); it.verdict = it.eligibility["verdict"]
            elif it.eligibility["scope_overridden"]:
                it.transitions.append({"state": "PLANNED", "attempt": 0,
                                       "note": f"SCOPE OVERRIDE: {self.scope_override}"[:300]})
        live = [it for it in items if it.state != "HOLD"]

        cmd = test_command(tree, self.sandbox.backend)
        # Phase (a): resolve once, from the pristine copy, before any patch exists.
        self.deps = None
        dep_hold = None
        if cmd is None:
            record["dependencies"] = {"status": "skipped", "note": "no tests to run"}
        else:
            record["dependencies"], dep_hold = self._resolve_deps(repo)
        baseline = None if cmd is None or dep_hold else self._run_tests(tree, cmd)
        record["test_command"] = cmd
        record["baseline_tests_pass"] = bool(baseline and baseline.passed)
        if cmd is None or dep_hold or not baseline.passed:
            reason = ("no existing tests found" if cmd is None else dep_hold if dep_hold
                      else "existing tests fail before any change")
            for it in live:
                it.to("HOLD", reason); it.verdict = f"HOLD - {reason}"
        else:
            for it in live:
                self._run_item(tree, works[it.id], it, cmd, inv)

        record["finished_utc"] = _now()
        record["items"] = [asdict(i) for i in items]
        with open(os.path.join(out_dir, "remediation-run.json"), "w") as f:
            json.dump(record, f, indent=2)
        return record

    def _run_item(self, tree: str, w: WorkItem, it: ItemRun, cmd: list[str], inv: dict):
        with tempfile.TemporaryDirectory() as keep:
            pre = os.path.join(keep, "pre")
            shutil.copytree(tree, pre)
            base_tree = tree_sha3(pre)
            now = scan_path(tree)
            guard = (elig.protected_ids(now, w), {f["id"]: f for f in now["findings"]})
            diff = self._patch_phase(tree, w, it, cmd, guard)
            if diff is None:
                return
            # The mutation gate sees only added code: re-scan for classical sign/verify paths the patch left alone.
            left = rescan.uncovered(pre, now, tree, scan_path(tree), w.files)
            if left:
                reason = rescan.hold_reason(left)
                it.findings_left = [asdict(s) for s in left]
                it.to("HOLD", reason); it.verdict = f"HOLD - {reason}"
                return
            muts = mutgen.generate(tree, diff)
            it.mutants = [{"id": m.id, "fingerprint": m.fingerprint, "operator": m.operator, "path": m.path,
                           "line": m.line, "description": m.description} for m in muts]
            if not muts:
                it.to("HOLD", "no mutants derivable from the patch")
                it.verdict = "HOLD - no mutants: the gate cannot judge this patch"
                return
            it.to("MUTANTS_GENERATED", f"{len(muts)} mutants")
            gate = self._test_phase(tree, pre, w, it, cmd, diff, muts)
        if gate is None:
            return
        it.gate = gate
        self._describe(tree, w, it, diff, gate)
        item_inv = _item_inventory(inv, w)
        item_plan = make_plan(item_inv)
        subject = {"repo": self.repo_ref, "work_item": w.id, "policy": w.policy.id,
                   "base": {"git_commit": self.base_commit, "tree_sha3": base_tree},
                   "head": {"tree_sha3": tree_sha3(tree)}}
        eligibility = {"findings": it.eligibility["findings"], "policy": it.eligibility["policy"],
                       "scope": self.scope.ref(it.eligibility["scope_overridden"], self.scope_override)}
        if self.deps is not None:
            subject["dependencies"] = self.deps.subject()
        b = attest.bundle(item_inv, item_plan, gate, inference=it.inference, subject=subject, eligibility=eligibility)
        it.bundle = b
        it.verdict = b["verdict"]
        it.to("ATTESTED" if b["verdict"] == "SHIP" else "HOLD", b["verdict"])
        # Verifiable run record (bundle + everything needed to recompute it), shipped inside the PR.
        record = {"inventory": item_inv, "plan": item_plan, "inference": it.inference,
                  "policy_definition": policy_definition(w.policy, w.language), "scope_document": self.scope.document, "bundle": b}
        if self.deps is not None:
            record["dependencies"] = self.deps.record()
        dst = os.path.join(tree, ".aegis", "attestations", f"{w.id}.json")
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        with open(dst, "w") as fh:
            json.dump(record, fh, indent=2)

    def _describe(self, tree, w, it, diff, gate):
        """PR author: informative only. Failure never changes the verdict."""
        tests_diff = "".join(_new_file_diff(tree, p) for p in gate["new_tests"])
        summary = (f"Mutation gate: {gate['killed']}/{gate['total_mutants'] - len(gate['equivalent_mutants'])} killed, "
                   f"{len(gate['equivalent_mutants'])} marked equivalent. New tests: {', '.join(gate['new_tests'])}.")
        inferred, hold = call_or_hold(self.port.describe_change, PRRequest(w.id, diff + tests_diff, summary))
        if hold:
            it.pr = {"error": hold}
            return
        it.inference.append(inferred.meta.leaf(w.id)); _track(it, inferred.meta)
        it.pr = inferred.value

    def _patch_phase(self, tree: str, w: WorkItem, it: ItemRun, cmd: list[str], guard=(frozenset(), {})) -> str | None:
        feedback = ""
        ex_path, ex_src = w.policy.examples[w.language]
        while it.attempts < self.budgets.patch_attempts:
            it.attempts += 1
            try:
                files = build_context(tree, w)
            except ContextTooLarge as e:
                it.to("HOLD", str(e)); it.verdict = f"HOLD - context too large: {e}"; return None
            it.to("CONTEXT_BUILT", f"{len(files)} files")
            req = PatchRequest(work_item=w.id, task=w.policy.task, policy=w.policy.id, files=files,
                               allowed_paths=w.allowed_paths, allowed_dependencies=ALLOWED_DEPS.get(w.language, ()),
                               feedback=feedback, examples=(CodeFile(ex_path, ex_src),))
            inferred, hold = call_or_hold(self.port.propose_patch, req)
            if hold:
                it.to("HOLD", hold); it.verdict = hold; return None
            it.inference.append(inferred.meta.leaf(w.id)); _track(it, inferred.meta)
            proposal = inferred.value
            it.to("PATCH_PROPOSED")

            with tempfile.TemporaryDirectory() as td:
                scratch = os.path.join(td, "tree")
                shutil.copytree(tree, scratch)
                res = patcher.apply(proposal["diff"], w, proposal, scratch)
                if not res.ok:
                    feedback = res.feedback(); it.to("RETRY", feedback); continue
                lost = elig.lost_findings(scratch, guard[0], guard[1]) if guard[0] else []
                if lost:
                    feedback = ("Your patch changed or removed code outside this work item's findings. Leave these "
                                "lines and their enclosing functions unchanged:\n" + "\n".join(
                                    f"- {f['id']} {f['rule']} at {f['file']}:{f['line']} in {f['symbol']}" for f in lost))
                    it.to("RETRY", f"patch touched {len(lost)} out-of-item finding(s)"); continue
                excluded = [] if it.eligibility and it.eligibility["scope_overridden"] else \
                    [(p, g) for p in res.paths if (g := self.scope.excluded(p))]
                if excluded:
                    feedback = ("Your patch writes paths the pilot scope excludes. Do not create or edit:\n"
                                + "\n".join(f"- {p} (scope pattern {g})" for p, g in excluded))
                    it.to("RETRY", f"patch touched {len(excluded)} scope-excluded path(s)"); continue
                it.to("PATCH_APPLIED", ", ".join(res.paths))
                r = self._run_tests(scratch, cmd)
                if not r.passed:
                    feedback = "Existing tests failed after applying your patch:\n" + _tail(r)
                    it.to("RETRY", "tests failed"); continue
                it.to("TESTS_PASS")
                # Promote the scratch result into the working tree.
                shutil.rmtree(tree); shutil.copytree(scratch, tree)
            it.applied_diff = proposal["diff"]
            it.to("PATCHED")
            return proposal["diff"]
        it.to("HOLD", "patch attempt budget exhausted")
        it.verdict = f"HOLD - budget: {self.budgets.patch_attempts} patch attempts failed"
        return None

    def _check_test_files(self, tree: str, w: WorkItem, files: list) -> list[str]:
        errs = []
        for f in files:
            p, base = f["path"], os.path.basename(f["path"])
            if base in FORBIDDEN_TEST_FILES:
                errs.append(f"{p}: test configuration files may not be added")
            elif not is_test_path(p) or not p.endswith(TEST_EXT.get(w.language, ())):
                errs.append(f"{p}: not a {w.language} test file path")
            elif os.path.exists(os.path.join(tree, p)):
                errs.append(f"{p}: already exists; only new test files may be added")
            hits = [t for t in SOURCE_PEEKING_BY_LANG.get(w.language, SOURCE_PEEKING) if t in f["content"]]
            if hits:
                errs.append(f"{p}: tests must check behaviour, not inspect source ({', '.join(hits)})")
        return errs

    def _test_phase(self, tree, pre, w, it, cmd, diff, muts) -> dict | None:
        feedback = ""
        while it.test_attempts < self.budgets.test_attempts:
            it.test_attempts += 1
            try:
                files = build_context(tree, w)
            except ContextTooLarge as e:
                it.to("HOLD", str(e)); it.verdict = f"HOLD - context too large: {e}"; return None
            req = TestRequest(work_item=w.id, task=w.policy.task, diff=diff, files=files,
                              test_command=" ".join(cmd), feedback=feedback)
            inferred, hold = call_or_hold(self.port.propose_tests, req)
            if hold:
                it.to("HOLD", hold); it.verdict = hold; return None
            it.inference.append(inferred.meta.leaf(w.id)); _track(it, inferred.meta)
            tp = inferred.value
            it.to("TESTS_PROPOSED", ", ".join(f["path"] for f in tp["files"]))
            if not all(tp["covers"].values()):
                feedback = "The tests must cover equivalence, tamper rejection and classical-only rejection."
                it.to("RETRY", feedback); continue
            errs = self._check_test_files(tree, w, tp["files"])
            if errs:
                feedback = "Test files rejected by Aegis:\n" + "\n".join(f"- {e}" for e in errs)
                it.to("RETRY", feedback); continue
            with tempfile.TemporaryDirectory() as td:
                scratch, unpatched = os.path.join(td, "patched"), os.path.join(td, "unpatched")
                shutil.copytree(tree, scratch); shutil.copytree(pre, unpatched)
                for root in (scratch, unpatched):
                    _write_files(root, tp["files"])
                r = self._run_tests(scratch, cmd)
                if not r.passed:
                    feedback = "Your new tests fail on the migrated code:\n" + _tail(r)
                    it.to("RETRY", "new tests fail on migrated code"); continue
                if self._run_tests(unpatched, cmd).passed:
                    feedback = ("Your new tests also pass on the original classical code, so they do not detect "
                                "the migration. They must fail when the PQC component is absent.")
                    it.to("RETRY", "new tests pass on unpatched code"); continue
                it.to("DIFF_TESTS_PASS")
                survivors, equivalent, stillborn = [], [], []
                for m in muts:
                    mt = os.path.join(td, m.id)
                    shutil.copytree(scratch, mt)
                    with open(os.path.join(mt, m.path), "w", encoding="utf-8") as fh:
                        fh.write(m.source)
                    mr = self._run_tests(mt, cmd)
                    if mr.passed:
                        (equivalent if m.fingerprint in self.equivalent else survivors).append(m)
                    elif _build_failed(mr, cmd):
                        stillborn.append(m)
                    shutil.rmtree(mt)
                if stillborn:
                    # A mutant that does not build is "killed" by the compiler, not by a test: counting it
                    # would let the gate pass on nothing. It is a generator defect; no test can fix it.
                    it.survivors = [{"id": m.id, "fingerprint": m.fingerprint, "path": m.path, "line": m.line,
                                     "description": m.description, "stillborn": True} for m in stillborn]
                    it.to("HOLD", f"{len(stillborn)} mutant(s) do not build")
                    it.verdict = (f"HOLD - mutation gate: {len(stillborn)} mutant(s) do not build, so they cannot be "
                                  "judged by tests; needs human review (mutant generator defect)")
                    return None
                it.survivors = [{"id": m.id, "fingerprint": m.fingerprint, "path": m.path, "line": m.line,
                                 "description": m.description} for m in survivors]
                if survivors:
                    feedback = ("These mutants of the migrated code survived your tests (the suite still passed "
                                "with the mutation applied). Add tests that fail for each:\n"
                                + "\n".join(f"- {m.id} [{m.fingerprint}] at {m.path}:{m.line}: {m.description}"
                                            for m in survivors))
                    it.to("RETRY", f"{len(survivors)} of {len(muts)} mutants survived"); continue
                shutil.rmtree(tree); shutil.copytree(scratch, tree)
            judged = len(muts) - len(equivalent)
            it.to("MUTANTS_KILLED", f"{judged}/{judged} killed, {len(equivalent)} marked equivalent")
            ops = {}
            for m in muts:
                ops[m.operator] = ops.get(m.operator, 0) + 1
            return {"work_item": w.id, "total_mutants": len(muts), "killed": judged, "kill_rate": 1.0,
                    "required_kill_rate": 1.0, "passed": True, "operators": ops,
                    "mutants": [m.fingerprint for m in muts],
                    "equivalent_mutants": [{"fingerprint": m.fingerprint, "description": m.description,
                                            "justification": self.equivalent[m.fingerprint]} for m in equivalent],
                    "new_tests": [f["path"] for f in tp["files"]]}
        it.to("HOLD", "test attempt budget exhausted")
        n = len(it.survivors)
        it.verdict = (f"HOLD - mutation gate: {n} surviving mutant(s) after {self.budgets.test_attempts} test attempts; "
                      "needs human review" if n else
                      f"HOLD - budget: {self.budgets.test_attempts} test attempts failed")
        return None


def _track(it: ItemRun, meta) -> None:
    u = it.usage
    u["calls"] += 1
    u["latency_ms"] += meta.latency_ms
    u["input_tokens"] += int(meta.usage.get("input_tokens", meta.usage.get("prompt_tokens", 0)) or 0)
    u["output_tokens"] += int(meta.usage.get("output_tokens", meta.usage.get("completion_tokens", 0)) or 0)


def tree_sha3(root: str) -> str:
    """Content hash of a tree: SHA3-256 over sorted (path, SHA3-256(content)), excluding .aegis/, caches and
    Cargo build output (`target/` next to a Cargo.toml), so a verifier can recompute it from a checkout."""
    h = hashlib.sha3_256()
    for d, dirs, files in os.walk(root):
        build = {"target"} if "Cargo.toml" in files else set()
        dirs[:] = sorted(x for x in dirs if x not in (".aegis", ".git", "__pycache__", ".pytest_cache") and x not in build)
        for f in sorted(files):
            p = os.path.join(d, f)
            rel = os.path.relpath(p, root).replace("\\", "/")
            with open(p, "rb") as fh:
                h.update(rel.encode() + b"\0" + hashlib.sha3_256(fh.read()).digest())
    return h.hexdigest()


def _repo_ref(repo: str) -> tuple[str, str | None]:
    """(repository reference without credentials, HEAD commit or None)."""
    def git(*args):
        try:
            r = subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True, timeout=30, check=False)
            return r.stdout.strip() if r.returncode == 0 else None
        except OSError:
            return None
    top = git("rev-parse", "--show-toplevel")
    if not top or os.path.realpath(top) != os.path.realpath(repo):
        # Not a repository root (or inside someone else's repo): describe the directory only.
        return os.path.basename(os.path.abspath(repo)), None
    remote = git("config", "--get", "remote.origin.url")
    if remote:
        remote = re.sub(r"^(https?://)[^/@]+@", r"\1", remote)  # drop any embedded credentials
    return remote or os.path.basename(os.path.abspath(repo)), git("rev-parse", "HEAD")


def _new_file_diff(tree: str, rel: str) -> str:
    with open(os.path.join(tree, rel), encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    return f"--- /dev/null\n+++ b/{rel}\n@@ -0,0 +1,{len(lines)} @@\n" + "".join(f"+{x}\n" for x in lines)


def _write_files(root: str, files: list):
    for f in files:
        dst = os.path.join(root, f["path"])
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        with open(dst, "w", encoding="utf-8") as fh:
            fh.write(f["content"])


def _item_inventory(inv: dict, w: WorkItem) -> dict:
    findings = [f for f in inv["findings"] if f["file"] in w.files]
    algs = sorted({f["algorithm"] for f in findings})
    return {**inv, "findings": findings, "finding_count": len(findings),
            "by_algorithm": {a: sum(1 for f in findings if f["algorithm"] == a) for a in algs}}


def _now() -> str:
    return datetime.datetime.now(datetime.UTC).isoformat()
