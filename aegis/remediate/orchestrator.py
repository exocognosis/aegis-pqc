"""Remediation orchestrator: one deterministic state machine per work item.

    PLANNED -> CONTEXT_BUILT -> PATCH_PROPOSED -> PATCH_APPLIED [-> DEPENDENCIES_ADDED] -> TESTS_PASS -> PATCHED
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

import contextlib
import copy
import dataclasses
import datetime
import difflib
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass, field

from .. import attest, escalation, levels, providers, runrecord
from ..holds import hold_action
from . import test_outcome
from .. import deps as depres
from .. import rollout_helper
from .. import sandbox_image
from .. import scope as scopes
from .. import mode_equivalence, policy_profile, size_budget, system_gates
from ..inference import PatchRequest, PRRequest, TestRequest
from ..inference.port import CodeFile, call_or_hold_with_leaves, staged_test_api
from ..planner import plan as make_plan
from ..sandbox import SandboxResult, SandboxRunner
from ..scanner import scan_path
from . import eligibility as elig
from . import kex_patch
from . import mutants as mutgen
from . import patch as patcher
from . import projects
from .. import pqc_api
from . import rescan
from . import rule_first
from . import rollout_record
from . import rollout_shape
from . import wire_contract
from .context import ContextTooLarge, build_context
from .treeutil import copy_tree, _copy_ignore, _item_inventory, _repo_ref, tree_files, tree_sha3
from .workitems import ALLOWED_DEPS, WorkItem, allowed_paths, is_test_path, policy_definition, reach_directory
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
    baseline_tolerated: int = 0  # known pre-existing test failures tolerated for this item (bundle 1.4)
    transitions: list = field(default_factory=list)
    inference: list = field(default_factory=list)
    applied_diff: str = ""
    test_attempts: int = 0
    patch_source: str = "model"  # "model", or "rule:<pattern id>" when a deterministic template patch was accepted
    mutants: list = field(default_factory=list)
    survivors: list = field(default_factory=list)
    gate: dict | None = None
    bundle: dict | None = None
    pr: dict | None = None
    rollout: dict | None = None  # signed rollout record (bundle 1.3); see rollout_record.py
    findings: list = field(default_factory=list)
    eligibility: dict | None = None
    dependency_change: dict | None = None
    findings_left: list = field(default_factory=list)
    rollout_helper: str | None = None  # tree-relative path of the installed rollout helper (staged Python items)
    wire_contract: dict | None = None  # side-channel hybrid check (Python); see wire_contract.py
    rollout_shape: dict | None = None  # staged items: helper routing check (Python); see rollout_shape.py
    mode_equivalence: dict | None = None  # Layer 1 signing-mode check; left out of the run record when None
    usage: dict = field(default_factory=lambda: {"calls": 0, "input_tokens": 0, "output_tokens": 0, "latency_ms": 0})
    policy_parameters: dict | None = None  # parameter sets measured in the shipped files (aegis/policy_profile.py)
    agent: dict | None = None  # agent loop only: port.summary(work item); left out of the run record when None

    def to(self, state: str, note: str = ""):
        self.state = state
        self.transitions.append({"state": state, "attempt": self.attempts, "note": note[:300]})


def _hold_fields(verdict: str) -> dict:
    """hold_kind, explanation, action and next_step for a HOLD verdict (the shape escalation entries use)."""
    from ..holds import explain_hold
    e = explain_hold(verdict)
    return {"hold_kind": e["kind"], "explanation": e["explanation"], "action": e["action"],
            "next_step": e["next_step"]}


def with_next_step(verdict: str) -> str:
    """A HOLD verdict fed back for a retry, plus the HOLD action table's next step when the table says retry
    (aegis/holds.py). Other rows' steps (change strategy, stop) are for the operator, not the model."""
    a = hold_action(verdict)
    return f"{verdict}\nNext step: {a['next_step']}" if a["action"] == "retry" and a["next_step"] else verdict


def test_command(tree: str, backend: str) -> list[str] | None:
    """The repository root's own test command. A work item is judged by its own project's (projects.command)."""
    return projects.command(tree, projects.default_target(tree), backend)


@dataclass
class _Env:
    """What judges the work items of one target (projects.Target), prepared from the pristine repository."""
    target: projects.Target
    cmd: list[str] | None = None
    sandbox: SandboxRunner | None = None
    deps: object = None
    known: frozenset = frozenset()
    reason: str | None = None  # environment HOLD for every item of the target
    record: dict = field(default_factory=dict)


# rustup trying to download the toolchain a project pins, which the read-only, offline sandbox does not allow
NO_TOOLCHAIN = re.compile(r"syncing channel updates for|toolchain '[^']+' is not installed")
NO_SPACE = re.compile(r"no space left on device", re.IGNORECASE)


BUILD_FAILED = re.compile(r"\[build failed\]|\[setup failed\]|error: could not compile|^error\[E\d+\]", re.MULTILINE)


def _build_failed(r: SandboxResult, cmd: list[str]) -> bool:
    """True when a compiled-language test run failed before any test ran (Go/Rust build errors)."""
    if not cmd or os.path.basename(cmd[0]) not in ("go", "cargo"):
        return False
    return bool(BUILD_FAILED.search(r.stdout + "\n" + r.stderr))


def size_sites(tree: str, w: WorkItem) -> tuple[str, ...]:
    """Code within the patch's reach that hard-codes a classical size the hybrid artifact will not fit."""
    return tuple(size_budget.assumption_sites(tree, reach_directory(w, tree), w.policy.size_rule,
                                              level=w.policy.security_level))


def _tail(r: SandboxResult, n: int = 4000) -> str:
    text = (r.stdout + "\n" + r.stderr).strip()
    return ("timed out\n" if r.timed_out else "") + text[-n:]


MUTANT_DIFF_BUDGET = 6000  # characters across all survivor diffs in one feedback message
MUTANT_DIFF_LINES = 3      # context lines per hunk


def mutant_diffs(tree: str, survivors: list, budget: int = MUTANT_DIFF_BUDGET) -> str:
    """The exact change each surviving mutant made, as a unified diff against the patched tree, so the model can
    write a test that fails for that change rather than guess from the description. Capped at `budget` characters
    in total; a diff that does not fit is named, not truncated mid-hunk."""
    parts, used, skipped = [], 0, []
    for m in survivors:
        try:
            with open(os.path.join(tree, m.path), encoding="utf-8") as fh:
                before = fh.read().splitlines(keepends=True)
        except OSError:
            skipped.append(m.id); continue
        d = "".join(difflib.unified_diff(before, m.source.splitlines(keepends=True), f"a/{m.path}", f"b/{m.path}",
                                         n=MUTANT_DIFF_LINES))
        block = f"\n--- mutant {m.id} ---\n{d}"
        if not d or used + len(block) > budget:
            skipped.append(m.id); continue
        parts.append(block); used += len(block)
    if not parts and not skipped:
        return ""
    out = "\n\nSurviving mutant diffs (a test must fail when this change is applied):" + "".join(parts)
    if skipped:
        out += "\n(diff omitted for size: " + ", ".join(skipped) + ")"
    return out


def _repo_symlinks(repo: str) -> frozenset[str]:
    """Repo-relative paths of every symlink (file or dir) in the repo, found without following any. copytree
    dereferences them into the run tree, where the agent loop's explorer could no longer tell them from regular
    files; every path that resolves outside the repo goes through one of them. Names the copy skips are skipped."""
    ignore = _copy_ignore(repo)
    out = set()
    for dirpath, dirs, files in os.walk(repo, followlinks=False):
        skip = ignore(dirpath, dirs + files)
        for name in dirs + files:
            full = os.path.join(dirpath, name)
            if name not in skip and os.path.islink(full):
                out.add(os.path.relpath(full, repo).replace(os.sep, "/"))
        dirs[:] = [d for d in dirs if d not in skip and not os.path.islink(os.path.join(dirpath, d))]
    return frozenset(out)


class Orchestrator:
    def __init__(self, port, sandbox: SandboxRunner, budgets: Budgets | None = None,
                 allow_unsandboxed: bool = False, equivalent_mutants: dict[str, str] | None = None,
                 deps_cache: str | None = None, index_url: str = depres.DEFAULT_INDEX, resolve_deps: bool = True,
                 require_locked: bool = False,
                 scope: scopes.Scope | None = None, scope_override: str | None = None,
                 deps_max_resolve_bytes: int = depres.DEFAULT_RESOLVE_MAX_BYTES,
                 deps_cache_max_bytes: int = depres.DEFAULT_CACHE_MAX_BYTES, egress_hosts=(),
                 rule_first: bool = False, rollout: str | None = None, max_baseline_failures: int = 0,
                 ci_feedback: str | None = None, security_level: str = "L3", crypto_provider: str = "pqcrypto",
                 entropy_seeds: tuple = (0,), entropy_unseeded: int = 1, policy: str = policy_profile.DEFAULT,
                 tls=None, git_hosts=(), test_exclude=(), test_skip=()):
        """equivalent_mutants: {mutant fingerprint: human justification}. A surviving mutant listed here is
        recorded as equivalent (with its justification, inside the signed gate result) instead of a survivor.
        scope: pilot allow-list (default: aegis/scope/pilot-v7.json). rollout: "staged" or "cutover" for Python Ed25519, RSA and ECDSA
        signature items (None: from the scope; other policies and languages are always cutover, see Scope.strategy). scope_override: a non-empty reason lets
        out-of-scope items proceed (never failed policy preconditions); it is logged and signed.
        rule_first: try the matching deterministic template patch before the model (aegis/remediate/rule_first.py).
        Off by default here so qualification and recorded answer books keep their call order; `aegis remediate`
        turns it on unless --no-rule-first.
        max_baseline_failures: tolerate up to this many tests that already fail before any change (pytest only, at
        least one test passing). They are then ignored by every later judgment and signed into each bundle (format
        1.4); 0 (default) holds on any baseline failure.
        tls: the TLS step (aegis/remediate/tls_step.py), run after the work items; None leaves TLS findings inventoried
        only. `aegis remediate` sets it.
        git_hosts: hosts whose git dependencies Rust projects may use when Cargo.lock pins them to a full commit (none by
        default; `--allow-git-host`)."""
        self.tls = tls
        if type(max_baseline_failures) is not int or max_baseline_failures < 0:
            raise ValueError("max_baseline_failures must be a non-negative integer")
        self.max_baseline_failures = max_baseline_failures
        # Layer 5 (aegis/system_gates.py): entropy re-runs of the patched suite before a bundle is signed.
        if not entropy_seeds or entropy_unseeded < 1:
            raise ValueError("system gates need at least one seeded and one unseeded entropy run")
        self.entropy_seeds, self.entropy_unseeded = tuple(entropy_seeds), entropy_unseeded
        self.known: frozenset[str] = frozenset()
        if scope_override is not None and not scope_override.strip():
            raise ValueError("a scope override needs a non-empty reason")
        self.scope = scope or scopes.load()
        self.scope_override = (scope_override or "").strip()
        if rollout is not None and rollout not in scopes.ROLLOUTS:
            raise ValueError(f"rollout must be one of {list(scopes.ROLLOUTS)}")
        self.rollout = rollout
        # Compliance profile: signed into the run record and each bundle; cnsa-2.0 fixes the level to L5.
        self.policy = policy_profile.check(policy)
        self.security_level = (levels.check(security_level) if policy == policy_profile.DEFAULT
                               else policy_profile.PROFILES[policy]["security_level"])
        self.crypto_provider = providers.check(crypto_provider)
        self.port, self.sandbox, self._base_sandbox = port, sandbox, sandbox
        self.git_hosts = tuple(git_hosts)
        self.test_exclude, self.test_skip = tuple(test_exclude), tuple(test_skip)
        self.target = projects.Target("Python")  # whose tests judge the current item (_use)
        self.project = ""  # directory of the project whose environment is in use (_use)
        self._envs: list[_Env] = []
        self.equivalent = dict(equivalent_mutants or {})
        self.budgets = budgets or Budgets()
        self.allow_unsandboxed = allow_unsandboxed
        self.deps_cache, self.index_url, self.resolve_deps = deps_cache, index_url, resolve_deps
        self.require_locked = require_locked
        self.deps_max_resolve_bytes, self.deps_cache_max_bytes = deps_max_resolve_bytes, deps_cache_max_bytes
        self.egress_hosts = tuple(egress_hosts)
        self.rule_first = rule_first
        # A failing CI run of an earlier pull request for this repository (aegis fleet, roadmap 1.4): the first patch
        # attempt of every item sees it, so the model fixes what CI reported instead of re-proposing the same patch.
        self.ci_feedback = ci_feedback
        self.deps: depres.ResolvedDeps | depres.CargoVendor | depres.GoModules | None = None
        self._cargo_vendors: dict = {}  # Cargo.lock sha3 -> CargoVendor
        self._go_caches: dict = {}  # (go.mod sha3, go.sum sha3) -> GoModules
        # Opt-in forge escalation (off unless an operator sets both): a ForgeClient and its OWNER/REPO.
        self.escalation_forge = None
        self.escalation_repo: str | None = None
        self.last_escalation: dict | None = None

    def _strategy(self, w: WorkItem) -> str:
        """"staged" or "cutover" for one work item: only Python signature items (Ed25519, RSA, ECDSA) can be staged."""
        return self.scope.strategy(w.policy.id, w.language, self.rollout)

    @staticmethod
    def _judge(result: SandboxResult, known: frozenset[str], unparsable: bool = False) -> bool:
        """The one pass/fail decision for a test run. Without known failures it is exactly `result.passed`. With
        them, a pytest run that exits 1 also passes when its JUnit report (test_outcome.structured) lists failures,
        all of them known. When that report cannot be trusted the answer is `unparsable`: False (not acceptable) for
        the patched tree and the new tests; True (the suite "passed", so the mutant survived) for mutants."""
        if result.passed or not known or result.timed_out or result.returncode != 1:
            return result.passed
        s = test_outcome.structured(result)
        if s is None or not s.failing:
            return unparsable
        return s.failing <= known

    def _detects(self, result: SandboxResult, known: frozenset[str], new_paths) -> bool:
        """Whether the new tests detect the missing migration on the unpatched tree. Without known failures, any
        failing run detects (as before). With them, the JUnit report must show a failure outside the known set from
        a new test file; an unparsable report detects nothing."""
        if not known:
            return not self._judge(result, known)
        s = test_outcome.structured(result) if result.returncode == 1 and not result.timed_out else None
        if s is None:
            return False
        paths = [os.path.normpath(p).replace(os.sep, "/") for p in new_paths]
        return any(i == p or i.startswith(p + "::") for i in s.failing - known for p in paths)

    def _accept_baseline(self, baseline: SandboxResult, outcome: test_outcome.TestOutcome,
                         is_pytest: bool) -> tuple[frozenset[str], str]:
        """(known failures to tolerate, HOLD reason when none can be). Called only for a failing baseline. The
        decision reads the JUnit report; stdout (`outcome`) only words the default reason."""
        reason = f"existing tests fail before any change ({outcome.summary()})"
        cap = self.max_baseline_failures
        if cap == 0 or not is_pytest or baseline.timed_out or baseline.returncode not in (0, 1):
            return frozenset(), reason
        s = test_outcome.structured(baseline)
        if s is None or not s.failing:
            return frozenset(), reason
        if s.passed < 1:
            return frozenset(), "existing tests fail before any change (no test passed)"
        if len(s.failing) > cap:
            return frozenset(), (f"existing tests fail before any change ({len(s.failing)} failing, more than "
                                 f"--max-baseline-failures {cap})")
        return s.failing, ""

    # -- sandbox wrapper: refuse unisolated results unless the operator opted in
    def _run_tests(self, tree: str, cmd: list[str]) -> SandboxResult:
        """pytest runs also write a JUnit XML report to a per-run random file at the tree root, read and removed
        right after the run (test_outcome.PytestRun.junit)."""
        junit = (f"{test_outcome.JUNIT_PREFIX}{secrets.token_hex(8)}.xml"
                 if "pytest" in cmd and self.max_baseline_failures > 0 else None)  # cap 0: nothing reads it
        try:
            r = self.sandbox.run(tree, cmd + test_outcome.junit_args(junit) if junit else cmd, deps=self._deps_for(tree),
                                 **({"workdir": self.project} if self.project else {}))
        finally:
            xml = test_outcome.take_junit(tree, junit) if junit else None
        if not r.isolated and not self.allow_unsandboxed:
            raise PermissionError("test run was not isolated; pass allow_unsandboxed=True to accept")
        return test_outcome.with_junit(r, xml) if junit else r

    def _check_python(self, repo: str) -> None:
        """A project whose declared Python range excludes the sandbox interpreter can never pass its own tests here:
        say so, instead of letting pip fail later on hashes or a source build. Unknown either way: pip decides."""
        spec = depres.requires_python(repo)
        if not spec:
            return
        try:
            with tempfile.TemporaryDirectory() as d:
                r = self.sandbox.run(d, ["python", "-c", "import platform; print(platform.python_version())"])
            version = r.stdout.strip().splitlines()[-1] if r.passed and r.stdout.strip() else ""
        except Exception:  # the probe is advisory: a sandbox that cannot answer leaves the decision to pip
            return
        if version and depres.python_satisfies(spec, version) is False:
            raise depres.ManifestError(f"the project requires Python {spec} and the sandbox has Python {version}; "
                                       "use a sandbox image whose Python matches: `aegis setup <repo>` builds it "
                                       "(or set AEGIS_SANDBOX_IMAGE)")

    def _deps_for(self, tree: str):
        """The dependency set for a tree. Rust: the vendor set built from that tree's Cargo.lock (a patch that added
        crates has its own), else the pristine one."""
        if isinstance(self.deps, depres.CargoVendor):
            key = self._key(depres.cargo_lock_sha3(os.path.join(tree, self.project)))
            if key not in self._cargo_vendors:
                # A lockfile no vendor set was built from (the patch edited Cargo.lock itself): vendor it now. Only the
                # tree's Cargo.toml files and lockfile are staged, never its code. The manifests may be patch-edited, but
                # the patch applier admits only allowlisted crates.io names at plain versions in Cargo.toml and a
                # Cargo.lock change only next to one, and `--locked` refuses a lockfile the manifests don't produce, so
                # what gets fetched stays the allowlist plus its crates.io dependency closure.
                try:
                    self._cargo_vendors[key] = self._vendor(tree)
                except (depres.ManifestError, depres.ResolveError):
                    self._cargo_vendors[key] = self.deps  # the offline test run then fails and says which crate
            return self._cargo_vendors[key]
        if isinstance(self.deps, depres.GoModules):
            key = self._key(depres.go_manifest_key(os.path.join(tree, self.project)))
            if key not in self._go_caches:
                # A go.mod/go.sum no cache was built from (the patch edited them): fill it now. Only those two files
                # are staged, never the tree's code. The patch applier admits only allowlisted modules at plain
                # versions in go.mod; local-path replaces, go.work and vendor/ are refused again here.
                try:
                    self._go_caches[key] = self._go_cache(tree)
                except (depres.ManifestError, depres.ResolveError):
                    self._go_caches[key] = self.deps  # the offline test run then fails and says which module
            return self._go_caches[key]
        return self.deps

    def _key(self, manifests):
        """A dependency set belongs to its project: two projects without a lockfile must not share one."""
        return (self.project, manifests) if self.project else manifests

    def _vendor(self, root: str) -> depres.CargoVendor:
        return depres.vendor_cargo(root, self.sandbox, self.egress_hosts, project=self.project, git_hosts=self.git_hosts)

    def _go_cache(self, root: str) -> depres.GoModules:
        return depres.fill_go_modcache(root, self.sandbox, self.egress_hosts, project=self.project)

    def _release_deps(self):
        for v in {id(v): v for v in [self.deps, *(e.deps for e in self._envs), *self._cargo_vendors.values(),
                                     *self._go_caches.values()]
                  if v is not None}.values():
            v.release()  # Python: the cache entry may be evicted again; Rust/Go: the per-run vendor/cache dir is removed
        self._cargo_vendors = {}
        self._go_caches = {}
        self._envs = []

    def _resolve_deps(self, repo: str, target: projects.Target | None = None) -> tuple[dict, str | None]:
        """Phase (a). Reads manifests from the ORIGINAL repository (never a patched tree, and before the copy
        dereferences symlinks). Returns (run-record entry, HOLD reason or None). Sets self.deps on success.
        target: whose dependencies (default: the repository root's own project)."""
        self.deps = None
        if not self.resolve_deps:
            return {"status": "disabled"}, None
        lang = target.language if target else "Go" if depres.has_go_manifest(repo) else \
            "Rust" if depres.has_cargo_manifest(repo) else "Python"
        if lang == "Go":
            try:
                if self.sandbox.backend != "docker" and not self.allow_unsandboxed:
                    raise PermissionError("dependency resolution was not isolated; pass allow_unsandboxed=True to accept")
                self.deps = self._go_cache(repo)
                # Keyed by the manifests it was built from, so the baseline run uses exactly this cache.
                self._go_caches[self._key(depres.go_manifest_key(os.path.join(repo, self.project)))] = self.deps
                return self.deps.record(), None
            except depres.ManifestError as e:
                reason = f"dependency manifest not resolvable: {e}"
            except depres.ResolveError as e:
                reason = f"dependency resolution failed: {e}"
            except PermissionError as e:
                reason = str(e)
            return {"status": "failed", "ecosystem": "go", "reason": reason}, reason
        if lang == "Rust":
            try:
                if self.sandbox.backend != "docker" and not self.allow_unsandboxed:
                    raise PermissionError("dependency resolution was not isolated; pass allow_unsandboxed=True to accept")
                self.deps = self._vendor(repo)
                # Keyed by the lockfile it was built from, and by the repository's own (None when the lockfile was
                # generated in phase (a)), so the baseline run uses exactly this set.
                for sha3 in (self.deps.lock_sha3, depres.cargo_lock_sha3(os.path.join(repo, self.project))):
                    self._cargo_vendors[self._key(sha3)] = self.deps
                return self.deps.record(), None
            except depres.ManifestError as e:
                reason = f"dependency manifest not resolvable: {e}"
            except depres.ResolveError as e:
                reason = f"dependency resolution failed: {e}"
            except PermissionError as e:
                reason = str(e)
            return {"status": "failed", "ecosystem": "cargo", "reason": reason}, reason
        try:
            plan = depres.plan_dependencies(repo)
            if plan is None:
                return {"status": "none", "note": "no dependency manifest at the repository root"}, None
            self._check_python(repo)
            if self.require_locked and plan.mode != "locked-hashes":
                raise depres.ManifestError(f"dependencies are {plan.mode}, and this run requires hash-locked "
                                           "dependencies (uv.lock, poetry.lock or requirements with --hash)")
            if self.sandbox.backend != "docker" and not self.allow_unsandboxed:
                raise PermissionError("dependency resolution was not isolated; pass allow_unsandboxed=True to accept")
            self.deps = depres.resolve(plan, self.sandbox, self.deps_cache, self.index_url,
                                       max_bytes=self.deps_max_resolve_bytes, cache_max_bytes=self.deps_cache_max_bytes,
                                       extra_hosts=self.egress_hosts)
            return self.deps.record(), None
        except depres.ManifestError as e:
            reason = f"dependency manifest not resolvable: {e}"
        except depres.ResolveError as e:
            reason = f"dependency resolution failed: {e}"
        return {"status": "failed", "reason": reason, "index_url": depres.redact_url(self.index_url)}, reason

    def run(self, repo: str, out_dir: str, only=None, held: dict | None = None) -> dict:
        """only: work item ids to run (None = all). Other items are listed as not requested and never reach the
        port (used by `aegis mcp`, where an external agent submits one work item at a time).
        held: {work item id: HOLD verdict} a preflight of this repository just gave; those items keep it, and when that
        leaves nothing to run, dependency resolution and the baseline tests are not repeated."""
        # Agent loop only (a port with bind_tree): the repo's symlinks, refused and hidden by its explorer.
        self._denied = _repo_symlinks(repo) if getattr(self.port, "bind_tree", None) is not None else frozenset()
        recorder = self._record_transcript()
        tree, inv, items, works, record, live, envs = self._prepare(repo, out_dir, only, held)
        for it in live:
            env = envs[it.id]
            if env.reason:
                it.to("HOLD", env.reason); it.verdict = f"HOLD - {env.reason}"
                continue
            self._use(env)
            it.baseline_tolerated = len(self.known)
            self._run_item(tree, works[it.id], it, env.cmd, inv)

        self._release_deps()
        record["finished_utc"] = _now()
        record["items"] = [_item_record(i) for i in items]
        if self.tls is not None and (rows := self.tls.run(repo, out_dir)):
            record["tls"], record["finished_utc"] = rows, _now()
        if any(i.rollout and i.rollout.get("strategy") == "staged" and i.verdict == "SHIP" for i in items):
            print(rollout_record.NOTICE)
        record["agent_transcript"] = _save_transcript(recorder, out_dir)
        # Signed under its own domain (AEGIS-RUN-v1): HOLDs are now evidenced, not just SHIPs.
        record = runrecord.sign(record)
        with open(os.path.join(out_dir, "remediation-run.json"), "w") as f:
            json.dump(record, f, indent=2)
        self.last_escalation = escalation.escalate(out_dir, record, self.repo_ref, self.escalation_forge,
                                                   self.escalation_repo)
        # ADR 0001 Phase 3: the SHIPped change as a Core-verifiable candidate (<out_dir>/candidate). Not part of the
        # signed record; `aegis-core candidate <out_dir>/candidate --base <repo>` is the acceptance check.
        self.last_candidate = _export_candidate(repo, tree, items, out_dir, self.base_commit)
        return record

    def _prepare(self, repo: str, out_dir: str, only, held: dict | None = None):
        """Everything a run does before any work item reaches the port: copy, scan, plan, eligibility, dependency
        resolution (phase a) and the baseline tests. Shared by run() and preflight(), so the two never disagree.
        Returns (tree, inventory, items, works, record, live items, {item id: _Env} of the live items)."""
        os.makedirs(out_dir, exist_ok=True)
        tree = os.path.join(out_dir, "tree")
        if os.path.exists(tree):
            shutil.rmtree(tree)
        dead: list = []  # links whose target is missing, usually into a submodule that is not checked out
        shutil.copytree(repo, tree, ignore=_copy_ignore(repo, dangling=True, seen=dead))
        # The repository's own files, listed before any test runs: subject tree hashes cover only these plus what
        # SHIPped items changed, never files the test suite writes while Aegis runs it (logs, transcripts).
        self.source_files = tree_files(tree)
        self.repo_ref, self.base_commit = _repo_ref(repo)
        inv = scan_path(tree, policy=self.policy)
        planned, unplanned = plan_items(inv, self.security_level, self.crypto_provider)
        items = [ItemRun(w.id, w.policy.id, w.language, w.directory, list(w.files), findings=list(w.findings))
                 for w in planned]
        works = {w.id: w for w in planned}
        record = {"tool": "aegis-pqc", "kind": "remediation-run", "policy_profile": self.policy, "started_utc": _now(),
                  "model": asdict(self.port.describe()) if self.port is not None else None, "sandbox": self.sandbox.backend, "items": items,
                  "scope": self.scope.ref(bool(self.scope_override), self.scope_override),
                  "finding_ids": sorted(f["id"] for f in inv["findings"]), "unplanned": unplanned,
                  **({"skipped_links": sorted(dead)} if dead else {})}
        # Eligibility before anything else: an ineligible item never reaches a model.
        for it in items:
            it.eligibility = elig.check(works[it.id], inv, self.scope, bool(self.scope_override),
                                       self._strategy(works[it.id]))
            if not it.eligibility["eligible"]:
                it.to("HOLD", it.eligibility["verdict"]); it.verdict = it.eligibility["verdict"]
                continue
            # Roadmap 3.3, on the pristine copy and before any model call (preflight included): a declared limit
            # in the item's directory the hybrid artifact cannot fit. Read before the patch, so a patch that only
            # widens a schema file cannot pass it: the deployed schema or protocol is not migrated by that edit.
            pol = works[it.id].policy
            over = size_budget.check(tree, works[it.id].directory, pol.size_rule, level=pol.security_level)
            if over:
                it.verdict = "HOLD - " + size_budget.hold_reason(over, level=pol.security_level)
                it.to("HOLD", f"size budget: {len(over)} limit(s)")
                continue
            # Layer 1 (aegis/mode_equivalence.py), also pristine and pre-model: a key-agreement item whose files use
            # static-static DH, multi-DH authentication or a static Noise pattern is not a drop-in ML-KEM swap.
            if mode_equivalence.is_kex_item(works[it.id].policy.rule,
                                           [f for f in inv["findings"] if f["id"] in set(it.findings)]):
                kex, _adv = mode_equivalence.key_exchange_check(tree, files=list(works[it.id].files))
                if kex:
                    it.verdict = "HOLD - " + mode_equivalence.kex_hold_reason(kex)
                    it.to("HOLD", f"key exchange shape: {len(kex)} pattern(s)")
                    continue
            if it.eligibility["scope_overridden"]:
                it.transitions.append({"state": "PLANNED", "attempt": 0,
                                       "note": f"SCOPE OVERRIDE: {self.scope_override}"[:300]})
        if only is not None:
            wanted = set(only)
            for it in items:
                if it.id not in wanted and it.state != "HOLD":
                    it.verdict = "NOT REQUESTED"
        for it in items:
            if held and it.id in held and it.state != "HOLD" and it.verdict != "NOT REQUESTED":
                it.verdict = held[it.id]
                it.to("HOLD", held[it.id])
        live = [it for it in items if it.state != "HOLD" and it.verdict != "NOT REQUESTED"]

        if held is not None and not live:
            cmd = test_command(tree, self.sandbox.backend)
            self.deps, self.known = None, frozenset()
            record.update(dependencies={"status": "skipped", "note": "no work item is ready"}, test_command=cmd,
                          baseline_tests_pass=False, baseline={"status": "not run", "note": "no work item is ready"})
            return tree, inv, items, works, record, live, {}
        # One environment per project that owns a live item, each prepared before any patch exists: an item is never
        # judged by tests that do not cover it.
        owner = {it.id: projects.target_of(tree, it.language, it.directory) for it in live}
        root = projects.default_target(tree)
        order = sorted(set(owner.values()), key=lambda t: (t != root, -list(owner.values()).count(t), t.language,
                                                           t.project, t.problem)) or [root]
        self._envs = [self._environment(repo, tree, t, [works[i] for i, o in owner.items() if o == t]) for t in order]
        record.update(self._envs[0].record)
        if len(self._envs) > 1:
            record["projects"] = [{"language": e.target.language, "project": e.target.project,
                                   "items": sorted(i for i, o in owner.items() if o == e.target), **e.record}
                                  for e in self._envs]
        by_target = {e.target: e for e in self._envs}
        self._use(self._envs[0])
        return tree, inv, items, works, record, live, {i: by_target[o] for i, o in owner.items()}

    def _use(self, env: _Env):
        """Make env's sandbox, dependencies, project and tolerated failures the current ones."""
        self.sandbox, self.deps, self.known, self.project = env.sandbox, env.deps, env.known, env.target.project
        self.target = env.target

    def _sandbox_for(self, repo: str, target: projects.Target) -> SandboxRunner:
        """The run's sandbox, with the image the target needs unless an operator chose one."""
        sb = self._base_sandbox
        default = sandbox_image.default_image()
        if sb.backend != "docker" or os.environ.get("AEGIS_SANDBOX_IMAGE") or \
                sb.image not in (default, sandbox_image.image_for(repo)) or \
                (sb.image == default and target.language not in projects.COMPILED):
            return sb
        image = sandbox_image.image_for_project(repo, target.language, target.project)
        if image is None or image == sb.image:
            return sb
        own = copy.copy(sb)
        own.image = image
        return own

    def _environment(self, repo: str, tree: str, target: projects.Target, works: list) -> _Env:
        """Dependency resolution (phase a) and the baseline tests for one target."""
        packages = [projects.cargo_package(tree, w.directory) for w in works] if target.language == "Rust" else ()
        judged = target
        if target.language == "Rust" and (own := projects.left_out(tree, packages, self.test_exclude)):
            judged = dataclasses.replace(target, problem=f"--test-exclude names {', '.join(own)}, which this work item changes")
        if target.language == "Go" and (own := projects.skipped_in(tree, [w.directory for w in works], self.test_skip)):
            judged = dataclasses.replace(target, problem=f"--test-skip names {', '.join(own)}, a test of the work item's own package")
        if target.language == "Rust" and (own := projects.rust_skipped_in(tree, packages, self.test_skip)):
            judged = dataclasses.replace(target, problem=f"--test-skip names {', '.join(own)}, a test of the work item's own crate")
        env = _Env(target, projects.command(tree, judged, self._base_sandbox.backend, packages, self.test_exclude, self.test_skip),
                   self._sandbox_for(repo, target))
        self._use(env)
        cmd, rec = env.cmd, env.record
        if cmd is None:
            rec["dependencies"] = {"status": "skipped", "note": "no tests to run"}
            env.reason = "no existing tests found" + (f": {judged.problem}" if judged.problem else "")
        else:
            rec["dependencies"], env.reason = self._resolve_deps(repo, target)
            env.deps = self.deps
        baseline = None if env.reason else self._run_tests(tree, cmd)
        rec["test_command"] = cmd
        if target.project:
            rec["test_directory"] = target.project
        rec["baseline_tests_pass"] = bool(baseline and baseline.passed)
        if baseline is not None:
            outcome = test_outcome.parse(baseline, "pytest" in cmd)
            rec["baseline"] = test_outcome.baseline_record(outcome, baseline)
            if not baseline.passed:
                env.known, env.reason = self._accept_baseline(baseline, outcome, "pytest" in cmd)
            rec["baseline"]["known_failures_tolerated"] = bool(env.known)
        if env.reason and cmd is not None:
            if baseline is not None and NO_SPACE.search(baseline.stdout + baseline.stderr):
                env.reason += ("; the sandbox ran out of temporary space: raise it with --sandbox-tmp, and "
                               "--sandbox-memory to match (the space counts as memory)")
            elif baseline is not None and target.language == "Rust" and NO_TOOLCHAIN.search(baseline.stderr):
                tc = sandbox_image.pinned_toolchain(repo, target.project)
                env.reason += (f"; the sandbox image does not have the Rust toolchain the project pins ({tc or 'unknown'})"
                               + (f": build it with `aegis sandbox build --rust --toolchain {tc}`" if tc else ""))
            elif baseline is not None and baseline.timed_out and not outcome.failing:
                env.reason += "; allow more time with --sandbox-timeout"
            absent = projects.missing_submodules(repo)
            if absent:
                env.reason += (f"; git submodules not checked out: {', '.join(absent[:5])}"
                               + (f" and {len(absent) - 5} more" if len(absent) > 5 else "")
                               + " (`git submodule update --init`)")
        return env

    def preflight(self, repo: str, out_dir: str) -> dict:
        """What run() checks before any model call, and nothing after: the bundle signer, eligibility, dependency
        resolution (with the sandbox Python check) and the baseline tests. Spends no tokens and never calls the port;
        dependency resolution may still take minutes (it reaches the package index). Writes <out_dir>/preflight.json,
        an unsigned report of kind "preflight" that can never be read as a remediation run; the dependency cache it
        fills is reused by the run that follows."""
        from ..signing import signer_ready
        self._denied = frozenset()
        tree, inv, items, works, record, live, envs = self._prepare(repo, out_dir, None)
        self._release_deps()
        hint = signer_ready(policy_profile.PROFILES[self.policy]["signer"])
        signer_hold = f"HOLD - signer unavailable: {hint}" if hint else None
        rows = []
        for it in items:
            if it.state == "HOLD":
                verdict = it.verdict
            elif it.id in envs and envs[it.id].reason:
                verdict = f"HOLD - {envs[it.id].reason}"
            else:
                verdict = signer_hold or "READY"
            row = {"id": it.id, "policy": it.policy, "language": it.language, "directory": it.directory,
                   "files": it.files, "verdict": verdict}
            if verdict != "READY":
                row.update(_hold_fields(verdict))
            rows.append(row)
        report = {"tool": "aegis-pqc", "kind": "preflight", "checked_utc": _now(), "repo": self.repo_ref,
                  "base_commit": self.base_commit, "sandbox": self.sandbox.backend,
                  "signer": {"ready": not hint, **({"hint": hint} if hint else {})},
                  "dependencies": record["dependencies"], "test_command": record["test_command"],
                  "baseline_tests_pass": record["baseline_tests_pass"], "items": rows,
                  "ready": [r["id"] for r in rows if r["verdict"] == "READY"],
                  "note": "No model was called. READY means the environment checks passed; the gate still decides."}
        report.update({k: record[k] for k in ("baseline", "test_directory", "projects", "skipped_links") if k in record})
        if self.tls is not None and (planned := self.tls.plan(repo)):
            report["tls"] = planned
        shutil.rmtree(tree, ignore_errors=True)
        with open(os.path.join(out_dir, "preflight.json"), "w") as f:
            json.dump(report, f, indent=2)
        return report

    def _record_transcript(self):
        """Wrap the agent loop's adapter so this run's turns are saved for replay; None when no agent loop runs
        here (single-shot ports, or an external agent driving `aegis mcp`)."""
        from ..inference.adapters.recorded_agent import TranscriptRecorder
        inner = getattr(self.port, "adapter", None)
        if getattr(self.port, "bind_tree", None) is None or not hasattr(inner, "converse"):
            return None
        if isinstance(inner, TranscriptRecorder):  # left over from an earlier run on this orchestrator
            inner = inner._inner
        self.port.adapter = TranscriptRecorder(inner)
        return self.port.adapter

    def _run_item(self, tree: str, w: WorkItem, it: ItemRun, cmd: list[str], inv: dict):
        """Run one item against the shared tree. On any HOLD the tree is restored to the pristine copy taken before
        the item started (helper install and promoted patch included), so `out/tree` only ever holds SHIPped changes
        and every later item starts from them."""
        with tempfile.TemporaryDirectory() as keep:
            pre = os.path.join(keep, "pre")
            copy_tree(tree, pre)
            try:
                self._run_item_in(tree, pre, w, it, cmd, inv)
            finally:
                if it.state == "HOLD":
                    shutil.rmtree(tree, ignore_errors=True); copy_tree(pre, tree)
            if it.state != "HOLD" and it.bundle:
                self.source_files |= _item_changed(it)

    def _run_item_in(self, tree: str, pre: str, w: WorkItem, it: ItemRun, cmd: list[str], inv: dict):
        base_tree = tree_sha3(pre, self.source_files)
        now = scan_path(tree)
        guard = (elig.protected_ids(now, w), {f["id"]: f for f in now["findings"]})
        if self._strategy(w) == "staged":
            it.rollout_helper = rollout_helper.install(tree, _helper_dir(now, w))
        bind = getattr(self.port, "bind_tree", None)
        if bind is not None:
            # agent loop: read-only exploration of the run tree, minus the repo's symlinks
            bind(tree, ALLOWED_DEPS.get(w.language, ()), denied=getattr(self, "_denied", frozenset()))
        try:
            self._gated_item(tree, pre, w, it, cmd, inv, base_tree, now, guard)
        finally:
            summary = getattr(self.port, "summary", None)
            if summary is not None:
                it.agent = summary(w.id)

    def _patch_and_late_checks(self, tree: str, pre: str, w: WorkItem, it: ItemRun, cmd: list[str], guard,
                               now: dict) -> str | None:
        """Patch phase, then the late checks (re-scan, side channel, rollout shape). Single-shot ports: the first
        late-check failure HOLDs. A port with `retries_late_checks` (the agent loop) gets the failure back as
        feedback while patch attempts remain: the tree is first restored to its state before the patch phase
        (helper installed, no patch), and the next patch goes through every gate again. Each retry consumes at
        least one patch attempt (_patch_phase always makes one when attempts remain)."""
        retry = bool(getattr(self.port, "retries_late_checks", False))
        with (tempfile.TemporaryDirectory() if retry else contextlib.nullcontext()) as keep:
            post_helper = None
            if retry:
                post_helper = os.path.join(keep, "post_helper")
                copy_tree(tree, post_helper)
            feedback = ("The previous pull request for this change failed CI. Fix what the log reports; every "
                        "gate still applies.\n" + self.ci_feedback) if self.ci_feedback else ""
            while True:
                # The first call keeps today's signature (tests substitute _patch_phase with the old one).
                diff = (self._patch_phase(tree, w, it, cmd, guard, feedback=feedback) if feedback
                        else self._patch_phase(tree, w, it, cmd, guard))
                if diff is None or self._helper_modified(tree, it):
                    return None
                late = self._late_check(pre, tree, w, it, now)
                if late is None:
                    return diff
                note, verdict = late
                if retry and it.attempts < self.budgets.patch_attempts:
                    it.to("RETRY", verdict)
                    try:
                        shutil.rmtree(tree); copy_tree(post_helper, tree)
                    except Exception as e:  # _run_item restores the pre-item tree on HOLD; never a partial tree
                        it.to("HOLD", f"tree restore between retries failed: {type(e).__name__}")
                        it.verdict = "HOLD - internal: tree restore between late-check retries failed"
                        return None
                    it.applied_diff, it.patch_source, it.dependency_change = "", "model", None
                    feedback = with_next_step(verdict)
                    continue
                it.to("HOLD", note); it.verdict = verdict
                return None

    def _gated_item(self, tree: str, pre: str, w: WorkItem, it: ItemRun, cmd: list[str], inv: dict, base_tree: str,
                    now: dict, guard):
        diff = self._patch_and_late_checks(tree, pre, w, it, cmd, guard, now)
        if diff is None:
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
        if gate is None or self._helper_modified(tree, it):
            return
        it.gate = gate
        it.rollout = rollout_record.record(self._strategy(w), it.rollout_helper, w.policy.id)
        # Layer 5 before the PR text: a failed system gate HOLDs, so no description is requested for it.
        sg, sg_evidence = self._system_gates(tree, pre, w, it, cmd)
        if not system_gates.failed_names(sg):
            self._describe(tree, w, it, diff, gate)
        item_inv = _item_inventory(inv, w)
        item_plan = make_plan(item_inv)
        subject = {"repo": self.repo_ref, "work_item": w.id, "policy": w.policy.id,
                   "base": {"git_commit": self.base_commit, "tree_sha3": base_tree},
                   "head": {"tree_sha3": tree_sha3(tree, self.source_files | _item_changed(it))}}
        eligibility = {"findings": it.eligibility["findings"], "policy": it.eligibility["policy"],
                       "scope": self.scope.ref(it.eligibility["scope_overridden"], self.scope_override)}
        # Rust: bind the vendor set the shipped tree's tests and mutants ran against (its own when the patch added crates).
        used = self._deps_for(tree)
        if used is not None:
            subject["dependencies"] = used.subject()
        b = attest.bundle(item_inv, item_plan, gate, inference=it.inference, subject=subject, eligibility=eligibility,
                          rollout=it.rollout, baseline_failures=attest.baseline_failures(self.known), system_gates=sg,
                          policy=self.policy, policy_parameters=self._policy_parameters(tree, w, it))
        it.policy_parameters = b.get("policy_parameters")
        it.bundle = b
        it.verdict = b["verdict"]
        it.to("ATTESTED" if b["verdict"] == "SHIP" else "HOLD", b["verdict"])
        # Verifiable run record (bundle + everything needed to recompute it), shipped inside the PR.
        record = {"inventory": item_inv, "plan": item_plan, "inference": it.inference,
                  "policy_definition": policy_definition(w.policy, w.language, self._strategy(w)), "scope_document": self.scope.document, "bundle": b,
                  "system_gates_evidence": sg_evidence}
        if used is not None:
            record["dependencies"] = used.record()
        if it.dependency_change is not None:
            record["dependency_change"] = it.dependency_change
        dst = os.path.join(tree, ".aegis", "attestations", f"{w.id}.json")
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        with open(dst, "w") as fh:
            json.dump(record, fh, indent=2)

    def _policy_parameters(self, tree: str, w: WorkItem, it: ItemRun) -> dict:
        """Parameter sets measured in the item's shipped files. The rollout helper is left out: it is installed byte
        for byte at every level, imports no crypto library, and only names ML-DSA-65 in messages."""
        return policy_profile.output_record(tree, (set(w.files) | _item_changed(it)) - {it.rollout_helper}, self.policy)

    def _helper_modified(self, tree: str, it: ItemRun) -> bool:
        """HOLD when the installed rollout helper no longer matches the shipped source (staged items only)."""
        if it.rollout_helper is None or rollout_helper.intact(tree, it.rollout_helper):
            return False
        it.to("HOLD", "rollout shape: helper file modified")
        it.verdict = "HOLD - rollout shape: helper file modified"
        return True

    def _rollout_info(self, tree: str, w: WorkItem, it: ItemRun) -> dict | None:
        """What the model is told about the installed helper; None for cutover items."""
        if it.rollout_helper is None:
            return None
        return {"strategy": "staged", "helper_path": it.rollout_helper, "import_line": _import_line(tree, it.rollout_helper)}

    def _system_gates(self, tree: str, pre: str, w: WorkItem, it: ItemRun, cmd: list[str]) -> tuple[dict, dict]:
        """Layer 5 gates on the patched tree, after the mutation gate passed: (signed system_gates, run-record
        evidence). Transport caps come from the pristine copy, so a patch cannot loosen them. Python only; other
        languages are recorded not_applicable with the reason. Scans the planned files and every file the patch wrote
        (a new module can carry the keyed signature); test files are left out."""
        if w.language != "Python":
            why = f"not implemented for {w.language} (Layer 2 and the entropy runner read Python only)"
            na = {"status": "not_applicable", "reason": why}
            return system_gates.build(dict(na), dict(na), dict(na)), {}
        files = sorted(set(w.files) | _item_changed(it))
        taint, evidence = system_gates.taint_gate(tree, files)
        try:
            transport = system_gates.transport_gate(tree, files, system_gates.load_caps(pre))
        except (ValueError, OSError) as e:  # a malformed caps file fails closed: the gate cannot be judged
            transport = {"status": "failed", "caps": {"invalid": 1}, "caps_sha3": system_gates.system_gates_sha3(
                {"invalid": 1}), "objects": [{"sink": f"caps file: {type(e).__name__}", "needed": 1, "cap": 0}],
                "objects_checked": 1, "violations": 1}
        runs = []
        for meta, argv in system_gates.entropy_commands(cmd, self.entropy_seeds, self.entropy_unseeded):
            r = self._run_tests(tree, argv)
            runs.append({**meta, "passed": self._judge(r, self.known), "returncode": r.returncode})
        return system_gates.build(taint, system_gates.fuzz_gate(runs), transport), {"taint_sinks_clean": evidence}

    def _late_check(self, pre: str, tree: str, w: WorkItem, it: ItemRun, now: dict) -> tuple[str, str] | None:
        """The checks run after a patch is promoted, in order: re-scan, side channel, rollout shape. Records their
        ItemRun fields and returns (transition note, "HOLD - …" verdict) of the first failure, or None. Never
        transitions. The fields are reset first so a retried patch never inherits an earlier attempt's result."""
        it.findings_left, it.wire_contract, it.rollout_shape, it.mode_equivalence = [], None, None, None
        # The mutation gate sees only added code: re-scan for classical sign/verify paths the patch left alone.
        left = (rescan.uncovered(pre, now, tree, scan_path(tree), w.files, w.policy.accepted_rules)
                if rescan.applies(w.policy.rule) else [])
        if left:
            reason = rescan.hold_reason(left)
            it.findings_left = [asdict(s) for s in left]
            return reason, f"HOLD - {reason}"
        return (self._side_channel_reason(pre, tree, w, it) or self._signing_mode_reason(pre, tree, w, it)
                or self._rollout_shape_reason(pre, tree, w, it, now))

    def _late_check_reason(self, pre: str, tree: str, w: WorkItem, it: ItemRun, now: dict) -> str | None:
        """The "HOLD - …" verdict of the first failing late check, or None; no state transition."""
        late = self._late_check(pre, tree, w, it, now)
        return late[1] if late else None

    def _side_channel_reason(self, pre: str, tree: str, w: WorkItem, it: ItemRun) -> tuple[str, str] | None:
        if w.language != "Python":
            it.wire_contract = {"checked": False, "reason": f"not implemented for {w.language}"}
            return None
        found = wire_contract.check(pre, tree)
        it.wire_contract = {"checked": True, "side_channel": [asdict(f) for f in found]}
        if not found:
            return None
        return f"wire contract: {len(found)} side-channel hybrid site(s)", "HOLD - " + wire_contract.hold_reason(found)

    def _signing_mode_reason(self, pre: str, tree: str, w: WorkItem, it: ItemRun) -> tuple[str, str] | None:
        """Layer 1 rule 1 on the patched item files: a hedged ML-DSA signature or an ML-KEM ciphertext that is still
        hashed, keyed or byte-compared. Decisions are read from the pristine copy, so a patch cannot add one."""
        if w.language != "Python":
            return None
        try:
            decisions = mode_equivalence.load_decisions(pre)
        except (ValueError, OSError) as e:
            it.mode_equivalence = {"checked": False, "reason": f"decisions file: {e}"[:300]}
            return "signing mode: invalid decisions file", f"HOLD - signing mode: invalid decisions file ({e})"[:600]
        # The planned files and every file the patch wrote (a new module can hold the keyed signature); no tests.
        files = sorted(f for f in set(w.files) | _item_changed(it) if f.endswith(".py")
                       and not mode_equivalence.is_test_file(f) and os.path.exists(os.path.join(tree, f)))
        # Every signature/ciphertext mode-sink left in the item's files counts: the item exists to move their signing
        # to hedged ML-DSA, and wrapped signers (HybridSigner, rollout.sign) read as classical to Layer 2.
        found = mode_equivalence.signing_check(tree, files, decisions)
        open_ = [d for d in found if d.status == "requires_decision"]
        if not found:
            return None
        it.mode_equivalence = {"checked": True, "sites": [asdict(d) for d in found]}
        if not open_:
            return None
        return (f"signing mode: {len(open_)} site(s)", "HOLD - " + mode_equivalence.signing_hold_reason(open_))

    def _rollout_shape_reason(self, pre: str, tree: str, w: WorkItem, it: ItemRun,
                              inventory: dict | None = None) -> tuple[str, str] | None:
        if it.rollout_helper is None:
            return None
        if w.language != "Python":
            it.rollout_shape = {"checked": False, "reason": f"not implemented for {w.language}"}
            return None
        problems = rollout_shape.check(pre, tree, it.rollout_helper, _migrated(pre, w, inventory))
        it.rollout_shape = {"checked": True, "problems": [asdict(p) for p in problems]}
        if not problems:
            return None
        return f"rollout shape: {len(problems)} problem(s)", "HOLD - " + rollout_shape.hold_reason(problems)

    def _side_channel_hold(self, pre: str, tree: str, w: WorkItem, it: ItemRun) -> bool:
        """HOLD when the patch leaves the original signature field classical-only and adds the PQC signature in a
        new sibling field or header (qualification finding B). Python only; other languages are recorded unchecked."""
        return self._hold_on(self._side_channel_reason(pre, tree, w, it), it)

    def _rollout_shape_hold(self, pre: str, tree: str, w: WorkItem, it: ItemRun, inventory: dict | None = None) -> bool:
        """Staged items: HOLD when the patch does not route its signatures through the rollout helper (spec 4).
        Python only; other languages are recorded unchecked. Cutover items are not checked. inventory: the scan of
        the pristine tree that planned the item (rescanned from `pre` when absent)."""
        return self._hold_on(self._rollout_shape_reason(pre, tree, w, it, inventory), it)

    @staticmethod
    def _hold_on(late: tuple[str, str] | None, it: ItemRun) -> bool:
        if late is None:
            return False
        it.to("HOLD", late[0]); it.verdict = late[1]
        return True

    def _describe(self, tree, w, it, diff, gate):
        """PR author: informative only. Failure never changes the verdict."""
        tests_diff = "".join(_new_file_diff(tree, p) for p in gate["new_tests"])
        summary = (f"Mutation gate: {gate['killed']}/{gate['total_mutants'] - len(gate['equivalent_mutants'])} killed, "
                   f"{len(gate['equivalent_mutants'])} marked equivalent. New tests: {', '.join(gate['new_tests'])}.")
        inferred, hold, held = call_or_hold_with_leaves(self.port.describe_change,
                                                        PRRequest(w.id, diff + tests_diff, summary))
        section = rollout_record.pr_section(it.rollout)  # generated by Aegis, appended after the model's text
        if self.known:
            section += "\n" + tolerated_note(len(self.known)) + "\n"
        if hold:
            # The agent loop's describe turns read the repo and went to the provider: bind them to the bundle.
            it.inference.extend(held)
            it.pr = {"error": hold, "summary": section, "rollout_section": section}
            return
        it.inference.extend(inferred.leaves or [inferred.meta.leaf(w.id)]); _track(it, inferred.meta)
        body = inferred.value
        text = (body.get("summary") or "").rstrip()
        it.pr = {**body, "summary": (text + "\n\n" if text else "") + section, "rollout_section": section}

    def _test_rollout_info(self, tree: str, w: WorkItem, it: ItemRun) -> dict | None:
        """_rollout_info plus, for test requests, the hybrid-signing API at this run's level and provider."""
        info = self._rollout_info(tree, w, it)
        if info is None:
            return None
        return {**info, "test_api": staged_test_api(self.security_level, self.crypto_provider)}

    def _patch_phase(self, tree: str, w: WorkItem, it: ItemRun, cmd: list[str], guard=(frozenset(), {}),
                     feedback: str = "") -> str | None:
        """feedback: for the first model attempt (a late-check retry). The rule-first template is then skipped: it
        already failed that check, or it was tried and fell back before the model patch that did."""
        if self.rule_first and not feedback:
            diff = self._rule_attempt(tree, w, it, cmd, guard)
            if diff is not None:
                return diff
        ex_path, ex_src = w.policy.examples[w.language]
        while it.attempts < self.budgets.patch_attempts:
            it.attempts += 1
            try:
                files = build_context(tree, w)
            except ContextTooLarge as e:
                it.to("HOLD", str(e)); it.verdict = f"HOLD - context too large: {e}"; return None
            it.to("CONTEXT_BUILT", f"{len(files)} files")
            req = PatchRequest(work_item=w.id, task=w.policy.task, policy=w.policy.id, files=files,
                               allowed_paths=allowed_paths(w, tree), allowed_dependencies=ALLOWED_DEPS.get(w.language, ()),
                               feedback=feedback, examples=(CodeFile(ex_path, ex_src),),
                               rollout=self._rollout_info(tree, w, it),
                               size_assumptions=size_sites(tree, w),
                               **_sites(guard, w))
            inferred, hold, held = call_or_hold_with_leaves(self.port.propose_patch, req)
            if hold:
                it.inference.extend(held)  # agent-loop turns: kept in the run record (a HOLD makes no bundle)
                if it.attempts < self.budgets.patch_attempts and self._switch_tool_mode(it, hold):
                    continue
                it.to("HOLD", hold); it.verdict = hold; return None
            it.inference.extend(inferred.leaves or [inferred.meta.leaf(w.id)]); _track(it, inferred.meta)
            proposal = inferred.value
            it.to("PATCH_PROPOSED")
            diff, feedback, hold = self._try_patch(tree, w, it, cmd, guard, proposal)
            if hold:
                it.to("HOLD", hold); it.verdict = f"HOLD - dependency add failed: {hold}"; return None
            if diff is not None:
                return diff
        it.to("HOLD", "patch attempt budget exhausted")
        it.verdict = f"HOLD - budget: {self.budgets.patch_attempts} patch attempts failed"
        return None

    def _switch_tool_mode(self, it: ItemRun, hold: str) -> bool:
        """The CHANGE row for a model that broke the tool protocol (invalid_output), or a native-tool loop on an
        adapter without tool calling (that one unsupported case; every other unsupported HOLD stands): switch the agent loop to JSON tool mode once and retry, recorded
        in the signed transitions. False (the HOLD stands) for any other HOLD, a port without the switch, a loop
        already in JSON mode, or a replay."""
        if not (hold.startswith("HOLD - invalid_output:")
                or (hold.startswith("HOLD - unsupported:") and "no tool calling" in hold)):
            return False
        switch = getattr(self.port, "fall_back_to_json", None)
        if switch is None or not switch(it.id):
            return False
        it.to("RETRY", f"switched to JSON tool mode after: {hold[len('HOLD - '):]}")
        return True

    def _rule_attempt(self, tree: str, w: WorkItem, it: ItemRun, cmd: list[str], guard) -> str | None:
        """Deterministic first (aegis/remediate/rule_first.py): a template candidate through the same guards as a
        model patch. Never HOLDs: any failure falls back to the model with its full budget."""
        cand = rule_first.candidate(tree, w, it.eligibility, staged=self._strategy(w) == "staged",
                                       security_level=self.security_level, crypto_provider=self.crypto_provider)
        if cand is None:
            return None
        diff = rule_first.unified_diff(tree, cand.files)
        if not diff:
            return None
        it.to("RULE_PROPOSED", cand.pattern)
        got, feedback, hold = self._try_patch(tree, w, it, cmd, guard, rule_first.proposal(w, cand, diff))
        if got is None:
            it.dependency_change = None
            it.to("RULE_FELL_BACK", (hold or feedback or "rejected")[:300])
            return None
        it.inference.append(rule_first.leaf(w, cand))
        it.patch_source = f"rule:{cand.pattern}"
        return got

    def _try_patch(self, tree: str, w: WorkItem, it: ItemRun, cmd: list[str], guard, proposal: dict):
        """Apply one candidate (model or rule) in a scratch copy through every guard, run the existing tests, and on
        success promote it into the tree. Returns (applied diff, None, None), (None, retry feedback, None) or
        (None, None, dependency-HOLD reason)."""
        with tempfile.TemporaryDirectory() as td:
            scratch = os.path.join(td, "tree")
            copy_tree(tree, scratch)
            res = patcher.apply(proposal["diff"], w, proposal, scratch)
            if not res.ok:
                feedback = res.feedback(); it.to("RETRY", feedback); return None, feedback, None
            lost = elig.lost_findings(scratch, guard[0], guard[1]) if guard[0] else []
            if lost:
                feedback = ("Your patch changed or removed code outside this work item's findings. Leave these "
                            "lines and their enclosing functions unchanged:\n" + "\n".join(
                                f"- {f['id']} {f['rule']} at {f['file']}:{f['line']} in {f['symbol']}" for f in lost))
                it.to("RETRY", f"patch touched {len(lost)} out-of-item finding(s)"); return None, feedback, None
            excluded = [] if it.eligibility and it.eligibility["scope_overridden"] else \
                [(p, g) for p in res.paths if (g := self.scope.excluded(p))]
            if excluded:
                feedback = ("Your patch writes paths the pilot scope excludes. Do not create or edit:\n"
                            + "\n".join(f"- {p} (scope pattern {g})" for p, g in excluded))
                it.to("RETRY", f"patch touched {len(excluded)} scope-excluded path(s)"); return None, feedback, None
            it.to("PATCH_APPLIED", ", ".join(res.paths))
            if w.language == "Rust":
                if own := projects.excluded_by(scratch, res.paths, self.test_exclude):
                    return None, None, (f"--test-exclude names {', '.join(own)}, which the patch changes, so its tests must "
                                        "run")
                changed = {projects.cargo_package(scratch, os.path.dirname(p)) for p in res.paths if p.endswith(".rs")}
                if own := projects.rust_skipped_in(scratch, changed, self.test_skip):
                    it.to("CHANGED_CRATE_TESTS_SKIPPED", f"left out by --test-skip in crates the patch changes: {', '.join(own)}")
            if w.policy.reach == "workspace":
                errs = kex_patch.check(tree, scratch, reach_directory(w, tree), res.paths, w.files)
                if errs:
                    it.to("RETRY", f"key exchange patch: {len(errs)} problem(s): {errs[0]}"[:300])
                    return None, "Your patch was rejected by Aegis:\n" + "\n".join(f"- {e}" for e in errs), None
            # Finding G: a call to a pqcrypto name that does not exist may pass the existing tests (staged,
            # accept-both: no ML-DSA key is ever made) and only fail in the test phase, which cannot fix the patch.
            feedback = pqc_api.check(scratch, res.paths) if w.language.lower() == "python" else None
            if feedback:
                it.to("RETRY", "patch uses unknown pqcrypto name(s)"); return None, feedback, None
            added, hold = self._add_dependencies(scratch, w, it, proposal, res.paths)
            if hold:
                return None, None, hold
            r = self._run_tests(scratch, cmd)
            if not self._judge(r, self.known):
                feedback = "Existing tests failed after applying your patch:\n" + _tail(r)
                it.to("RETRY", "tests failed"); return None, feedback, None
            it.to("TESTS_PASS")
            # Promote the scratch result into the working tree.
            shutil.rmtree(tree); copy_tree(scratch, tree)
        it.applied_diff = proposal["diff"] + added
        it.to("PATCHED")
        return it.applied_diff, None, None

    def _add_dependencies(self, scratch: str, w: WorkItem, it: ItemRun, proposal: dict, paths) -> tuple[str, str | None]:
        """Go/Rust: add the proposal's declared dependencies that the manifest does not require yet (the model
        cannot write go.sum / Cargo.lock hashes). The result is re-checked by the patch applier's manifest rules
        and recorded. Returns (manifest/lockfile diff to append to the applied diff, HOLD reason or None)."""
        it.dependency_change = None  # from an earlier attempt
        files = depres.ECOSYSTEM_FILES.get(w.language)
        if not files:
            return "", None
        # The crate that compiles the item needs the dependency; its workspace holds the lockfile.
        package = (projects.cargo_package(scratch, w.directory) or self.project) if w.language == "Rust" else self.project
        files = depres.manifest_files(w.language, self.project, package)
        try:
            missing = depres.missing_dependencies(w.language, os.path.join(scratch, package), proposal.get("new_dependencies", []))
        except depres.ManifestError as e:
            return "", str(e)
        added_go = "\n".join(_added_lines(proposal["diff"], ".go"))
        raised = (depres.raise_go_directive(os.path.join(scratch, self.project), providers.go_minimum([added_go]))
                  if w.language == "Go" else None)
        if not missing:
            return self._raise_go(scratch, it, proposal, paths, raised) if raised else ("", None)
        names = ", ".join(d["name"] for d in missing)
        edited = sorted(p for p in paths if p in files)
        if edited:
            return "", (f"the patch edits {', '.join(edited)} but does not require the declared {names}; declare "
                        "dependencies in new_dependencies only and leave the manifest to Aegis")
        if self.sandbox.backend != "docker" and not self.allow_unsandboxed:
            return "", "dependency step was not isolated; pass allow_unsandboxed=True to accept"
        imports = re.findall(r'"([A-Za-z0-9._~/-]+)"', added_go)
        try:
            change = depres.add_dependencies(w.language, scratch, missing, self.sandbox,
                                             ALLOWED_DEPS.get(w.language, ()), imports, self.egress_hosts,
                                             project=self.project, package=package, git_hosts=self.git_hosts)
        except (depres.ManifestError, depres.ResolveError) as e:
            return "", f"{names}: {e}"
        if raised:
            before, after = change.files[files[0]]
            change.files[files[0]] = (before, depres.raise_go_directive_text(after, raised[2]) or after)
        diff = _manifest_diff(change.files)
        # The model's diff passed the strict rules when it was applied; a go directive change here is Aegis's own `go get`.
        errs = patcher._check_manifest(proposal["diff"] + diff, files[0], w.language, go_raise=w.language == "Go")
        if errs:
            return "", "the added dependencies changed the manifest in a way the patch rules refuse: " + "; ".join(errs)
        for name, (_, after) in change.files.items():
            with open(os.path.join(scratch, name), "w", encoding="utf-8") as fh:
                fh.write(after)
        manifest_diff = "".join(difflib.unified_diff(
            (change.files[files[0]][0] or "").splitlines(True), change.files[files[0]][1].splitlines(True),
            f"a/{files[0]}", f"b/{files[0]}"))
        it.dependency_change = {**change.record(), "manifest_diff": manifest_diff}
        if w.language == "Rust" and isinstance(self.deps, depres.CargoVendor):
            # The new crates must be on disk for the offline test run: vendor the patched lockfile (manifests only).
            try:
                v = self._vendor(scratch)
            except (depres.ManifestError, depres.ResolveError) as e:
                return "", f"{names}: vendoring the added crates failed: {e}"
            self._cargo_vendors[self._key(v.lock_sha3)] = v
            it.dependency_change["vendor"] = v.record()
        if w.language == "Go" and isinstance(self.deps, depres.GoModules):
            # The new modules must be on disk for the offline test run: fill the cache from the patched go.mod/go.sum.
            try:
                m = self._go_cache(scratch)
            except (depres.ManifestError, depres.ResolveError) as e:
                return "", f"{names}: caching the added modules failed: {e}"
            self._go_caches[self._key(depres.go_manifest_key(os.path.join(scratch, self.project)))] = m
            it.dependency_change["modcache"] = m.record()
        it.to("DEPENDENCIES_ADDED", f"{names} via {'go get' if w.language == 'Go' else ' '.join(change.argv[:2])}")
        return diff, None

    def _raise_go(self, scratch: str, it: ItemRun, proposal: dict, paths, raised) -> tuple[str, str | None]:
        """The patch imports a post-quantum standard library package that go.mod's `go` directive predates. Aegis
        raises that one directive (a model may not); nothing is downloaded and the required modules do not change."""
        before, after, version = raised
        gomod = depres.manifest_files("Go", self.project)[0]
        if gomod in paths:
            return "", (f"the patch edits go.mod, and its code needs `go {version}`; leave the manifest to Aegis")
        files = {gomod: (before, after)}
        diff = _manifest_diff(files)
        errs = patcher._check_manifest(proposal["diff"] + diff, gomod, "Go", go_raise=True)
        if errs:
            return "", "raising the go directive changed go.mod in a way the patch rules refuse: " + "; ".join(errs)
        with open(os.path.join(scratch, gomod), "w", encoding="utf-8") as fh:
            fh.write(after)
        rec = depres.DependencyChange("Go", [], [], [], files, getattr(self.sandbox, "backend", "?")).record()
        it.dependency_change = {**rec, "go_directive": version, "manifest_diff": diff}
        if isinstance(self.deps, depres.GoModules):
            self._go_caches[self._key(depres.go_manifest_key(os.path.join(scratch, self.project)))] = self.deps  # same modules, so the same cache
        it.to("GO_DIRECTIVE_RAISED", f"go {version}")
        return diff, None

    def _check_test_files(self, tree: str, w: WorkItem, files: list) -> list[str]:
        errs = []
        for f in files:
            p, base = f["path"], os.path.basename(f["path"])
            if patcher._shadows_helper(p):
                errs.append(f"{p}: the rollout helper is provided by Aegis and may not be changed")
            elif base in FORBIDDEN_TEST_FILES:
                errs.append(f"{p}: test configuration files may not be added")
            elif not is_test_path(p) or not p.endswith(TEST_EXT.get(w.language, ())):
                errs.append(f"{p}: not a {w.language} test file path")
            elif os.path.exists(os.path.join(tree, p)):
                errs.append(f"{p}: already exists; only new test files may be added")
            hits = [t for t in SOURCE_PEEKING_BY_LANG.get(w.language, SOURCE_PEEKING) if t in f["content"]]
            if hits:
                errs.append(f"{p}: tests must check behaviour, not inspect source ({', '.join(hits)})")
        return errs

    def _near_tests(self, scratch: str, cmd: list[str], paths: list[str]) -> list[str] | None:
        """A smaller test command to try on each mutant first (projects.narrow), or None. It must pass on the unmutated
        code: otherwise its failure would say nothing about a mutant."""
        near = None if self.known else projects.narrow(scratch, self.target, cmd, paths)
        return near if near and near != cmd and self._run_tests(scratch, near).passed else None

    def _test_phase(self, tree, pre, w, it, cmd, diff, muts) -> dict | None:
        feedback = ""
        while it.test_attempts < self.budgets.test_attempts:
            it.test_attempts += 1
            try:
                files = build_context(tree, w)
            except ContextTooLarge as e:
                it.to("HOLD", str(e)); it.verdict = f"HOLD - context too large: {e}"; return None
            req = TestRequest(work_item=w.id, task=w.policy.task, diff=diff, files=files,
                              test_command=(f"cd {self.project} && " if self.project else "") + " ".join(cmd), feedback=feedback,
                              rollout=self._test_rollout_info(tree, w, it), policy=w.policy.id)
            inferred, hold, held = call_or_hold_with_leaves(self.port.propose_tests, req)
            if hold:
                it.inference.extend(held)  # agent-loop turns: kept in the run record (a HOLD makes no bundle)
                if it.test_attempts < self.budgets.test_attempts and self._switch_tool_mode(it, hold):
                    continue
                it.to("HOLD", hold); it.verdict = hold; return None
            it.inference.extend(inferred.leaves or [inferred.meta.leaf(w.id)]); _track(it, inferred.meta)
            tp = inferred.value
            it.to("TESTS_PROPOSED", ", ".join(f["path"] for f in tp["files"]))
            if not all(tp["covers"].values()):
                feedback = ("The tests must cover equivalence, tamper rejection and classical-only rejection."
                            if not it.rollout_helper else
                            "The tests must cover, for every mode (set with monkeypatch.setenv of "
                            "AEGIS_PQC_SIGNATURE_MODE): equivalence, tamper rejection, and classical-only "
                            "rejection, which is required in hybrid-only mode.")
                it.to("RETRY", feedback); continue
            errs = self._check_test_files(tree, w, tp["files"])
            if errs:
                feedback = "Test files rejected by Aegis:\n" + "\n".join(f"- {e}" for e in errs)
                it.to("RETRY", feedback); continue
            with tempfile.TemporaryDirectory() as td:
                scratch, unpatched = os.path.join(td, "patched"), os.path.join(td, "unpatched")
                copy_tree(tree, scratch); copy_tree(pre, unpatched)
                for root in (scratch, unpatched):
                    _write_files(root, tp["files"])
                r = self._run_tests(scratch, cmd)
                if not self._judge(r, self.known):
                    feedback = "Your new tests fail on the migrated code:\n" + _tail(r)
                    it.to("RETRY", "new tests fail on migrated code"); continue
                if not self._detects(self._run_tests(unpatched, cmd), self.known, [f["path"] for f in tp["files"]]):
                    feedback = ("Your new tests also pass on the original classical code, so they do not detect "
                                "the migration. They must fail when the PQC component is absent."
                                + (" (Tests that already failed before any change are ignored.)" if self.known else ""))
                    it.to("RETRY", "new tests pass on unpatched code"); continue
                it.to("DIFF_TESTS_PASS")
                survivors, equivalent, stillborn = [], [], []
                near = self._near_tests(scratch, cmd, [m.path for m in muts] + [f["path"] for f in tp["files"]])
                if near:
                    it.to("MUTANT_TESTS_FIRST", " ".join(near) + "; the whole suite judges every mutant these miss")
                for m in muts:
                    mt = os.path.join(td, m.id)
                    copy_tree(scratch, mt)
                    with open(os.path.join(mt, m.path), "w", encoding="utf-8") as fh:
                        fh.write(m.source)
                    mr = self._run_tests(mt, near or cmd)
                    if near and self._judge(mr, self.known, unparsable=True):
                        mr = self._run_tests(mt, cmd)
                    if self._judge(mr, self.known, unparsable=True):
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
                                            for m in survivors)
                                + mutant_diffs(scratch, survivors)
                                + "\nNext step: " + hold_action("HOLD - mutation gate")["next_step"])
                    it.to("RETRY", f"{len(survivors)} of {len(muts)} mutants survived"); continue
                shutil.rmtree(tree); copy_tree(scratch, tree)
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


def _save_transcript(recorder, out_dir: str) -> dict:
    """Write agent-transcript.json (the replay format) and return what the signed run record says about it. The
    transcript holds repository source, so it stays in the output directory: only its hash is signed."""
    if recorder is None:
        return {"status": "none", "note": "no agent loop ran in this process (single-shot or external agent)"}
    data = json.dumps(recorder.document(), indent=2).encode()
    try:
        with open(os.path.join(out_dir, "agent-transcript.json"), "wb") as f:
            f.write(data)
    except OSError as e:
        return {"status": "not saved", "error": type(e).__name__}
    return {"status": "saved", "file": "agent-transcript.json", "sha3_256": hashlib.sha3_256(data).hexdigest(),
            "turns": len(recorder.turns)}


def _item_record(it: ItemRun) -> dict:
    """ItemRun for the run record. `agent` is present only when the agent loop ran (the single-shot record is
    unchanged)."""
    d = asdict(it)
    if d["mode_equivalence"] is None:
        del d["mode_equivalence"]
    if d["agent"] is None:
        del d["agent"]
    if d["policy_parameters"] is None:
        del d["policy_parameters"]
    return d


def _track(it: ItemRun, meta) -> None:
    u = it.usage
    u["calls"] += 1
    u["latency_ms"] += meta.latency_ms
    u["input_tokens"] += int(meta.usage.get("input_tokens", meta.usage.get("prompt_tokens", 0)) or 0)
    u["output_tokens"] += int(meta.usage.get("output_tokens", meta.usage.get("completion_tokens", 0)) or 0)


def _helper_dir(inventory: dict, w: WorkItem) -> str:
    """Tree-relative directory for the helper: the directory of the work item's first migrated finding's file
    (sorted paths), else of its first file, else its directory."""
    ids = set(w.findings)
    paths = sorted(f["file"] for f in inventory["findings"] if f["id"] in ids) or sorted(w.files)
    d = os.path.dirname(paths[0]) if paths else w.directory
    return d.replace("\\", "/")


def _migrated(pre: str, w: WorkItem, inventory: dict | None = None) -> dict[str, set[str]]:
    """File -> qualnames of the pristine functions that hold one of the work item's findings (module-level findings
    are skipped). Lines come from `inventory`, the scan that planned the item over a tree byte-identical to `pre`,
    or from a fresh scan of `pre`."""
    lines: dict[str, set[int]] = {}
    ids = set(w.findings)
    for f in (inventory if inventory is not None else scan_path(pre))["findings"]:
        if f["id"] in ids and f["file"].endswith(".py"):
            lines.setdefault(f["file"], set()).add(f["line"])
    out = {}
    for rel, lns in lines.items():
        try:
            with open(os.path.join(pre, rel), encoding="utf-8") as fh:
                names = rollout_shape.functions_at(fh.read(), lns)
        except (OSError, UnicodeDecodeError):
            continue
        if names:
            out[rel] = names
    return out


def _import_line(tree: str, helper_rel: str) -> str:
    """Package style when the helper's directory has __init__.py, flat otherwise."""
    name = os.path.splitext(os.path.basename(helper_rel))[0]
    if os.path.isfile(os.path.join(tree, os.path.dirname(helper_rel), "__init__.py")):
        return f"from . import {name} as rollout"
    return f"import {name} as rollout"


def tolerated_note(k: int) -> str:
    return (f"tolerated {k} test(s) already failing before the patch (bundle format 1.4; "
            f"verifiers need --max-baseline-failures {k})")


def _sites(guard, w) -> dict:
    """PatchRequest.in_item / .kept from the pre-patch findings held in the guard (eligibility.item_sites)."""
    in_item, kept = elig.item_sites({"findings": list(guard[1].values())}, w)
    return {"in_item": in_item, "kept": kept}


def _export_candidate(repo: str, tree: str, items, out_dir: str, base_commit) -> dict | None:
    """Base = the input repo under the run copy's filter; post = base plus exactly the files the SHIPped items
    changed (their diff, accepted tests, rollout helper), read from the run tree, so sandbox leftovers never enter the
    patch. Any problem (symlink, binary file, mode change) is recorded, never raised: the run's verdicts stand."""
    from .. import candidate
    ships = [i for i in items if i.verdict == "SHIP"]
    if not ships:
        return None

    try:
        # aegis-ignore/v1 (declared in the manifest; aegis-core applies the same fixed filter to --base): the run
        # copy's caches are left out, so `aegis-core candidate <out>/candidate --base <repo>` holds on a working repo.
        base = candidate.load_tree(repo, skip=candidate.ignored_v1)
        post = dict(base)
        for it in ships:
            pairs, _ = patcher.diff_paths(it.applied_diff or "")
            for old, new in pairs:
                if new == "/dev/null":
                    post.pop(patcher._strip(old), None)
            for rel in sorted(r for r in _item_changed(it) if not candidate.ignored_v1(r)):
                p = os.path.join(tree, rel)
                if os.path.islink(p):
                    raise ValueError(f"{rel}: symlink in the change")
                if os.path.isfile(p):
                    with open(p, "rb") as f:
                        post[rel] = (bool(os.stat(p).st_mode & 0o111), f.read())
        tests = sorted({t for it in ships for t in (it.gate or {}).get("new_tests", [])})
        dv = candidate.dual_verify_for(post, tests)
        d = os.path.join(out_dir, "candidate")
        # The dual-verify tests are the items' accepted tests, which the test gate ran (pass on the migrated code,
        # fail on the classical code, kill every mutant; see the module docstring). The pointer is bound by hash to
        # the signed run record and to the test files as exported; aegis-core does not verify it.
        with open(os.path.join(out_dir, "remediation-run.json"), "rb") as f:
            run_sha = hashlib.sha256(f.read()).hexdigest()
        evidence = {"run_record": "remediation-run.json", "run_record_sha256": run_sha,
                    "tests_sha256": {t: hashlib.sha256(post[t][1]).hexdigest() for t in tests if t in post}}
        man = candidate.export_trees(base, post, d, dv, tree_filter=candidate.IGNORE_V1, source={
            "base_commit": base_commit, "items": [i.id for i in ships], "test_evidence": evidence})
        return {"dir": d, "base_tree": man["base_tree"], "post_tree": man["post_tree"], "dual_verify": dv}
    except (OSError, ValueError) as e:
        return {"error": str(e)}


def _item_changed(it) -> set[str]:
    """Tree-relative paths an item's change consists of: files its diff writes, its new tests, the rollout helper."""
    pairs, _ = patcher.diff_paths(it.applied_diff or "")
    out = {patcher._strip(new) for _, new in pairs if new != "/dev/null"}
    out |= set((it.gate or {}).get("new_tests", []))
    if it.rollout_helper:
        out.add(it.rollout_helper)
    return out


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


def _manifest_diff(files: dict) -> str:
    """git-style diff of {manifest name: (before or None, after)}."""
    return "".join("".join(difflib.unified_diff((before or "").splitlines(True), after.splitlines(True),
                                                f"a/{name}" if before is not None else "/dev/null", f"b/{name}"))
                   for name, (before, after) in sorted(files.items()))


def _added_lines(diff: str, ext: str):
    """Lines a unified diff adds to files ending in `ext`."""
    on = False
    for line in diff.splitlines():
        if line.startswith("+++ "):
            on = line.rstrip().endswith(ext)
        elif on and line.startswith("+"):
            yield line[1:]


def _now() -> str:
    return datetime.datetime.now(datetime.UTC).isoformat()
