"""`aegis mcp`: Aegis-PQC as a Model Context Protocol server (stdio).

An external coding agent (Claude Code, Cursor, Codex, ...) is the reasoning and code-editing layer: it reads the
inventory and plan, writes the hybrid-PQC patch and the differential tests for one work item, and submits them.
Aegis stays the verifier and signer, exactly as when it drives a model itself (`aegis remediate`):

- the same guarded patch applier (allowed paths, protected findings, manifest rules, pilot scope);
- the repository's existing tests and the agent's tests in the `--network none` Docker sandbox;
- the patch-derived mutation gate (every mutant must be killed);
- an ML-DSA-65-signed bundle, SHIP only when the gate passes.

The agent is an untrusted generator. No tool argument can weaken the pipeline: there is no flag to skip the gate,
enable network in the sandbox, override or swap the scope, mark mutants equivalent, or verify without a pinned key.
Every path argument must resolve inside the workspace. Patch attempts are budgeted per work item across calls, in a
state file outside the workspace. The submitted patch and tests are recorded as signed inference provenance
(provider `mcp-agent`, self-reported agent name, prompt and response hashes), so reviewers can see who wrote them.

stdout carries only MCP JSON-RPC framing; all logging goes to stderr."""
from __future__ import annotations

import hashlib
import json
import logging
import os
import subprocess
import sys

from . import __version__
from .holds import HOLD_KINDS  # noqa: F401  (re-exported for existing importers)
from .holds import explain_hold as _explain_hold
from .inference.port import BasePort, ModelDescriptor, PortError, RawCompletion


def _cli_provider_choices():
    from .cli import _provider_choices
    return _provider_choices()

log = logging.getLogger("aegis.mcp")
STATE_FILE = "mcp-budgets.json"
FLEET_LIST_CAP = 100  # entries per list in a fleet tool result; more sets "truncated"


# ------------------------------------------------------------------ workspace guard

def _escalation(verdict: str) -> dict:
    e = _explain_hold(verdict)
    return {"hold_kind": e["kind"], "explanation": e["explanation"], "action": e["action"],
            "next_step": e["next_step"]}


class WorkspaceError(ValueError):
    pass


class Workspace:
    def __init__(self, root: str):
        self.root = os.path.realpath(root)
        if not os.path.isdir(self.root):
            raise WorkspaceError(f"workspace {root!r} is not a directory")

    def resolve(self, path: str = ".", must_exist: bool = True) -> str:
        """A path argument, resolved (symlinks included) and required to stay inside the workspace."""
        if not isinstance(path, str) or "\x00" in path:
            raise WorkspaceError("invalid path")
        full = os.path.realpath(os.path.join(self.root, path))
        if os.path.commonpath([full, self.root]) != self.root:
            raise WorkspaceError(f"path {path!r} is outside the workspace")
        if must_exist and not os.path.exists(full):
            raise WorkspaceError(f"path {path!r} does not exist")
        return full

    def rel(self, full: str) -> str:
        return os.path.relpath(full, self.root)


# ------------------------------------------------------------------ budget (outside the workspace)
class Budget:
    def __init__(self, max_attempts: int):
        self.max = max_attempts
        from .keystore import home
        self.path = os.path.join(home(), STATE_FILE)

    def _load(self) -> dict:
        try:
            with open(self.path, encoding="utf-8") as f:
                d = json.load(f)
            return d if isinstance(d, dict) else {}
        except (OSError, ValueError):
            return {}

    @staticmethod
    def key(repo: str, work_item: str) -> str:
        return hashlib.sha3_256(f"{os.path.realpath(repo)}|{work_item}".encode()).hexdigest()[:32]

    @staticmethod
    def fleet_key(repo: str, service: str) -> str:
        """A fleet service's model-run counter. The repo is a URL or path as written in the manifest (no realpath:
        a git URL is not a local path)."""
        return hashlib.sha3_256(f"fleet|{repo}|{service}".encode()).hexdigest()[:32]

    @staticmethod
    def claim_key(claim_id: str, work_item: str) -> str:
        """A claimed item's attempt counter: keyed on the claim, so each new claim starts with fresh attempts."""
        return hashlib.sha3_256(f"claim|{claim_id}|{work_item}".encode()).hexdigest()[:32]

    def used(self, repo: str, work_item: str) -> int:
        return self.used_key(self.key(repo, work_item))

    def consume(self, repo: str, work_item: str) -> int:
        return self.consume_key(self.key(repo, work_item))

    def refund(self, repo: str, work_item: str) -> None:
        self.refund_key(self.key(repo, work_item))

    def used_key(self, k: str) -> int:
        return int(self._load().get(k, 0))

    def consume_key(self, k: str) -> int:
        d = self._load()
        d[k] = int(d.get(k, 0)) + 1
        self._save(d)
        return d[k]

    def refund_key(self, k: str) -> None:
        d = self._load()
        if d.get(k, 0) > 0:
            d[k] -= 1
            self._save(d)

    def _save(self, d: dict) -> None:
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(d, f)
        os.replace(tmp, self.path)

    def reset(self) -> None:
        try:
            os.remove(self.path)
        except FileNotFoundError:
            pass


# ------------------------------------------------------------------ the agent as an inference port
class AgentPort(BasePort):
    """Serves the agent's submission to the unchanged orchestrator: the patch for propose_patch, the tests for
    propose_tests, the PR text for describe_change. When the orchestrator asks again (a retry), the deterministic
    feedback it would have sent a model is captured and the call HOLDs as `awaiting_answer`, so the agent gets the
    feedback and resubmits through the tool (one real attempt per call)."""

    def __init__(self, agent: str, patch: dict, tests: dict, pr: dict):
        self.agent = agent
        self.answers = {"propose_patch": [patch], "propose_tests": [tests], "describe_change": [pr]}
        self.feedback: dict[str, str] = {}

    def describe(self) -> ModelDescriptor:
        return ModelDescriptor(provider="mcp-agent", model_requested=self.agent,
                               adapter_version=f"mcp-agent-{self.ADAPTER_VERSION}")

    def _capture(self, op, req):
        if not self.answers[op]:
            self.feedback[op] = getattr(req, "feedback", "") or ""
            raise PortError("awaiting_answer", f"revise the {op.split('_', 1)[1]} and resubmit with aegis_qualify_patch")

    def propose_patch(self, req):
        self._capture("propose_patch", req)
        return super().propose_patch(req)

    def propose_tests(self, req):
        self._capture("propose_tests", req)
        return super().propose_tests(req)

    def describe_change(self, req):
        self._capture("describe_change", req)
        return super().describe_change(req)

    def _complete(self, op, system, user, schema_id, schema, effort) -> RawCompletion:
        return RawCompletion(text=json.dumps(self.answers[op].pop(0)), model_answered=self.agent, stop="complete",
                             usage={})


def _touches(diff: str) -> list[str]:
    out = []
    for line in diff.splitlines():
        if line.startswith("+++ ") and not line.startswith("+++ /dev/null"):
            p = line[4:].strip().split("\t")[0]
            out.append(p[2:] if p.startswith("b/") else p)
    return sorted(set(out))


# ------------------------------------------------------------------ tool implementations (plain functions, testable)
class AegisTools:
    def __init__(self, workspace: str, sandbox: str = "docker", image: str | None = None, max_attempts: int = 4,
                 allow_unsandboxed: bool = False, rollout: str | None = None, fleet_execute: bool = False,
                 manifest: str = "aegis-fleet.toml", fleet_dir: str = ".aegis-fleet", provider: dict | None = None,
                 claim_ttl: int = 14400):
        """rollout: server configuration ("staged" or "cutover"); None takes the scope's value. Tools never accept
        it as an argument. fleet_execute, manifest, fleet_dir and provider (model port options) are server
        configuration too: the fleet tools take no arguments."""
        from .scope import ROLLOUTS
        if rollout is not None and rollout not in ROLLOUTS:
            raise ValueError(f"rollout must be one of {list(ROLLOUTS)}")
        self.rollout = rollout
        self.ws = Workspace(workspace)
        self.sandbox_backend, self.image = sandbox, image
        self.allow_unsandboxed = allow_unsandboxed
        self.budget = Budget(max_attempts)
        self.out_root = os.path.join(self.ws.root, ".aegis", "mcp")
        self.fleet_execute = bool(fleet_execute)
        self.manifest_path = self.ws.resolve(manifest, must_exist=False)  # absolute, .. and symlink escapes refused
        self.fleet_dir = self.ws.resolve(fleet_dir, must_exist=False)
        self.provider = dict(provider or {})
        self.claim_ttl = int(claim_ttl)
        self._holder = None

    # -- discovery
    def scan(self, path: str = ".", limit: int = 50) -> dict:
        from .findings import ranked
        from .planner import plan
        from .sarif import to_sarif
        from .scanner import scan_path
        repo = self.ws.resolve(path)
        inv = scan_path(repo)
        out = os.path.join(self.out_root, "scan")
        os.makedirs(out, exist_ok=True)
        with open(os.path.join(out, "inventory.json"), "w") as f:
            json.dump(inv, f, indent=2)
        with open(os.path.join(out, "aegis.sarif"), "w") as f:
            json.dump(to_sarif(inv), f, indent=2)
        rk = ranked(inv["findings"])
        keep = ("id", "rule", "file", "line", "algorithm", "confidence", "context_flags", "harvest_now_decrypt_later",
                "trust_now_forge_later", "replacement")
        return {"path": self.ws.rel(repo), "finding_count": inv["finding_count"], "confirmed": inv["confirmed_count"],
                "hndl_exposures": inv["hndl_exposures"], "tnfl_exposures": inv.get("tnfl_exposures", 0),
                "by_algorithm": inv["by_algorithm"], "files_not_scanned": inv["files_not_scanned"],
                "plan_steps": len(plan(inv)["steps"]),
                "ranked_findings": [{k: f.get(k) for k in keep} for f in rk[:max(1, min(int(limit), 500))]],
                "ranked_total": len(rk), "inventory": self.ws.rel(os.path.join(out, "inventory.json")),
                "sarif": self.ws.rel(os.path.join(out, "aegis.sarif"))}

    def plan(self, path: str = ".") -> dict:
        from .remediate import eligibility as elig
        from .remediate.workitems import plan as plan_items
        from .scanner import scan_path
        from .scope import load as load_scope
        repo = self.ws.resolve(path)
        inv = scan_path(repo)
        scope = load_scope()
        items, unplanned = plan_items(inv)
        rows = []
        for w in items:
            e = elig.check(w, inv, scope, False, scope.strategy(w.policy.id, w.language, self.rollout))
            rows.append({"work_item": w.id, "policy": w.policy.id, "language": w.language,
                         "directory": w.directory or ".", "files": list(w.files), "findings": list(w.findings),
                         "eligible": e["eligible"], "verdict": e["verdict"] or "ELIGIBLE",
                         "attempts_used": self.budget.used(repo, w.id), "attempts_max": self.budget.max})
        reasons: dict[str, int] = {}
        for u in unplanned:
            r = u["reason"].split(":")[0][:80]
            reasons[r] = reasons.get(r, 0) + 1
        return {"path": self.ws.rel(repo), "scope": scope.ref(), "work_items": rows, "unplanned_by_reason": reasons}

    def context(self, path: str, work_item: str) -> dict:
        from .inference.schemas import SCHEMAS
        from .remediate.context import ContextTooLarge, build_context
        from types import SimpleNamespace
        from .inference.port import SYSTEM_PROMPTS, system_prompt
        from .remediate.workitems import ALLOWED_DEPS, allowed_paths
        repo = self.ws.resolve(path)
        w = self._work_item(repo, work_item)
        own = {op: p for op in SYSTEM_PROMPTS if (p := system_prompt(op, SimpleNamespace(policy=w.policy.id))) != SYSTEM_PROMPTS[op]}
        try:
            files = build_context(repo, w)
        except ContextTooLarge as e:
            return {"work_item": work_item, "error": f"context too large: {e}"}
        ex_path, ex_src = w.policy.examples[w.language]
        return {"work_item": w.id, "policy": w.policy.id, "language": w.language, "task": w.policy.task,
                "allowed_paths": list(allowed_paths(w, repo)), "allowed_dependencies": list(ALLOWED_DEPS.get(w.language, ())),
                "files": [{"path": f.path, "content": f.content} for f in files],
                "example": {"path": ex_path, "content": ex_src},
                "patch_schema": SCHEMAS["propose_patch"][1], "tests_schema": SCHEMAS["propose_tests"][1],
                "requirements": ["Return a unified diff (a/ and b/ prefixes, exact context) against these files.",
                                 "Keep every public name, signature and return type." if not own else
                                 "Keep every existing public name and field; add new ones where the ML-KEM values need them.",
                                 "Both the classical and the PQC check must pass; a classical-only signature or "
                                 "secret must be rejected, so downgrade mutants are killed.",
                                 "Tests must pass on the migrated code, fail on the original, and kill every "
                                 "patch-derived mutant (equivalence, tamper rejection, classical rejection)."],
                "attempts_used": self.budget.used(repo, w.id), "attempts_max": self.budget.max,
                **({"instructions": own} if own else {}),
                **self._rollout_context(repo, w)}

    def _rollout_context(self, repo: str, w) -> dict:
        """Staged items only: the rollout information and staged instructions the orchestrator gives a model
        (PatchRequest.rollout and the staged system prompts). Cutover items get nothing extra."""
        from types import SimpleNamespace
        from . import rollout_helper
        from .inference.port import staged_prompts, system_prompt
        from .remediate.orchestrator import _helper_dir, _import_line
        from .scanner import scan_path
        from .scope import load as load_scope
        if load_scope().strategy(w.policy.id, w.language, self.rollout) != "staged":
            return {}
        helper = os.path.join(_helper_dir(scan_path(repo), w), rollout_helper.FILENAME).replace("\\", "/")
        helper = helper.lstrip("/")
        info = {"strategy": "staged", "helper_path": helper, "import_line": _import_line(repo, helper)}
        req = SimpleNamespace(rollout=info, policy=w.policy.id)  # the staged prompts for the item's policy
        return {"rollout": info,
                "instructions": {op: system_prompt(op, req) for op in staged_prompts(w.policy.id)}}

    # -- qualification and signing
    def qualify_patch(self, path: str, work_item: str, diff: str, test_files: list, rationale: str,
                      new_dependencies: list | None = None, key_material_changes: list | None = None,
                      api_preserved: bool = True, covers: dict | None = None, pr_title: str = "",
                      pr_summary: str = "", agent: str = "unknown-agent") -> dict:
        from .remediate.orchestrator import Budgets, Orchestrator
        repo = self.ws.resolve(path)
        w = self._work_item(repo, work_item)
        claimed = self._claim_for(repo, w.id)  # (claim, why-not-recordable, hold) when repo is a claim checkout
        bkey = self.budget.claim_key(claimed[0]["claim_id"], w.id) if claimed and claimed[0] else \
            self.budget.key(repo, w.id)
        pre = (claimed and claimed[2]) or self._preflight(repo, w)
        if pre:
            res = {"work_item": w.id, "verdict": pre, "attempt": None, "detail": "no attempt was used",
                   "escalation": _escalation(pre)}  # no run, so no run record or escalations file
            return self._record_claim(claimed, res, diff)
        if self.budget.used_key(bkey) >= self.budget.max:
            res = {"work_item": w.id, "verdict": "HOLD - budget",
                   "detail": f"{self.budget.max} attempts used for this work item; an operator can reset budgets "
                             "with `aegis mcp --reset-budgets`", "escalation": _escalation("HOLD - budget")}
            return self._record_claim(claimed, res, diff)
        attempt = self.budget.consume_key(bkey)
        files = [{"path": str(f.get("path", "")), "content": str(f.get("content", ""))}
                 for f in (test_files or []) if isinstance(f, dict)]
        patch = {"work_item": w.id, "diff": diff, "touches": _touches(diff),
                 "new_dependencies": list(new_dependencies or []),
                 "key_material_changes": list(key_material_changes or []), "api_preserved": bool(api_preserved),
                 "rationale": str(rationale)[:2000]}
        tests = {"work_item": w.id, "files": files,
                 "covers": covers or {"equivalence": True, "tamper_rejection": True, "classical_rejection": True},
                 "rationale": str(rationale)[:2000]}
        pr = {"title": (pr_title or f"Migrate {w.policy.id} in {w.directory or '.'} to hybrid PQC")[:120],
              "summary": pr_summary or str(rationale)[:2000], "risk_notes": [], "touched_files": patch["touches"],
              "new_dependencies": patch["new_dependencies"]}
        port = AgentPort(str(agent)[:100] or "unknown-agent", patch, tests, pr)
        out = os.path.join(self.out_root, "runs", f"{w.id}-{attempt:02d}")
        o = Orchestrator(port, self._runner(repo),
                         Budgets(patch_attempts=2, test_attempts=2), allow_unsandboxed=self.allow_unsandboxed,
                         rollout=self.rollout)
        rec = o.run(repo, out, only={w.id})
        it = next(i for i in rec["items"] if i["id"] == w.id)
        verdict = it["verdict"] or it["state"]
        states = [t.get("state") for t in it.get("transitions", [])]
        if "PATCH_PROPOSED" not in states:  # preflight/infrastructure HOLD (baseline tests, deps, sandbox): no attempt
            self.budget.refund_key(bkey)
            attempt -= 1
        res = {"work_item": w.id, "verdict": verdict, "shipped": verdict == "SHIP", "attempt": attempt,
               "attempt_used": "PATCH_PROPOSED" in states,
               "attempts_max": self.budget.max, "run_record": self.ws.rel(os.path.join(out, "remediation-run.json")),
               "states": states,
               "run_record_signature": ((rec.get("signature") or {}).get("status") or "UNSIGNED")}
        esc = next((e for e in (o.last_escalation or {}).get("entries", []) if e["work_item"] == w.id), None)
        if esc:
            res["escalation"] = {"hold_kind": esc["hold_kind"], "explanation": esc["explanation"],
                                 "action": esc["action"], "next_step": esc["next_step"],
                                 "run_record_sha3": esc["run_record_sha3"],
                                 "file": self.ws.rel(os.path.join(out, "escalations.jsonl"))}
        fb = port.feedback.get("propose_patch") or port.feedback.get("propose_tests")
        if fb:
            res["feedback"] = fb[:6000]
            res["next"] = "revise and call aegis_qualify_patch again"
        gate = it.get("gate") or {}
        if gate:
            res["mutation_gate"] = {k: gate.get(k) for k in ("passed", "killed", "total_mutants") if k in gate}
            res["survivors"] = it.get("survivors", [])
        att = os.path.join(out, "tree", ".aegis", "attestations", f"{w.id}.json")
        if os.path.exists(att):
            res["attestation"] = self.ws.rel(att)
            res["signer"] = ((it.get("bundle") or {}).get("signature") or {}).get("key_id")
        if not rec.get("baseline_tests_pass", True) and "feedback" not in res:
            res["detail"] = "the repository's existing tests fail (or none exist) before any change"
        return self._record_claim(claimed, res, diff)

    def _my_holder_id(self):
        from .fleet import claim as C
        if self._holder is None:
            h = C.Holder(self.out_root)
            try:
                h.acquire()
            except C.ClaimError:
                return None
            self._holder = h
        return self._holder.holder_id

    def _claim_for(self, repo: str, item: str):
        """None when `repo` is not under the fleet claim checkouts. Otherwise (claim, None, None) for an active claim
        of this server that holds `item`; (claim-or-None, reason, None) when a result there cannot be recorded; or
        (None, reason, hold) when the checkout's HEAD is not the claimed head (commits are never gated)."""
        import time
        claims_root = os.path.realpath(os.path.join(self.fleet_dir, "claims"))
        if not os.path.realpath(repo).startswith(claims_root + os.sep) or not os.path.exists(self.manifest_path):
            return None
        from .fleet import claim as C, ledger as L, manifest
        from .fleet.state import active_claims, state_from_ledger
        try:
            fleet = manifest.load(self.manifest_path)
            led = L.Ledger(self.fleet_dir, fleet)
            led.verify()
        except (L.LedgerError, manifest.ManifestError, OSError, ValueError) as e:
            return (None, f"fleet ledger unavailable: {e}", None)
        st = state_from_ledger(led.entries(), fleet)
        c = C.claim_for_path(st, fleet, repo, self.fleet_dir)
        if c is None:
            return (None, "no claim for this checkout", None)
        root = os.path.join(self.fleet_dir, "claims", c["service"])
        try:
            head = subprocess.run(["git", "-C", root, "rev-parse", "HEAD"], capture_output=True, text=True,
                                  check=True).stdout.strip()
        except (OSError, subprocess.CalledProcessError):
            head = None
        if head != c["head"]:
            why = (f"claim checkout moved: HEAD {str(head)[:12]} is not the claimed head {c['head'][:12]}; do not "
                   "commit in the checkout, submit diffs")
            return (None, why, f"HOLD - {why}")
        if c["ended"]:
            return (None, f"claim {c['claim_id']} has ended", None)
        if c["claim_id"] not in active_claims(st, time.time()):
            return (None, f"claim {c['claim_id']} expired at {c['expires_utc']}", None)
        if c.get("holder_id") != self._my_holder_id():
            return (None, f"claim {c['claim_id']} belongs to another holder (another Aegis server)", None)
        if item not in c["items"]:
            return (None, f"{item} is not one of claim {c['claim_id']}'s items", None)
        return (c, None, None)

    def _record_claim(self, claimed, res: dict, diff: str) -> dict:
        if claimed is None:
            return res
        claim, why, _ = claimed
        if why is not None:
            res["fleet"] = {"recorded": False, "reason": why}
            return res
        from .fleet import claim as C, ledger as L, manifest
        if not C.is_terminal(res):
            res["fleet"] = {"recorded": False, "claim_id": claim["claim_id"],
                            "reason": "not a final result (attempts left or no attempt used)"}
            return res
        import time
        try:
            fleet = manifest.load(self.manifest_path)
            led = L.Ledger(self.fleet_dir, fleet)
            res["fleet"] = C.record(led, fleet, claim, res, diff=diff, fleet_dir=self.fleet_dir,
                                    workspace_root=self.ws.root, actor=L.actor("mcp"), now=time.time())
        except Exception as e:  # noqa: BLE001 - a recording failure must never hide the verdict from the agent
            res["fleet"] = {"recorded": False, "claim_id": claim["claim_id"],
                            "reason": f"recording failed: {type(e).__name__}: {e}"}
            return res
        if res["fleet"].get("claim_ended") and self._holder is not None and self._holder.claim_id == claim["claim_id"]:
            self._holder.set_claim(None)
        return res

    def verify(self, record: str, trusted: list, max_baseline_failures: int = 0) -> dict:
        from .signing import verify_bundle
        if type(max_baseline_failures) is not int or max_baseline_failures < 0:
            return {"ok": False, "detail": "max_baseline_failures must be a non-negative integer"}
        p = self.ws.resolve(record)
        if not trusted:
            return {"ok": False, "detail": "pin at least one signer fingerprint (trusted=[...]); embedded keys are "
                                           "never trusted on their own"}
        try:
            with open(p, encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError) as e:
            return {"ok": False, "detail": f"cannot read record: {type(e).__name__}"}
        b = data.get("bundle", data) if isinstance(data, dict) else {}
        b = b if isinstance(b, dict) else {}
        ok, msg = verify_bundle(b, [str(t) for t in trusted], max_baseline_failures)
        checks = {"signature_and_pinned_signer": ok}
        if isinstance(data, dict) and isinstance(data.get("inventory"), dict) and isinstance(data.get("plan"), dict):
            # Recompute what the signature covers by hash from the evidence in the run record.
            import hashlib
            from .attest import canonical_json, leaves_for, merkle_root
            inv, pl = data["inventory"], data["plan"]
            inf = data.get("inference") if isinstance(data.get("inference"), list) else []
            try:
                checks["inventory_hash_matches"] = hashlib.sha3_256(canonical_json(inv)).hexdigest() == b.get("inventory_hash")
                checks["plan_hash_matches"] = hashlib.sha3_256(canonical_json(pl)).hexdigest() == b.get("plan_hash")
                leaves = leaves_for(inv, pl, inf if b.get("bundle_version") in ("1.1", "1.2", "1.3", "1.4", "1.5")
                                    else ())
                checks["merkle_root_matches"] = merkle_root(leaves) == b.get("merkle_root")
                if b.get("bundle_version") == "1.5":
                    from .system_gates import system_gates_evidence_problems
                    checks["system_gates_evidence_matches"] = not system_gates_evidence_problems(
                        b, data.get("system_gates_evidence"))
            except (KeyError, TypeError, ValueError):
                checks["record_well_formed"] = False
        ok = all(v is True for v in checks.values())
        return {"ok": ok, "checks": checks, "detail": msg, "verdict": b.get("verdict"),
                "bundle_version": b.get("bundle_version"),
                "note": "signature, pinned signer, and inventory/plan/Merkle hashes recomputed from the record; a format "
                        "1.4 bundle also needs max_baseline_failures >= its tolerated baseline failures; a 1.5 bundle's system "
                        "gates (and a run record's gate evidence) are always checked. Eligibility and "
                        "the other relying-party policy flags are checked by the standalone tools/aegis-verify.py "
                        "(attached to each release)."}

    def explain_hold(self, verdict: str) -> dict:
        return _explain_hold(verdict)

    def _preflight(self, repo: str, w) -> str | None:
        """HOLD reasons that need no attempt: no usable bundle signer, ineligible item, or a dirty git working tree.
        The agent can edit the workspace, so uncommitted changes (for example weakened existing tests) must not become
        the baseline. A run that cannot be signed can never SHIP, so the signer is checked before the gate runs."""
        from .signing import signer_ready
        hint = signer_ready()
        if hint:
            return f"HOLD - signer unavailable: {hint}"
        from .remediate import eligibility as elig
        from .scanner import scan_path
        from .scope import load as load_scope
        scope = load_scope()
        e = elig.check(w, scan_path(repo), scope, False, scope.strategy(w.policy.id, w.language, self.rollout))
        if not e["eligible"]:
            return e["verdict"]
        return self._worktree_hold(repo)

    @staticmethod
    def _worktree_hold(repo: str) -> str | None:
        """HOLD when the git working tree has uncommitted changes (they must not become the baseline)."""
        import subprocess
        try:
            top = subprocess.run(["git", "-C", repo, "rev-parse", "--show-toplevel"], capture_output=True, text=True,
                                 timeout=30, check=False)
            if top.returncode == 0:
                st = subprocess.run(["git", "-C", repo, "status", "--porcelain", "--untracked-files=all", "--", ".",
                                     ":(exclude).aegis"], capture_output=True, text=True, timeout=60, check=False)
                if st.returncode != 0 or st.stdout.strip():
                    return ("HOLD - uncommitted changes in the repository; commit or stash them so the baseline is "
                            "the committed tree")
        except (OSError, subprocess.TimeoutExpired):
            return "HOLD - could not check the git working tree"
        return None

    def preflight(self, path: str = ".") -> dict:
        """The environment checks qualify_patch makes, before any patch is written: bundle signer, eligibility,
        uncommitted changes, dependency resolution (with the sandbox Python check) and the baseline tests. Uses no
        attempt. Every item that is not READY carries hold_kind, explanation, action and next_step."""
        from .remediate.orchestrator import Orchestrator, _hold_fields
        repo = self.ws.resolve(path)
        out = os.path.join(self.out_root, "preflight")
        rep = Orchestrator(None, self._runner(repo), allow_unsandboxed=self.allow_unsandboxed,
                           rollout=self.rollout).preflight(repo, out)
        dirty = self._worktree_hold(repo)
        if dirty:
            for it in rep["items"]:
                if it["verdict"] == "READY":
                    it["verdict"] = dirty
                    it.update(_hold_fields(dirty))
            rep["ready"] = []
        rep["report"] = self.ws.rel(os.path.join(out, "preflight.json"))
        return rep

    # -- fleet planner (read and plan; execution only when the operator started the server with --fleet-execute).
    # Only writer-key ledger kinds are ever written here (actor "<user>/mcp"); operator kinds (confirm, edge
    # decisions, keys, overrides, trust updates) need the operator passphrase at a terminal and have no tool.
    def _fleet(self, fn):
        from .fleet import discover, executor, ledger as L, manifest
        from .fleet.forge import ForgeError
        try:
            fleet = manifest.load(self.manifest_path)
            led = L.Ledger(self.fleet_dir, fleet)
            led.verify()
            return fn(fleet, led)
        except L.LedgerError as e:
            return {"error": f"ledger verification failed: {e}", "error_kind": "ledger"}
        except manifest.ManifestError as e:
            return {"error": str(e), "error_kind": "manifest"}
        except (ForgeError, executor.CheckoutError, discover.DiscoverError, OSError, ValueError, SystemExit) as e:
            return {"error": str(e) or type(e).__name__, "error_kind": "fleet"}

    @staticmethod
    def _capped(items: list) -> tuple[dict, list]:
        return {"total": len(items), "truncated": len(items) > FLEET_LIST_CAP}, items[:FLEET_LIST_CAP]

    def fleet_status(self) -> dict:
        import time
        from .fleet import cli as fc, executor, ledger as L, planner, report
        from .fleet.forge import ForgeError
        from .fleet.state import state_from_ledger

        def run(fleet, led):
            try:
                refreshed = executor.refresh(led, fleet, fc._forge(), L.actor("mcp"))
            except (ForgeError, OSError) as err:
                refreshed = [{"url": "", "error": str(err)}]
            st = state_from_ledger(led.entries(), fleet)
            now = time.time()
            doc = report.status_doc(fleet, st, planner.plan(fleet, st, now), refreshed, now=now)
            lists = ("violations", "blocked_pull_requests", "suggested_edges", "pull_requests")
            for k in lists:
                meta, doc[k] = self._capped(doc[k])
                doc[f"{k}_truncated"] = meta["truncated"]
            doc["truncated"] = any(doc[f"{k}_truncated"] for k in lists)
            return doc
        return self._fleet(run)

    def fleet_plan(self) -> dict:
        import time
        from .fleet import planner, report
        from .fleet.state import state_from_ledger

        def run(fleet, led):
            st = state_from_ledger(led.entries(), fleet)
            doc = report.plan_doc(fleet, st, planner.plan(fleet, st, time.time()))
            meta, doc["actions"] = self._capped(doc["actions"])
            doc["blocked_pull_requests_truncated"] = len(doc["blocked_pull_requests"]) > FLEET_LIST_CAP
            doc["blocked_pull_requests"] = doc["blocked_pull_requests"][:FLEET_LIST_CAP]
            return {**doc, **meta}
        return self._fleet(run)

    def fleet_discover(self) -> dict:
        from .fleet import discover, executor, ledger as L
        from .fleet.state import state_from_ledger

        def run(fleet, led):
            work = os.path.join(self.fleet_dir, "work")
            checkouts = {sid: executor.Checkout(svc, os.path.join(os.path.abspath(work), sid)).path
                         for sid, svc in fleet.services.items()}
            sugg = discover.suggest(fleet, checkouts, state_from_ledger(led.entries(), fleet))
            written = discover.record(led, sugg, L.actor("mcp"))  # edge_suggested only (a writer kind)
            meta, shown = self._capped(sugg)
            return {"suggestions": [{"verifier": s["verifier"], "signer": s["signer"],
                                     "evidence_count": len(s["evidence"])} for s in shown],
                    "recorded": len(written), **meta}
        return self._fleet(run)

    def fleet_claim(self) -> dict:
        import time
        from .fleet import claim as C, ledger as L
        from .remediate.orchestrator import Orchestrator

        def run(fleet, led):
            if self._holder is None:
                self._holder = C.Holder(self.out_root)
            try:
                self._holder.acquire()
            except C.ClaimError as e:
                return {"error": str(e), "error_kind": "claim"}
            def pf(src, out):
                return Orchestrator(None, self._runner(src), allow_unsandboxed=self.allow_unsandboxed,
                                    rollout=self.rollout).preflight(src, out)
            res = C.claim_next(fleet, led, holder=self._holder, fleet_dir=self.fleet_dir, now=time.time(),
                               ttl_s=self.claim_ttl, preflight=pf, actor=L.actor("mcp"))
            if res.get("path"):
                res = {**res, "path": self.ws.rel(res["path"])}
            return res
        return self._fleet(run)

    def fleet_next(self) -> dict:
        import time
        from types import SimpleNamespace
        from . import cli as aegis_cli
        from .fleet import cli as fc, executor, ledger as L, planner
        from .fleet.forge import ForgeError
        from .fleet.state import state_from_ledger
        from .remediate.orchestrator import Budgets
        from .sandbox import SandboxRunner

        def run(fleet, led):
            actor, dry = L.actor("mcp"), not self.fleet_execute
            forge = fc._forge()
            refreshed = executor.refresh(led, fleet, forge, actor)
            actions = planner.plan(fleet, state_from_ledger(led.entries(), fleet), time.time())
            d = fleet.defaults
            o = {"provider": "anthropic", "no_fallbacks": False, "base_url": None, "region": None, "project": None,
                 "model": None, "deps_cache": None, "index_url": None, "no_resolve_deps": False,
                 "require_locked_deps": False, "deps_max_resolve_gib": 2.0, "deps_cache_max_gib": 20.0,
                 "egress_host": []}
            o.update({k: d[k] for k in ("provider", "model", "base_url", "region", "project") if d.get(k)})
            o.update(self.provider)
            a = SimpleNamespace(**o)

            def port(sid):
                # cumulative across calls: one unit per code action that reaches the model, per repo and service
                k = self.budget.fleet_key(fleet.services[sid].repo, sid)
                if self.budget.used_key(k) >= self.budget.max:
                    raise executor.PortRefused(
                        f"MCP fleet budget: {self.budget.max} model runs used for {sid}; an operator can reset "
                        "budgets with `aegis mcp --reset-budgets`")
                self.budget.consume_key(k)
                try:
                    return aegis_cli._make_port(a)
                except BaseException:
                    self.budget.refund_key(k)
                    raise
            results = executor.execute(
                fleet, led, forge, actions, port=port,
                workdir=os.path.join(self.fleet_dir, "work"), dry_run=dry, actor=actor, sandbox=self._runner(),
                budgets=Budgets(patch_attempts=self.budget.max), orchestrator_options={
                    "allow_unsandboxed": self.allow_unsandboxed, **aegis_cli._deps_opts(a)})
            meta, shown = self._capped(results)
            return {"dry_run": dry, "pull_requests": refreshed[:FLEET_LIST_CAP],
                    "pull_requests_truncated": len(refreshed) > FLEET_LIST_CAP, "results": shown, **meta}
        return self._fleet(run)

    def _runner(self, repo: str | None = None):
        from .sandbox import SandboxRunner
        from .sandbox_image import image_for
        image = self.image or image_for(repo)  # else the engine's default sandbox image
        return SandboxRunner(backend=self.sandbox_backend, **({"image": image} if image else {}))

    def _work_item(self, repo: str, work_item: str):
        from .remediate.workitems import plan as plan_items
        from .scanner import scan_path
        items, _ = plan_items(scan_path(repo))
        for w in items:
            if w.id == work_item:
                return w
        raise WorkspaceError(f"unknown work item {work_item!r} (call aegis_plan)")


# ------------------------------------------------------------------ MCP wiring
INSTRUCTIONS = ("Aegis-PQC finds quantum-vulnerable cryptography and verifies hybrid post-quantum migrations. Flow: "
                "aegis_scan -> aegis_plan -> aegis_preflight (no attempt used; work only on READY items) -> aegis_context(work_item) -> write a unified diff and differential tests "
                "-> aegis_qualify_patch (sandboxed tests + patch-derived mutation gate; SHIP is signed with ML-DSA-65) "
                "-> aegis_verify with the signer's pinned fingerprint. Fleet loop: aegis_fleet_claim -> the same flow on "
                "the returned path for each item (results are recorded for you) -> aegis_fleet_claim again until it "
                "returns no claim. Aegis is the verifier: it never accepts a patch the gate does not prove.")


def build_server(tools: AegisTools):
    try:
        from mcp.server.mcpserver import MCPServer
    except ImportError as e:  # SDK 1.x exposes FastMCP under another name; 2.x is required
        raise SystemExit("aegis mcp needs the MCP SDK 2.x: pip install 'aegis-pqc[mcp]'") from e
    srv = MCPServer("aegis-pqc", version=__version__, instructions=INSTRUCTIONS)

    def guarded(fn):
        def call(*a, **k):
            import contextlib
            try:
                with contextlib.redirect_stdout(sys.stderr):  # stdout is the JSON-RPC stream
                    return fn(*a, **k)
            except WorkspaceError as e:
                return {"error": str(e)}
        call.__name__, call.__doc__ = fn.__name__, fn.__doc__
        call.__signature__ = __import__("inspect").signature(fn)
        return call

    @srv.tool()
    @guarded
    def aegis_scan(path: str = ".", limit: int = 50) -> dict:
        """Scan a directory in the workspace for quantum-vulnerable cryptography. Returns counts, the ranked findings
        (stable IDs, confidence, HNDL/TNFL axes) and paths to inventory.json and SARIF."""
        return tools.scan(path, limit)

    @srv.tool()
    @guarded
    def aegis_plan(path: str = ".") -> dict:
        """List migration work items with their eligibility under the pilot scope, and why other findings are not
        planned. Only eligible work items can be qualified."""
        return tools.plan(path)

    @srv.tool()
    @guarded
    def aegis_preflight(path: str = ".") -> dict:
        """Call before writing any patch. Checks, with no model call and no attempt used, what would HOLD every
        submission: bundle signer, eligibility, uncommitted changes, dependency resolution (including the sandbox
        Python version) and the baseline tests. Work only on items marked READY; for the others follow action and
        next_step. Dependency resolution can take minutes the first time."""
        return tools.preflight(path)

    @srv.tool()
    @guarded
    def aegis_context(path: str, work_item: str) -> dict:
        """Everything needed to write the patch for one work item: task, files, allowed paths and dependencies, a
        seed example, the patch and tests JSON schemas, and the requirements the gate enforces."""
        return tools.context(path, work_item)

    @srv.tool()
    @guarded
    def aegis_qualify_patch(path: str, work_item: str, diff: str, test_files: list[dict], rationale: str,
                            new_dependencies: list[dict] | None = None, key_material_changes: list[dict] | None = None,
                            api_preserved: bool = True, covers: dict | None = None, pr_title: str = "",
                            pr_summary: str = "", agent: str = "unknown-agent") -> dict:
        """Submit a unified diff and differential tests for one work item. Aegis applies it with the guarded
        applier, runs the existing and new tests in the --network none sandbox and the patch-derived mutation gate,
        and signs the result. Returns SHIP with the attestation path, or HOLD with deterministic feedback to revise.
        test_files: [{"path", "content"}]. agent: your name (recorded, self-reported). Attempts are budgeted."""
        return tools.qualify_patch(path, work_item, diff, test_files, rationale, new_dependencies,
                                   key_material_changes, api_preserved, covers, pr_title, pr_summary, agent)

    @srv.tool()
    @guarded
    def aegis_verify(record: str, trusted: list[str], max_baseline_failures: int = 0) -> dict:
        """Verify a signed run record or bundle against pinned signer fingerprints (required): the ML-DSA-65
        signature, the pinned signer, and (for a run record) the inventory, plan and Merkle hashes recomputed from its
        evidence. max_baseline_failures (default 0): a format 1.4 bundle, which signs tests that already failed
        before the patch, verifies only when this is at least their count. Eligibility and other policy flags: use
        the standalone tools/aegis-verify.py."""
        return tools.verify(record, trusted, max_baseline_failures)

    @srv.tool()
    @guarded
    def aegis_explain_hold(verdict: str) -> dict:
        """Explain a HOLD verdict and what to do about it."""
        return tools.explain_hold(verdict)

    @srv.tool()
    @guarded
    def aegis_fleet_status() -> dict:
        """Fleet migration status: per-service mode, open code PRs, holds, what blocks the next step, violations and
        unconfirmed suggested trust edges. Refreshes pull request states from the forge and records merged or closed
        PRs in the fleet ledger (writer-key entries pr_merged / pr_closed)."""
        return tools.fleet_status()

    @srv.tool()
    @guarded
    def aegis_fleet_plan() -> dict:
        """The fleet planner's next actions per service (allowed or blocked, with reasons). Read-only."""
        return tools.fleet_plan()

    @srv.tool()
    @guarded
    def aegis_fleet_discover() -> dict:
        """Look for undeclared signer-verifier relationships in the fleet's repositories. Records only unconfirmed
        suggestions; a human operator accepts or rejects them at a terminal."""
        return tools.fleet_discover()

    @srv.tool()
    @guarded
    def aegis_fleet_claim() -> dict:
        """Claim the next fleet service for you to migrate (local mode: no pushes, no pull requests, no Aegis model
        calls). Returns the checkout path and its READY items, or claim null when nothing is left. Fix each item with
        aegis_context and aegis_qualify_patch on that path; Aegis records final results in the signed fleet ledger
        itself. Do not edit the checkout. Call again when every item is done."""
        return tools.fleet_claim()

    @srv.tool()
    @guarded
    def aegis_fleet_next() -> dict:
        """Run the next fleet step. A dry run (no pushes, no model calls) unless the server operator started it with
        --fleet-execute; nothing you pass can change that."""
        return tools.fleet_next()

    return srv


def readiness_line(image: str | None = None, workspace: str | None = None) -> str:
    """One stderr line at start: the bundle signer this server will sign with (or how to create it) and the image."""
    from . import keystore
    from .sandbox_image import default_image, image_for
    try:
        d = keystore.load("aegis.key.json")
        signer = f"signer {keystore.fp(keystore.unb64(d['public_key']))}"
    except keystore.KeyMissing:
        signer = "no bundle signing key: run `aegis setup <repo>` (SHIP needs it)"
    except (KeyError, ValueError) as e:
        signer = f"bundle signing key unreadable ({e}): run `aegis keygen --show`"
    img = image or image_for(workspace) or default_image()
    return f"ready check: {signer}; sandbox image {img} (for the workspace root; chosen per repository)"


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="aegis mcp", description="Aegis-PQC MCP server (stdio)")
    ap.add_argument("--workspace", default=os.getcwd(), help="root every path argument must stay inside (default: cwd)")
    ap.add_argument("--transport", default="stdio", choices=["stdio"])
    ap.add_argument("--sandbox", default="docker", choices=["docker", "none"])
    ap.add_argument("--allow-unsandboxed", action="store_true",
                    help="operator opt-in for --sandbox none (tests then run on the host; never set by the agent)")
    ap.add_argument("--image", default=None, help="sandbox image (default: the engine default)")
    ap.add_argument("--max-attempts", type=int, default=4, help="patch attempts per work item across calls")
    ap.add_argument("--reset-budgets", action="store_true", help="reset attempt budgets and exit")
    ap.add_argument("--rollout", default=None, choices=["staged", "cutover"],
                    help="rollout strategy for Python items (default: from scope, staged in pilot-v3 and v4); server "
                         "configuration only, never a tool argument")
    ap.add_argument("--fleet-execute", action="store_true",
                    help="let aegis_fleet_next execute (push branches, call the model); default is a dry run. "
                         "Operator opt-in, never a tool argument")
    ap.add_argument("--manifest", default="aegis-fleet.toml", help="fleet manifest, relative to --workspace")
    ap.add_argument("--fleet-dir", default=".aegis-fleet", help="fleet ledger directory, relative to --workspace")
    ap.add_argument("--claim-ttl", type=int, default=14400,
                    help="seconds before an aegis_fleet_claim claim expires (operator setting, default 4 hours)")
    ap.add_argument("--provider", default=None, choices=_cli_provider_choices(),
                    help="model provider for --fleet-execute (default: the manifest's, else anthropic)")
    for f in ("model", "base-url", "region", "project"):
        ap.add_argument(f"--{f}", default=None, help=f"model {f} for --fleet-execute")
    a = ap.parse_args(argv)
    logging.basicConfig(stream=sys.stderr, level=logging.INFO, format="aegis-mcp %(levelname)s %(message)s")
    logging.getLogger("aegis-mcp").info(readiness_line(a.image, a.workspace))
    if a.reset_budgets:
        Budget(a.max_attempts).reset()
        print("attempt budgets reset", file=sys.stderr)
        return 0
    if a.sandbox == "none" and not a.allow_unsandboxed:
        print("--sandbox none needs --allow-unsandboxed (operator opt-in)", file=sys.stderr)
        return 2
    try:
        tools = AegisTools(a.workspace, a.sandbox, a.image, a.max_attempts, a.allow_unsandboxed, rollout=a.rollout,
                           fleet_execute=a.fleet_execute, manifest=a.manifest, fleet_dir=a.fleet_dir,
                           claim_ttl=a.claim_ttl,
                           provider={k: v for k, v in (("provider", a.provider), ("model", a.model),
                                                       ("base_url", a.base_url), ("region", a.region),
                                                       ("project", a.project)) if v})
    except WorkspaceError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    log.info("workspace %s, sandbox %s", tools.ws.root, a.sandbox)
    build_server(tools).run(a.transport)
    return 0
