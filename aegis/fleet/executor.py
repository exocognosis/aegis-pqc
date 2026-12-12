"""Fleet executor: turns planner actions into pull requests and ledger entries (fleet planner design, sections 3-6).

`next_actions` folds the ledger and plans. `execute` performs allowed actions (dry run by default: no push, no pull request,
no model call; it still clones or fetches into the work directory to count work items). `refresh` (also run by the
`next` and `status` commands, dry run included) asks the forge about known pull requests and may record `pr_merged` /
`pr_closed` writer entries. `confirm`, `override`, `edge_accept` and `edge_reject` append operator-only entries (one
passphrase prompt each), as does `graph_ack`. Writer entries (`pr_opened`, `pr_merged`, `pr_closed`, `hold`) use the caller's `actor`.

Work directory: `<workdir>/<service>` is that service's clone (several services of a monorepo get a clone each),
reset to the origin default branch before every action; `<workdir>/runs/<service>` holds the orchestrator output;
`<workdir>/peer-keys/<service>.json` holds peer-key files for verifiers without `peer_keys_config`. A service's
`path`, and the `file` of its `mode_config` / `peer_keys_config`, are relative to the repository root.

Branches are leased: a re-push passes the `head_sha` of the latest `pr_opened` recorded for that branch as the
expected remote sha (none recorded, or the fetched remote no longer has the branch: it must not exist), so a branch
someone else moved is never overwritten (`{"conflict": ...}`, nothing recorded). Before any model call, a code action
checks for an open pull request the ledger does not know or a remote branch other than the recorded head (a crash
after push or after `create_pr`): it is adopted (PR found or created, `pr_opened` recorded, no model call) only when
this work directory's local branch equals the remote one, or the remote equals the recorded head; otherwise conflict.
A SHIP whose push or pull request then fails is kept (`runs/<service>/fleet-shipped.json` marks the run record and
tree with the checkout HEAD it ran on): the next run on the same HEAD retries only the push and pull request, with no
model call and outside the max_repos cap; a moved HEAD discards it and runs normally.
Pushed paths are those the run record names for SHIPped items (patch diff, new tests, helper, bundle) that the tree
diff confirms; a tree change outside that list is a HOLD and nothing is pushed. Any failure after the model ran
and before the push (a deletion, a recorded file missing from the tree, a symlink on a path) is a HOLD on the repo
head too, so the model is not paid for again until the head moves.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess

from ..attest import canonical_json
from . import config_edit, keys, planner
from .manifest import graph_sha3
from .forge import _GIT_SAFE, ForgeConflict, ForgeError, _run
from .state import MODES, rank, state_from_ledger

_HEX64 = re.compile(r"[0-9a-f]{64}")
_JUNK_DIRS = frozenset({".git", "__pycache__", ".pytest_cache", ".mypy_cache", ".venv", "node_modules", "target"})
MODE_VAR = "AEGIS_PQC_SIGNATURE_MODE"
SHIPPED_FILE = "fleet-shipped.json"  # in runs/<service>: {head, path, record} of a SHIP not yet in a recorded PR
MERGE_CHECK = "Run `aegis fleet plan` immediately before merging; do not merge if this step is blocked."


class CheckoutError(RuntimeError):
    pass


class PortRefused(RuntimeError):
    """Raised by a port factory to refuse a code action before any model call (the MCP server's cumulative budget).
    The action's result is {"error": message, "error_kind": "budget"}; nothing is recorded."""


# ---------------------------------------------------------------- planning and refresh

def next_actions(fleet, ledger, now):
    """Verify the ledger, fold it, and plan. No forge call (refresh is separate)."""
    ledger.verify()
    return planner.plan(fleet, state_from_ledger(ledger.entries(), fleet), now)


def refresh(ledger, fleet, forge, actor=None):
    """For each pull request opened and not yet merged or closed, ask the forge; record merged / closed.
    Returns [{"url", "state"}] for every pull request checked ({"url", "error"} when the forge failed).
    actor: for the writer entries (default: the OS user plus "cli")."""
    ledger.verify()
    if actor is None:
        from .ledger import actor as make_actor
        actor = make_actor("cli")
    out = []
    for url in _unsettled(ledger.entries()):
        try:
            state = forge.pr_state(url)
        except (ForgeError, ValueError) as err:
            out.append({"url": url, "error": str(err)})
            continue
        if state in ("merged", "closed"):
            # re-checked under the ledger lock: a concurrent refresh may have recorded it meanwhile
            ledger.append(f"pr_{state}", {"url": url}, actor, skip_if=lambda es, u=url: u not in _unsettled(es))
        out.append({"url": url, "state": state})
    return out


def _unsettled(entries):
    """URLs of pull requests opened (latest pr_opened) with no pr_merged / pr_closed after, in opening order."""
    last_open, terminal = {}, {}
    for e in entries:
        url = (e.get("data") or {}).get("url")
        if e["kind"] == "pr_opened":
            last_open[url] = e["seq"]
        elif e["kind"] in ("pr_merged", "pr_closed"):
            terminal[url] = e["seq"]
    return [u for u, seq in sorted(last_open.items(), key=lambda kv: kv[1]) if terminal.get(u, -1) < seq]


# ---------------------------------------------------------------- CI on open pull requests (roadmap 1.4)

CI_DIR = "ci"                 # <workdir>/ci/<service>.json: {pr url: {"fixed_heads": [sha, ...]}}
CI_LOG_BUDGET = 6000          # characters of failed-check log fed back to the model, across all failed checks
DEFAULT_CI_ATTEMPTS = 2       # CI-driven fixes per pull request


def _open_code_prs(entries):
    """{url: latest pr_opened data} for code pull requests not yet merged or closed."""
    open_urls = set(_unsettled(entries))
    found = {}
    for e in entries:
        d = e.get("data") or {}
        if e["kind"] == "pr_opened" and d.get("kind") == "code" and d.get("url") in open_urls:
            found[d["url"]] = d
    return found


def ci_feedback(forge, url, failed, budget=CI_LOG_BUDGET) -> str:
    """The failed checks' names and the tail of each failed-step log, capped at `budget` characters in total."""
    names = ", ".join(str(c.get("name")) for c in failed) or "(unnamed)"
    parts, left = [f"Failed checks: {names}"], budget
    share = max(500, budget // max(1, len(failed)))
    for c in failed:
        try:
            log = forge.failed_log(url, c) or ""
        except (ForgeError, ValueError) as err:
            log = f"(log unavailable: {err})"
        tail = log[-min(share, left):] if log else "(no log)"
        left -= len(tail)
        parts.append(f"--- {c.get('name')} ---\n{tail}")
        if left <= 0:
            break
    return "\n".join(parts)


def _ci_state(workdir, sid):
    import json
    try:
        with open(os.path.join(workdir, CI_DIR, f"{sid}.json"), encoding="utf-8") as f:
            s = json.load(f)
        return s if isinstance(s, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_ci_state(workdir, sid, state):
    d = os.path.join(workdir, CI_DIR)
    os.makedirs(d, exist_ok=True)
    tmp = os.path.join(d, f".{sid}.json.tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(canonical_json(state).decode())
    os.replace(tmp, os.path.join(d, f"{sid}.json"))


def ci(fleet, ledger, forge, *, port, workdir, dry_run: bool = True, actor, sandbox=None, budgets=None,
       orchestrator_options: dict | None = None, max_attempts: int = DEFAULT_CI_ATTEMPTS,
       max_repos: int | None = None):
    """For each open code pull request, ask CI about its recorded head. A failure is fed back: the service is
    remediated again from its base with the failed-check logs as the first patch attempt's feedback, and the result is
    lease-pushed to the same branch (the pull request updates; a new pr_opened records the new head). Every gate
    still applies; a HOLD is recorded like any code action's.

    Bounded: one fix per failing head, at most `max_attempts` fixes per pull request (local state in
    <workdir>/ci/). CI that ran on a head the ledger did not record (someone else pushed) is never acted on.
    Each fix is a model run and counts against max_repos (default: the manifest's max_repos_per_run); the caller
    passes what is left to execute(). A dry run reports estimated_model_calls per fix, like a code action.
    Returns one result per pull request: {"service", "pr", "ci", ...}."""
    from ..remediate.orchestrator import Budgets
    ledger.verify()
    workdir = os.path.abspath(workdir)
    run = _Run(fleet, ledger, forge, port, workdir, actor, sandbox, budgets or Budgets(),
               dict(orchestrator_options or {}))
    cap = max_repos if max_repos is not None else fleet.defaults.get("max_repos_per_run", 5)
    results = []
    for url, data in _open_code_prs(ledger.entries()).items():
        sid = data.get("service")
        res = {"service": sid, "pr": url}
        if sid not in fleet.services:
            res["skipped"] = "service not in the manifest"; results.append(res); continue
        try:
            checks = forge.pr_checks(url)
        except (ForgeError, ValueError) as err:
            res["error"] = f"{type(err).__name__}: {err}"; results.append(res); continue
        res["ci"] = checks["state"]
        if checks["state"] != "failure":
            results.append(res); continue
        head = data.get("head_sha")
        if checks.get("head_sha") and head and checks["head_sha"] != head:
            res["skipped"] = "CI ran on a head this ledger did not record; not acting on someone else's push"
            results.append(res); continue
        state = _ci_state(workdir, sid)
        st = state.setdefault(url, {"fixed_heads": []})
        if head in st["fixed_heads"]:
            res["skipped"] = "this failing head was already fed back"; results.append(res); continue
        if len(st["fixed_heads"]) >= max_attempts:
            res["exhausted"] = f"{len(st['fixed_heads'])}/{max_attempts} CI fixes used; needs a human"
            results.append(res); continue
        res["failed_checks"] = [c.get("name") for c in checks["failed"]]
        if run.model_runs >= cap:
            res["deferred"] = f"max_repos cap ({cap}) reached for this run"; results.append(res); continue
        run.model_runs += 1
        res["model_run"] = True
        if dry_run:
            svc = fleet.services[sid]
            n = _eligible_items(os.path.join(workdir, sid, svc.path), run.options.get("scope")) \
                if os.path.isdir(os.path.join(workdir, sid)) else 1
            per_item = run.budgets.patch_attempts + run.budgets.test_attempts + 1
            res.update(dry_run=True, would="remediate with the failed-check logs and update the pull request",
                       estimated_model_calls=max(1, n) * per_item)
            results.append(res); continue
        svc = fleet.services[sid]
        try:
            feedback = ci_feedback(forge, url, checks["failed"])
            st["fixed_heads"].append(head)
            _save_ci_state(workdir, sid, state)  # counted before the model runs: a crash never grants a free attempt
            co = run._checkout(svc)
            run.options = {**run.options, "ci_feedback": feedback}
            res.update(run._remediate(svc, co, co.subdir(svc.path), data["branch"]))
        except PortRefused as err:
            res.update(error=str(err), error_kind="budget")
        except ForgeConflict as err:
            res["conflict"] = str(err)
        except (ForgeError, CheckoutError, OSError, ValueError) as err:
            res["error"] = f"{type(err).__name__}: {err}"
        results.append(res)
    return results


# ---------------------------------------------------------------- operator entries

def confirm(ledger, fleet, service, mode, *, manual: bool, peer_keys_sha3: str | None, now, actor):
    """Record what the operator says is deployed (`mode_confirmed`). Never refuses a truthful report: a downgrade,
    or a step the plan does not allow now, is recorded with out_of_order true. A non-Python service is always manual."""
    svc = fleet.services.get(service)
    if svc is None:
        raise ValueError(f"unknown service {service!r}")
    if mode not in MODES:
        raise ValueError(f"mode must be one of {list(MODES)}")
    if peer_keys_sha3 is not None:
        peer_keys_sha3 = str(peer_keys_sha3).lower()
        if not _HEX64.fullmatch(peer_keys_sha3):
            raise ValueError("peer_keys_sha3 must be 64 hex characters")
    ledger.verify()
    state = state_from_ledger(ledger.entries(), fleet)
    current = state.modes.get(service, ("classical", None))[0]
    if rank(mode) < rank(current):
        out_of_order = True
    elif mode == current:
        out_of_order = False
    else:
        step = [a for a in planner.plan(fleet, state, now)
                if a.service == service and a.kind == "mode" and a.target_mode == mode]
        out_of_order = not (step and step[0].allowed)
    data = {"service": service, "mode": mode, "manual": bool(manual) or svc.language.lower() != "python",
            "peer_keys_sha3": peer_keys_sha3, "out_of_order": out_of_order}
    return ledger.append("mode_confirmed", data, actor)


def graph_ack(ledger, actor):
    """Acknowledge the current manifest graph (`graph_ack`, operator-only). Returns the entry, or None when the graph
    is already the acknowledged one (latest genesis / trust_update / graph_ack; nothing written, no prompt)."""
    ledger.verify()
    current = graph_sha3(ledger.fleet)
    if state_from_ledger(ledger.entries(), ledger.fleet).graph_sha3 == current:
        return None
    return ledger.append("graph_ack", {"graph_sha3": current}, actor)


def override(ledger, signer, reason, actor):
    """Record an `external_verifiers = "unknown"` override for `signer`, with the operator's reason."""
    _signer(ledger.fleet, signer)
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError("an override needs a non-empty reason")
    return ledger.append("override", {"signer": signer, "what": "external-verifiers", "reason": reason.strip()}, actor)


def edge_accept(ledger, verifier, signer, actor):
    return _edge(ledger, "edge_confirmed", verifier, signer, actor)


def edge_reject(ledger, verifier, signer, actor):
    return _edge(ledger, "edge_rejected", verifier, signer, actor)


def _edge(ledger, kind, verifier, signer, actor):
    # A verifier outside the manifest is allowed: rejecting such a suggested edge is how it stops blocking its signer.
    _signer(ledger.fleet, signer)
    if not isinstance(verifier, str) or not verifier:
        raise ValueError("verifier must be a non-empty string")
    return ledger.append(kind, {"verifier": verifier, "signer": signer}, actor)


def _signer(fleet, sid):
    svc = fleet.services.get(sid)
    if svc is None or "signer" not in svc.roles:
        raise ValueError(f"{sid!r} is not a signer in the manifest")


# ---------------------------------------------------------------- execute

def execute(fleet, ledger, forge, actions, *, port, workdir, dry_run: bool = True, max_repos: int | None = None,
            actor, sandbox=None, budgets=None, orchestrator_options: dict | None = None):
    """Perform `actions` in order; one result dict per action (service, kind, target_mode, plus the outcome).

    port: a model port, or a factory `service id -> port` (called once per code action that runs, never in a dry run;
    it may raise PortRefused to refuse that action).
    sandbox: a SandboxRunner (default: docker). budgets: orchestrator Budgets (default: Budgets()).
    orchestrator_options: extra Orchestrator keyword arguments (allow_unsandboxed, deps options, scope, ...).
    max_repos: code actions that may reach the model in this run (default: the manifest's max_repos_per_run).
    """
    from ..remediate.orchestrator import Budgets
    ledger.verify()
    run = _Run(fleet, ledger, forge, port, os.path.abspath(workdir), actor, sandbox, budgets or Budgets(),
               dict(orchestrator_options or {}))
    cap = max_repos if max_repos is not None else fleet.defaults.get("max_repos_per_run", 5)
    results = []
    for a in actions:
        res = {"service": a.service, "kind": a.kind, "target_mode": a.target_mode}
        if dry_run:
            res["dry_run"] = True
        if a.kind == "violation":
            res["violation"] = list(a.blocked_by)
        elif a.blocked_by:
            res["blocked"] = list(a.blocked_by)
        else:
            try:
                if a.kind == "code":
                    res.update(run.code(a.service, dry_run, cap))
                elif a.kind == "mode":
                    res.update(run.mode(a.service, a.target_mode, dry_run))
                elif a.kind == "peer_keys":
                    res.update(run.peer_keys(a.service, dry_run))
                else:
                    res["error"] = f"unknown action kind {a.kind!r}"
            except PortRefused as err:
                res.update(error=str(err), error_kind="budget")
            except ForgeConflict as err:
                res["conflict"] = str(err)
            except (ForgeError, CheckoutError, OSError, ValueError) as err:
                res["error"] = f"{type(err).__name__}: {err}"
        results.append(res)
    return results


class _Run:
    def __init__(self, fleet, ledger, forge, port, workdir, actor, sandbox, budgets, options):
        self.fleet, self.ledger, self.forge, self.port = fleet, ledger, forge, port
        self.workdir, self.actor, self.sandbox, self.budgets, self.options = workdir, actor, sandbox, budgets, options
        self.model_runs = 0

    # -- shared

    def _state(self):
        return state_from_ledger(self.ledger.entries(), self.fleet)

    def _recorded(self, branch):
        """The latest pr_opened data recorded for `branch` (branch names carry the service id), or None."""
        found = None
        for e in self.ledger.entries():
            if e["kind"] == "pr_opened" and (e.get("data") or {}).get("branch") == branch:
                found = e["data"]
        return found

    def _record(self, svc, kind, url, branch, head, mode=None):
        data = {"service": svc.id, "kind": kind, "url": url, "branch": branch}
        if mode is not None:
            data["mode"] = mode
        if head:
            data["head_sha"] = head
        self.ledger.append("pr_opened", data, self.actor)

    def _push_and_open(self, svc, co, kind, branch, paths, message, title, body, mode=None):
        """Lease-push `paths`, then find or create the PR and record it. Returns the result fields."""
        prev = self._recorded(branch)
        # the fetched remote lacks the branch (merged and deleted): a recorded sha is stale, the branch must not exist
        lease = (prev or {}).get("head_sha") if co.remote_sha(branch) else None
        head = self.forge.push_branch(co.path, branch, message, paths, lease)
        found = self.forge.find_pr(svc.repo, branch)
        url = found["url"] if found else self.forge.create_pr(svc.repo, branch, co.base, title, body)
        self._record(svc, kind, url, branch, head, mode)
        return {"pr": url, "branch": branch, "head_sha": head}

    def _checkout(self, svc):
        return _Checkout(svc, os.path.join(self.workdir, svc.id))

    def _port(self, sid):
        p = self.port
        if callable(p) and not hasattr(p, "propose_patch"):
            return p(sid)
        return p

    # -- code

    def code(self, sid, dry_run, cap):
        svc = self.fleet.services[sid]
        branch = f"aegis/{sid}/pqc-staged"
        out = {"repo": svc.repo, "branch": branch}
        co = self._checkout(svc)
        hold = self._state().holds.get(sid)
        if hold and hold.get("head") and hold["head"] == co.head:
            return {**out, "skipped": "repo unchanged since hold"}
        if not dry_run:
            recovered = self._recover(svc, co, branch)
            if recovered is not None:
                return {**out, **recovered}
            saved = self._saved_ship(svc, co)
            if saved is not None:  # a SHIP whose push or PR failed: retry only that (no model call, not capped)
                return {**out, **self._ship(svc, co, co.subdir(svc.path), branch, saved), "reused_run": True}
        if self.model_runs >= cap:
            return {**out, "deferred": f"max_repos cap ({cap}) reached for this run"}
        self.model_runs += 1
        src = co.subdir(svc.path)
        if dry_run:
            n = _eligible_items(src, self.options.get("scope"))
            per_item = self.budgets.patch_attempts + self.budgets.test_attempts + 1
            return {**out, "eligible_items": n, "estimated_model_calls": n * per_item}
        return {**out, **self._remediate(svc, co, src, branch)}

    def _recover(self, svc, co, branch):
        """Before any model call: an open PR the ledger does not know, or a remote branch other than the recorded
        head (a crash after push or after create_pr). Adopted only with proof that this work directory pushed it
        (local branch == remote, or remote == the recorded head_sha); otherwise a conflict. None: run normally."""
        prev_head = (self._recorded(branch) or {}).get("head_sha")
        remote = co.remote_sha(branch)
        found = self.forge.find_pr(svc.repo, branch)
        if not found and (remote is None or remote == prev_head):
            return None
        if not remote or remote not in (co.local_sha(branch), prev_head):
            return {"conflict": f"remote branch {branch} exists but was not pushed from this work directory "
                                f"(or moved since); delete it or record it, then retry"}
        if found:
            url = found["url"]
        else:
            ship, held = _last_run(os.path.join(self.workdir, "runs", svc.id))
            url = self.forge.create_pr(svc.repo, branch, co.base, f"Aegis PQC: staged hybrid signatures ({svc.id})",
                                       _code_body(svc, ship, held))
        self._record(svc, "code", url, branch, remote)
        try:  # the pushed branch is now a recorded PR: a saved SHIP of it must not be pushed again
            os.unlink(os.path.join(self._run_dir(svc), SHIPPED_FILE))
        except FileNotFoundError:
            pass
        return {"pr": url, "head_sha": remote, "existing": True}

    def _remediate(self, svc, co, src, branch):
        from ..remediate.orchestrator import Orchestrator
        from ..sandbox import SandboxRunner
        port = self._port(svc.id)  # may raise PortRefused: before the last run's output is removed
        run_dir = self._run_dir(svc)
        if os.path.exists(run_dir):
            shutil.rmtree(run_dir)
        opts = {"rollout": "staged", **self.options}
        o = Orchestrator(port, self.sandbox or SandboxRunner(backend="docker"), self.budgets, **opts)
        return self._ship(svc, co, src, branch, o.run(src, run_dir))

    def _run_dir(self, svc):
        return os.path.join(self.workdir, "runs", svc.id)

    def _saved_ship(self, svc, co):
        """The run record of an earlier SHIP on this very checkout HEAD whose push or pull request failed (its
        SHIPPED_FILE is still there, next to the run's tree), or None. One for another HEAD or path is discarded with
        its run directory."""
        import json
        run_dir = self._run_dir(svc)
        try:
            with open(os.path.join(run_dir, SHIPPED_FILE), encoding="utf-8") as f:
                mark = json.load(f)
        except FileNotFoundError:
            return None
        except (OSError, ValueError):
            mark = None
        rec = mark.get("record") if isinstance(mark, dict) else None
        if (mark and mark.get("head") == co.head and mark.get("path") == svc.path and isinstance(rec, dict)
                and isinstance(rec.get("items"), list) and os.path.isdir(os.path.join(run_dir, "tree"))):
            return rec
        shutil.rmtree(run_dir, ignore_errors=True)
        return None

    def _ship(self, svc, co, src, branch, rec):
        """Turn a run record (and its tree under the run directory) into a hold, or a push and a pull request."""
        run_dir = self._run_dir(svc)
        items = rec["items"]
        ship = [it for it in items if it["verdict"] == "SHIP"]
        held = [f"{it['id']} ({it['directory'] or '.'}): {it['verdict']}" for it in items if it["verdict"] != "SHIP"]
        if not items:
            held = ["no work items found"]
        # a self-verifying signer is a verifier of itself (section 3): an unpatched verify path holds it too
        verifies = "verifier" in svc.roles or svc.self_verifies
        if not ship or (verifies and held):
            return self._hold(svc, co, held)
        # The model has been paid for from here on: a failure to turn the shipped tree into pushable files is a
        # HOLD on this repo head (retried only once the head moves), never a bare error that re-runs the model.
        # Push and pull-request failures stay errors: they are transient or need a person, not a new head.
        tree = os.path.join(run_dir, "tree")
        try:
            changed, expected = _changed_files(src, tree), _record_paths(ship)
            stray = sorted(changed - expected)
            if stray:
                return self._hold(svc, co, [f"shipped tree changes files outside the run record: "
                                            f"{', '.join(stray[:10])}"])
            rels = changed & expected
            paths = []
            for rel in sorted(rels):
                if not os.path.isfile(os.path.join(tree, rel)):
                    raise CheckoutError(f"shipped file missing from the run tree: {rel}")
                paths.append(co.safe_rel(os.path.join(svc.path, rel)))
            for rel, path in zip(sorted(rels), paths):
                dst = os.path.join(co.path, path)
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.copy2(os.path.join(tree, rel), dst)
        except (CheckoutError, ValueError, OSError) as err:
            return self._hold(svc, co, [f"shipped tree cannot be pushed: {err}"])
        body = _code_body(svc, ship, held)
        # Until the pull request is recorded, the marker keeps this SHIP for a retry on the same HEAD: a push or
        # pull-request failure then costs no second model run (_saved_ship).
        marker = os.path.join(run_dir, SHIPPED_FILE)
        with open(marker, "w", encoding="utf-8") as f:
            f.write(canonical_json({"head": co.head, "path": svc.path, "record": {"items": items}}).decode())
        res = self._push_and_open(svc, co, "code", branch, paths, f"aegis: staged PQC hybrid signatures for {svc.id}",
                                  f"Aegis PQC: staged hybrid signatures ({svc.id})", body)
        os.unlink(marker)
        res["shipped"] = [it["id"] for it in ship]
        if held:
            res["held_items"] = held
        return res

    def _hold(self, svc, co, reasons):
        self.ledger.append("hold", {"service": svc.id, "reasons": reasons, "head": co.head}, self.actor)
        return {"hold": reasons}

    # -- mode

    def mode(self, sid, mode, dry_run):
        svc = self.fleet.services[sid]
        branch = f"aegis/{sid}/pqc-mode-{mode}"
        checklist = (f"set {MODE_VAR}={mode} for {sid} and deploy it, then run `aegis fleet confirm {sid} {mode}`")
        if not svc.mode_config:
            return {"would": "checklist"} if dry_run else {"checklist": checklist}
        co = self._checkout(svc)
        rel = co.safe_rel(svc.mode_config["file"])
        full = os.path.join(co.path, rel)
        editable = config_edit.set_key(full, svc.mode_config["key"], mode, root=co.path)
        if dry_run:
            if editable:
                co.restore(rel)  # the edit was only a check (set_key leaves the file untouched when it refuses)
            return {"would": "pr", "repo": svc.repo, "branch": branch} if editable else {"would": "checklist"}
        if not editable:
            return {"checklist": f"{checklist} (could not edit {svc.mode_config['key']} in {rel} safely)"}
        with open(full, "rb") as f:
            content = f.read()
        title = f"Aegis PQC: set {sid} to {mode}"
        body = (f"Sets `{svc.mode_config['key']}` in `{rel}` to `{mode}`.\n\n{MERGE_CHECK}\n\nMerging does not record "
                f"the change: after it is deployed, run `aegis fleet confirm {sid} {mode}`.")
        return self._config_pr(svc, co, "mode", branch, rel, content, title, body, mode)

    # -- peer keys

    def peer_keys(self, sid, dry_run):
        svc = self.fleet.services[sid]
        mapping = keys.peer_keys(self.fleet, self._state(), sid)
        content = canonical_json(mapping)
        sha = hashlib.sha3_256(content).hexdigest()
        if not svc.peer_keys_config:
            path = os.path.join(self.workdir, "peer-keys", f"{sid}.json")
            if dry_run:
                return {"would": "file", "path": path, "peer_keys_sha3": sha}
            os.makedirs(os.path.dirname(path), exist_ok=True)
            return {"written": path, "peer_keys_sha3": keys.write_peer_keys(path, mapping)}
        branch = f"aegis/{sid}/pqc-peer-keys"
        if dry_run:
            return {"would": "pr", "repo": svc.repo, "branch": branch, "peer_keys_sha3": sha}
        co = self._checkout(svc)
        rel = co.safe_rel(svc.peer_keys_config["file"])
        full = os.path.join(co.path, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        written = keys.write_peer_keys(full, mapping)
        title = f"Aegis PQC: peer keys for {sid}"
        body = (f"Writes the `AEGIS_PQC_PEER_KEYS` file `{rel}` ({len(mapping)} key(s)), SHA3-256 `{written}`.\n\n"
                f"{MERGE_CHECK}\n\nAfter it is deployed, run `aegis fleet confirm {sid} <mode> --peer-keys {written}`.")
        res = self._config_pr(svc, co, "peer_keys", branch, rel, content, title, body)
        res["peer_keys_sha3"] = written
        return res

    def _config_pr(self, svc, co, kind, branch, rel, content, title, body, mode=None):
        """One-file config PR. Nothing to change on the default branch: no PR. The remote branch already carrying
        this content: no push (the found or created PR is recorded only if the ledger lacks it)."""
        if not co.changed(rel):
            return {"unchanged": f"{rel} on {co.base} already has this content; nothing to open"}
        remote = co.remote_sha(branch)
        if remote and co.remote_file(branch, rel) == content:
            found = self.forge.find_pr(svc.repo, branch)
            url = found["url"] if found else self.forge.create_pr(svc.repo, branch, co.base, title, body)
            prev = self._recorded(branch)
            if not (found and prev and prev.get("url") == url and prev.get("head_sha") == remote):
                self._record(svc, kind, url, branch, remote, mode)
            return {"pr": url, "branch": branch, "head_sha": remote}
        return self._push_and_open(svc, co, kind, branch, [rel], f"aegis: {title[len('Aegis PQC: '):]}", title, body,
                                   mode)


# ---------------------------------------------------------------- checkout

class _Checkout:
    """A clone of `svc.repo` at `path`, fetched and reset to the origin default branch (untracked files removed)."""

    def __init__(self, svc, path):
        self.path = path
        if os.path.isdir(os.path.join(path, ".git")):
            url = self._git("config", "--get", "remote.origin.url").strip()
            if url != svc.repo:
                raise CheckoutError(f"{path} is a clone of {url!r}, not {svc.repo!r}")
            self._git("fetch", "--prune", "origin")
        elif os.path.exists(path):
            raise CheckoutError(f"{path} exists and is not a git checkout")
        else:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            _run(["git", *_GIT_SAFE, "clone", "--quiet", "--", svc.repo, path])
        try:
            ref = self._git("symbolic-ref", "--short", "refs/remotes/origin/HEAD").strip()
            self.base = ref.split("/", 1)[1] if ref.startswith("origin/") else "main"
        except ForgeError:
            self.base = "main"
        self._git("checkout", "--quiet", "-f", "-B", self.base, f"origin/{self.base}")
        self._git("clean", "-ffdxq")
        self.head = self._git("rev-parse", "HEAD").strip()

    def _git(self, *args):
        return _run(["git", "-C", self.path, *_GIT_SAFE, *args])

    def safe_rel(self, rel):
        """Normalise a repository-relative path; refuse absolute paths, `..`, and symlinks on the way."""
        if not isinstance(rel, str) or not rel or os.path.isabs(rel) or "\0" in rel:
            raise ValueError(f"bad repository path: {rel!r}")
        parts = [p for p in rel.replace("\\", "/").split("/") if p not in ("", ".")]
        if not parts or ".." in parts or parts[0] == ".git":
            raise ValueError(f"bad repository path: {rel!r}")
        cur = self.path
        for p in parts:
            cur = os.path.join(cur, p)
            if os.path.islink(cur):
                raise ValueError(f"symlink in repository path refused: {rel!r}")
        return "/".join(parts)

    def subdir(self, rel):
        return self.path if rel in ("", ".") else os.path.join(self.path, self.safe_rel(rel))

    def remote_sha(self, branch):
        try:
            return self._git("rev-parse", "--verify", "--quiet", f"refs/remotes/origin/{branch}").strip() or None
        except ForgeError:
            return None

    def local_sha(self, branch):
        try:
            return self._git("rev-parse", "--verify", "--quiet", f"refs/heads/{branch}").strip() or None
        except ForgeError:
            return None

    def restore(self, rel):
        self._git("checkout", "--quiet", "--", rel)

    def remote_file(self, branch, rel):
        try:
            return _run_bytes(["git", "-C", self.path, *_GIT_SAFE, "show", f"refs/remotes/origin/{branch}:{rel}"])
        except ForgeError:
            return None

    def changed(self, rel):
        return bool(self._git("status", "--porcelain", "--", rel).strip())


Checkout = _Checkout  # public name for the CLI (`fleet discover` clones the same way)


def _run_bytes(argv):
    try:
        p = subprocess.run(argv, shell=False, check=False, capture_output=True, timeout=120)
    except subprocess.TimeoutExpired as e:
        raise ForgeError(f"{argv[0]} timed out") from e
    if p.returncode != 0:
        raise ForgeError(f"{argv[0]} failed ({p.returncode})")
    return p.stdout


# ---------------------------------------------------------------- helpers

def _files(root):
    out = {}
    top_mcp = os.path.join(root, ".aegis", "mcp")
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in _JUNK_DIRS and os.path.join(dp, d) != top_mcp]
        for f in fns:
            if not f.endswith(".pyc"):
                full = os.path.join(dp, f)
                out[os.path.relpath(full, root).replace(os.sep, "/")] = full
    return out


def _same(a, b):
    with open(a, "rb") as fa, open(b, "rb") as fb:
        return fa.read() == fb.read()


def _changed_files(pristine, shipped):
    """Files the orchestrator added or changed (relative to the service path). A deletion is refused."""
    before, after = _files(pristine), _files(shipped)
    gone = sorted(set(before) - set(after))
    if gone:
        raise CheckoutError(f"shipped tree deletes files, which fleet pull requests do not support: {gone[:5]}")
    return {rel for rel, p in after.items() if rel not in before or not _same(before[rel], p)}


def _diff_paths(diff):
    out = set()
    for line in (diff or "").splitlines():
        if line.startswith(("--- ", "+++ ")):
            p = line[4:].split("\t")[0].strip()
            if p != "/dev/null":
                out.add(p[2:] if p.startswith(("a/", "b/")) else p)
    return out


def _record_paths(ship):
    """Every path the run record says the SHIPped items changed: patch (and dependency) diff, new tests, the rollout
    helper, the attestation bundle."""
    out = set()
    for it in ship:
        out |= _diff_paths(it.get("applied_diff"))
        out |= set((it.get("gate") or {}).get("new_tests") or [])
        if it.get("rollout_helper"):
            out.add(it["rollout_helper"])
        out.add(f".aegis/attestations/{it['id']}.json")
    return out


def _last_run(run_dir):
    """(SHIP items, held reasons) of the run record left in run_dir, for a PR body after a crash; empty if none."""
    import json
    try:
        with open(os.path.join(run_dir, "remediation-run.json"), encoding="utf-8") as f:
            items = json.load(f).get("items") or []
    except (OSError, ValueError):
        return [], []
    return ([it for it in items if it.get("verdict") == "SHIP"],
            [f"{it['id']} ({it.get('directory') or '.'}): {it.get('verdict')}" for it in items
             if it.get("verdict") != "SHIP"])


def _eligible_items(src, scope=None):
    """Planned work items that pass eligibility under the staged rollout (the dry-run estimate)."""
    from .. import scope as scopes
    from ..remediate import eligibility as elig
    from ..remediate.workitems import plan as plan_items
    from ..scanner import scan_path
    sc = scope or scopes.load()
    inv = scan_path(src)
    planned, _ = plan_items(inv)
    return sum(1 for w in planned
               if elig.check(w, inv, sc, False, sc.strategy(w.policy.id, w.language, "staged"))["eligible"])


def _code_body(svc, ship, held):
    parts = [(f"Aegis PQC staged rollout for `{svc.id}`: {len(ship)} work item(s). Each item's signed attestation "
              "bundle is committed under `.aegis/attestations/`.")]
    for it in ship:
        summary = (it.get("pr") or {}).get("summary") or ""
        parts.append(f"### {it['id']} (`{it['directory'] or '.'}`)\n\n{summary}".rstrip())
    if held:
        parts.append("### Held work items (not in this pull request)\n\n" + "\n".join(f"- {h}" for h in held))
    return "\n\n".join(parts) + "\n"
