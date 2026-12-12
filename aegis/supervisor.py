"""Escalation supervisor (roadmap 1.1): close the HOLD -> SHIP loop without a human for the HOLDs the decision table
(aegis.holds.HOLD_ACTIONS) marks `retry` or `change`.

`aegis supervisor <repo> --out <dir> [--once | --interval S] [--max-attempts N] [--dry-run] [-- <remediate options>]`

It watches `<out>/escalations.jsonl`. That file is rewritten (or removed) by every run and every line cites the signed
run record beside it, so it is polled, not tailed, and each entry is handled once per (dedupe_key, run_record_sha3).
For each new entry it picks a corrective action, then reruns `aegis remediate` on that work item only, into a fresh
out dir `<out>/supervisor/<item>-<n>` (watched too), so the supervised run's record and bundles are never overwritten:

  retry                 rerun the item (a fresh attempt budget; the gates and their feedback are unchanged)
  change / sandbox      build the matching sandbox image (aegis.provision), then rerun; the run picks the image up
  change / invalid_output  rerun with --tool-mode json (agent loop only)
  other change rows     no automatic recipe (split an item, raise a limit, record live): left for a human
  stop                  never touched

A rerun must change something or be bounded: every dedupe key gets at most --max-attempts reruns (default 2), recorded
in the state file, so an unattended supervisor never loops. Nothing here relaxes a gate, a scope or a budget."""
from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field

from . import escalation, provision
from .holds import CHANGE, RETRY

STATE_SUFFIX = ".supervisor.json"
DEFAULT_MAX_ATTEMPTS = 2


@dataclass
class Decision:
    entry: dict
    action: str                  # "rerun" | "skip"
    extra: list[str] = field(default_factory=list)   # remediate options added for this rerun
    note: str = ""


def state_path(out_dir: str) -> str:
    """Beside the out dir, not inside it: a run may rewrite its own out dir."""
    return os.path.abspath(out_dir).rstrip(os.sep) + STATE_SUFFIX


def load_state(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as f:
            s = json.load(f)
        return s if isinstance(s, dict) and isinstance(s.get("keys"), dict) else {"keys": {}, "log": []}
    except (OSError, ValueError):
        return {"keys": {}, "log": []}


def save_state(path: str, state: dict) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2, sort_keys=True)
    os.replace(tmp, path)


RERUN_DIR = "supervisor"


def watched_dirs(out_dir: str) -> list[str]:
    """The supervised out dir, then each rerun's out dir (<out>/supervisor/<item>-<n>), whose HOLDs count against
    the same dedupe key."""
    base = os.path.join(out_dir, RERUN_DIR)
    try:
        subs = sorted(os.path.join(base, n) for n in os.listdir(base) if os.path.isdir(os.path.join(base, n)))
    except OSError:
        subs = []
    return [out_dir, *subs]


def read_entries(out_dir: str) -> list[dict]:
    path = os.path.join(out_dir, escalation.FILE)
    out = []
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        e = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(e, dict) and e.get("kind") == "aegis-escalation" and e.get("dedupe_key"):
                        out.append(e)
    except OSError:
        pass
    return out


def decide(entry: dict, repo: str, base_args: list[str], ensure_image=provision.ensure_image) -> Decision:
    action, kind, verdict = entry.get("action"), entry.get("hold_kind"), str(entry.get("verdict") or "")
    if action == RETRY and "awaiting_answer" in verdict.lower():
        return Decision(entry, "skip", note="awaiting_answer: an external agent or answer book must answer first")
    if action == RETRY:
        return Decision(entry, "rerun", note=f"retry: {entry.get('next_step', '')}")
    if action != CHANGE:
        return Decision(entry, "skip", note="stop: a human decides")
    if kind == "sandbox":
        d = provision.diagnose(verdict, repo)
        if d is None or not d.provisionable:
            return Decision(entry, "skip", note=f"sandbox: {d.reason if d else 'not an environment mismatch'}")
        if "--image" in base_args or os.environ.get("AEGIS_SANDBOX_IMAGE"):
            return Decision(entry, "skip", note="sandbox: the image is pinned (--image or AEGIS_SANDBOX_IMAGE); "
                                                "not overridden")
        tag, note = ensure_image(d)
        return (Decision(entry, "rerun", ["--image", tag], note=f"sandbox: {note}") if tag else
                Decision(entry, "skip", note=f"sandbox: {note}"))
    if "invalid_output" in verdict.lower():
        if "--agent-loop" not in base_args:
            return Decision(entry, "skip", note="invalid_output: --tool-mode applies to --agent-loop runs only")
        if "--tool-mode" in base_args and base_args[base_args.index("--tool-mode") + 1:][:1] == ["json"]:
            return Decision(entry, "skip", note="invalid_output: already in --tool-mode json")
        return Decision(entry, "rerun", ["--tool-mode", "json"], note="invalid_output: rerun with --tool-mode json")
    return Decision(entry, "skip", note=f"change ({kind}): no automatic recipe; {entry.get('next_step', '')}")


def _with(base: list[str], extra: list[str]) -> list[str]:
    """base with each `--flag value` pair of extra replacing the same flag in base."""
    out = list(base)
    for i in range(0, len(extra), 2):
        flag, val = extra[i], extra[i + 1]
        if flag in out:
            j = out.index(flag)
            out[j:j + 2] = [flag, val]
        else:
            out += [flag, val]
    return out


def tick(repo: str, out_dir: str, base_args: list[str], dispatch, max_attempts: int = DEFAULT_MAX_ATTEMPTS,
         dry_run: bool = False, ensure_image=provision.ensure_image, now=time.time) -> list[dict]:
    """One pass: handle every new entry once. dispatch(argv) runs `aegis remediate` and returns its exit code.
    Returns what was done (also appended to the state file's log)."""
    sp = state_path(out_dir)
    state = load_state(sp)
    done = []
    for e in (e for d in watched_dirs(out_dir) for e in read_entries(d)):
        k, sha = e["dedupe_key"], e.get("run_record_sha3")
        ks = state["keys"].setdefault(k, {"attempts": 0, "seen": []})
        if sha in ks["seen"]:
            continue
        ks["seen"].append(sha)
        d = decide(e, repo, base_args, ensure_image=(lambda _d: (_d.tag, "dry run")) if dry_run else ensure_image)
        rec = {"utc": now(), "dedupe_key": k, "work_item": e.get("work_item"), "hold_kind": e.get("hold_kind"),
               "action": e.get("action"), "note": d.note}
        if d.action == "rerun" and ks["attempts"] >= max_attempts:
            rec.update(result="exhausted", note=f"{d.note}; {ks['attempts']}/{max_attempts} reruns used, left for a human")
        elif d.action == "rerun":
            # A fresh out dir per rerun: the supervised run's record, tree and SHIP bundles are never overwritten.
            rerun_out = os.path.join(out_dir, RERUN_DIR, f"{e.get('work_item')}-{ks['attempts'] + 1}")
            argv = [repo, "--out", rerun_out, *_with(base_args, d.extra), "--only", str(e.get("work_item"))]
            rec["argv"] = argv
            if dry_run:
                rec["result"] = "dry-run"
            else:
                ks["attempts"] += 1
                save_state(sp, state)  # count the attempt before running, so a crash never grants a free one
                rec["exit"] = dispatch(argv)
                rec["result"] = "dispatched"
        else:
            rec["result"] = "skipped"
        state["log"].append(rec)
        done.append(rec)
    if done and not dry_run:
        save_state(sp, state)
    return done


def main(argv=None) -> int:
    import argparse
    argv = list(argv or [])
    extra = []
    if "--" in argv:
        i = argv.index("--")
        argv, extra = argv[:i], argv[i + 1:]
    ap = argparse.ArgumentParser(prog="aegis supervisor", description=__doc__.split("\n\n")[0])
    ap.add_argument("repo")
    ap.add_argument("--out", required=True, help="the out dir of the supervised `aegis remediate` runs")
    ap.add_argument("--once", action="store_true", help="one pass, then exit (default: poll until interrupted)")
    ap.add_argument("--interval", type=float, default=30.0, help="seconds between polls (default 30)")
    ap.add_argument("--max-attempts", type=int, default=DEFAULT_MAX_ATTEMPTS,
                    help=f"reruns per work item and HOLD kind (default {DEFAULT_MAX_ATTEMPTS})")
    ap.add_argument("--dry-run", action="store_true", help="print what would be done; build and run nothing")
    a = ap.parse_args(argv)
    if any(x in extra for x in ("--out", "--only")) or (extra and extra[0] == a.repo):
        print("pass remediate options after --, without the repository, --out or --only"); return 2
    if a.max_attempts < 0:
        print("--max-attempts must be >= 0"); return 2
    from .cli import remediate_cmd

    def report(recs):
        for r in recs:
            print(f"{r['work_item']}  {r['hold_kind']}  {r['action']} -> {r['result']}"
                  + (f" (exit {r['exit']})" if "exit" in r else "") + f"  {r['note']}")

    while True:
        report(tick(a.repo, a.out, extra, remediate_cmd, a.max_attempts, a.dry_run))
        if a.once:
            return 0
        try:
            time.sleep(a.interval)
        except KeyboardInterrupt:
            return 0
