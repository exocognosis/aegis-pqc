"""Fleet claims: an external agent pulls the next service, Aegis records its terminal results (fleet claim design).

Local mode only: nothing is pushed and no pull request is opened. The agent never writes the ledger; `record` is
called by Aegis with Aegis's own verdict. Entries are signed with the writer key, like every other writer kind.
"""
import datetime
import fcntl
import hashlib
import json
import os
import secrets

from . import planner
from .executor import CheckoutError, _Checkout
from .forge import ForgeError
from .state import active_claims, epoch, state_from_ledger

HOLDER_FILE = "fleet-holder.json"
HOLDER_LOCK = "fleet-holder.lock"


class ClaimError(RuntimeError):
    pass


class Holder:
    """The one claim holder of a workspace: a random holder_id plus its active claim, under an exclusive lock held
    for this object's life, so a second server on the same workspace is refused rather than sharing a claim."""

    def __init__(self, out_root: str):
        self.out_root = out_root
        self.holder_id: str | None = None
        self.claim_id: str | None = None
        self.view: dict | None = None
        self._lock = None

    def acquire(self) -> str:
        if self._lock is not None:
            return self.holder_id
        os.makedirs(self.out_root, exist_ok=True)
        fd = open(os.path.join(self.out_root, HOLDER_LOCK), "a")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            fd.close()
            raise ClaimError("another Aegis MCP server holds fleet claims for this workspace") from None
        self._lock = fd
        try:
            with open(os.path.join(self.out_root, HOLDER_FILE), encoding="utf-8") as f:
                doc = json.load(f)
        except (FileNotFoundError, ValueError):
            doc = {}
        self.holder_id = doc.get("holder_id") or "h-" + secrets.token_hex(8)
        self.claim_id, self.view = doc.get("claim_id"), doc.get("view")
        self._save()
        return self.holder_id

    def set_claim(self, claim_id: str | None, view: dict | None = None) -> None:
        self.claim_id, self.view = claim_id, (view if claim_id else None)
        self._save()

    def _save(self):
        path = os.path.join(self.out_root, HOLDER_FILE)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"holder_id": self.holder_id, "claim_id": self.claim_id, "view": self.view}, f)
        os.replace(tmp, path)


def _iso(ts: float) -> str:
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).replace(tzinfo=None).isoformat(timespec="seconds")


def _checkout_dir(fleet_dir, sid):
    return os.path.join(fleet_dir, "claims", sid)


def _claim_path(fleet, fleet_dir, sid):
    rel = fleet.services[sid].path
    root = _checkout_dir(fleet_dir, sid)
    return root if rel in ("", ".") else os.path.join(root, rel)


def claim_next(fleet, led, *, holder: Holder, fleet_dir: str, now: float, ttl_s: int, preflight, actor: str) -> dict:
    """The holder's active claim, else claim the planner's first allowed Python service with a READY item."""
    if holder.claim_id:
        close_if_done(led, fleet, holder.claim_id, actor)  # repairs a crash between the last result and the close
    st = state_from_ledger(led.entries(), fleet)
    active = active_claims(st, now)
    if holder.claim_id:
        mine = active.get(holder.claim_id)
        if mine and mine.get("holder_id") == holder.holder_id and holder.view:
            done = st.item_results.get((mine["service"], holder.claim_id), {})
            return {**holder.view, "items": [i for i in holder.view["items"] if i["id"] not in done],
                    "done": dict(done), "skipped": []}
        holder.set_claim(None)
    taken = {c["service"] for c in active.values()}
    actions = planner.plan(fleet, st, now)
    skipped, blocked = [], []
    for a in actions:
        if a.kind != "code":
            continue
        if a.blocked_by:
            blocked.append({"service": a.service, "blocked_by": list(a.blocked_by)})
            continue
        sid, svc = a.service, fleet.services[a.service]
        # re-fold right before the reset: an earlier service's preflight can take minutes, and the reset below
        # (checkout -f, clean -ffdx) must never wipe a tree another holder claimed meanwhile
        if sid in taken or sid in {c["service"] for c in
                                   active_claims(state_from_ledger(led.entries(), fleet), now).values()}:
            skipped.append({"service": sid, "reason": "claimed by another holder"})
            continue
        try:
            co = _Checkout(svc, _checkout_dir(fleet_dir, sid))
            src = co.subdir(svc.path)
        except (CheckoutError, ForgeError, OSError, ValueError) as err:
            skipped.append({"service": sid, "reason": f"checkout failed: {err}"})
            continue
        hold = st.holds.get(sid)
        if hold and hold.get("head") == co.head:
            skipped.append({"service": sid, "reason": "held at this head: " + "; ".join(hold["reasons"])})
            continue
        report = preflight(src, os.path.join(fleet_dir, "preflight", sid))
        rows = report.get("items") or []
        ready = [{k: r.get(k) for k in ("id", "policy", "directory", "files")} for r in rows
                 if r.get("verdict") == "READY"]
        not_ready = [{"id": r["id"], "reason": r.get("verdict")} for r in rows if r.get("verdict") != "READY"]
        if not ready:
            reasons = sorted({n["reason"] for n in not_ready}) or ["no eligible items"]
            skipped.append({"service": sid, "reason": "; ".join(reasons)})
            continue
        cid = "cl-" + secrets.token_hex(6)
        data = {"service": sid, "claim_id": cid, "holder_id": holder.holder_id, "head": co.head,
                "items": [r["id"] for r in ready], "not_ready": not_ready, "expires_utc": _iso(now + ttl_s)}

        def other_claim(entries, sid=sid, head=co.head):
            # under the ledger lock: another claim, a local ship, or a hold at this head landed meanwhile
            now_st = state_from_ledger(entries, fleet)
            held = now_st.holds.get(sid)
            return (sid in {c["service"] for c in active_claims(now_st, now).values()}
                    or sid in now_st.code_shipped or bool(held and held.get("head") == head))

        if led.append("claim", data, actor, skip_if=other_claim) is None:
            skipped.append({"service": sid, "reason": "claimed, shipped or held by another holder meanwhile"})
            continue
        view = {"claim_id": cid, "service": sid, "repo": svc.repo, "path": _claim_path(fleet, fleet_dir, sid),
                "head": co.head, "expires_utc": data["expires_utc"], "items": ready, "not_ready": not_ready,
                "skipped": skipped,
                "next": "for each item: aegis_context, then aegis_qualify_patch on this path (submit diffs; do "
                        "not edit the checkout). Results are recorded automatically; call aegis_fleet_claim again "
                        "when every item is done."}
        holder.set_claim(cid, view)
        return view
    return {"claim": None, "skipped": skipped, "blocked": blocked}


def find_claim(st, fleet, path: str, fleet_dir: str, now: float) -> dict | None:
    """The active claim whose checkout is `path`, or None."""
    want = os.path.realpath(path)
    for c in active_claims(st, now).values():
        if c["service"] in fleet.services and os.path.realpath(_claim_path(fleet, fleet_dir, c["service"])) == want:
            return c
    return None


def claim_for_path(st, fleet, path: str, fleet_dir: str) -> dict | None:
    """The latest claim (active, ended or expired) whose checkout is `path`, or None."""
    want, found = os.path.realpath(path), None
    for c in st.claims.values():
        if c["service"] in fleet.services and os.path.realpath(_claim_path(fleet, fleet_dir, c["service"])) == want:
            found = c
    return found


def is_terminal(result: dict) -> bool:
    """SHIP, an exhausted budget, a stop HOLD, or the last allowed attempt. A run that used no attempt is not."""
    verdict = result.get("verdict")
    if verdict in ("SHIP", "HOLD - budget"):
        return True
    if result.get("attempt") is None or result.get("attempt_used") is False:
        return False  # no attempt used (environment, dirty tree, refunded run): never a repository result
    if (result.get("escalation") or {}).get("action") == "stop":
        return True
    return result.get("attempt") == result.get("attempts_max")


def _sha3_file(path):
    with open(path, "rb") as f:
        return hashlib.sha3_256(f.read()).hexdigest()


def record(led, fleet, claim: dict, result: dict, *, diff: str, fleet_dir: str, workspace_root: str,
           actor: str, now: float) -> dict:
    """Append the item's terminal result; when it is the claim's last item, append code_shipped or hold.
    Refused (recorded: false) when the claim has ended or expired at `now`, or the item already has a result."""
    sid, cid, head = claim["service"], claim["claim_id"], claim["head"]
    item = result["work_item"]

    def refusal(entries):
        c = state_from_ledger(entries, fleet).claims.get(cid)
        if c is None or c["ended"]:
            return f"claim {cid} has ended"
        if epoch(c["expires_utc"]) <= now:
            return f"claim {cid} expired at {c['expires_utc']}"
        if any(e["kind"] == "item_result" and e["data"].get("claim_id") == cid and e["data"].get("item") == item
               for e in entries):
            return f"{item} already has a result for this claim"
        return None

    why = refusal(led.entries())
    if why:
        return {"recorded": False, "claim_id": cid, "reason": why}
    rr = os.path.join(workspace_root, result.get("run_record") or "")
    data = {"service": sid, "claim_id": cid, "item": item, "head": head, "verdict": result["verdict"],
            "attempt": result.get("attempt"),
            "run_record_sha3": _sha3_file(rr) if os.path.isfile(rr) else None}
    if result["verdict"] == "SHIP":
        bdir = os.path.join(fleet_dir, "bundles", sid, head[:12])
        os.makedirs(bdir, exist_ok=True)
        dst = os.path.join(bdir, f"{item}.json")
        with open(os.path.join(workspace_root, result["attestation"]), "rb") as f:
            bundle = f.read()  # read once: the hash is of exactly the bytes written, not a later re-read
        with open(dst, "wb") as f:
            f.write(bundle)
        with open(os.path.join(bdir, f"{item}.diff"), "w", encoding="utf-8") as f:
            f.write(diff)
        data["bundle_sha3"] = hashlib.sha3_256(bundle).hexdigest()
        if result.get("signer"):
            data["signer_fp"] = result["signer"]

    if led.append("item_result", data, actor, skip_if=lambda en: refusal(en) is not None) is None:
        return {"recorded": False, "claim_id": cid, "reason": refusal(led.entries()) or "refused"}
    remaining = close_if_done(led, fleet, cid, actor)
    return {"recorded": True, "claim_id": cid, "remaining_items": remaining, "claim_ended": not remaining}


def close_if_done(led, fleet, claim_id: str, actor: str) -> list:
    """End the claim with code_shipped (every item shipped) or hold, once every item has a result. Idempotent and
    safe against concurrent callers (skip_if under the ledger lock). Returns the items still without a result."""
    def state(entries):
        st = state_from_ledger(entries, fleet)
        c = st.claims.get(claim_id)
        if c is None:
            return None, None, []
        results = {e["data"]["item"]: e["data"] for e in entries
                   if e["kind"] == "item_result" and e["data"].get("claim_id") == claim_id}
        return c, results, [i for i in c["items"] if i not in results]

    c, results, remaining = state(led.entries())
    if c is None or remaining or c["ended"]:
        return remaining
    items, sid, head = c["items"], c["service"], c["head"]
    already = lambda entries: (state(entries)[0] or {}).get("ended", True)
    if all(results[i]["verdict"] == "SHIP" for i in items):
        led.append("code_shipped", {"service": sid, "claim_id": claim_id, "head": head,
                                    "items": [{"item": i, "bundle_sha3": results[i].get("bundle_sha3")}
                                              for i in items]}, actor, skip_if=already)
    else:
        led.append("hold", {"service": sid, "claim_id": claim_id, "head": head,
                            "reasons": [f"{i}: {results[i]['verdict']}" for i in items
                                        if results[i]["verdict"] != "SHIP"]}, actor, skip_if=already)
    return []
