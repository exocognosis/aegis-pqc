"""JSON documents for fleet status and plan, shared by `aegis fleet` and the MCP tools (one definition of the shape)."""
from .manifest import graph_sha3
from .planner import graph_changed
from .state import epoch


def action_dict(x):
    return {"service": x.service, "kind": x.kind, "target_mode": x.target_mode, "allowed": x.allowed,
            "blocked_by": list(x.blocked_by)}


def blocked_prs(st, actions):
    """Open mode / peer-key pull requests whose action the plan now blocks (merging one would deploy a step that is
    no longer safe): [{"url", "service", "kind", "mode", "blocked_by"}], by service then url."""
    by = {(x.service, x.kind, x.target_mode): x for x in actions if x.kind in ("mode", "peer_keys")}
    out = []
    for pr in sorted(st.config_prs.values(), key=lambda p: (p["service"], p["url"])):
        x = by.get((pr["service"], pr["kind"], pr["mode"]))
        if x is not None and x.blocked_by:
            out.append({**pr, "blocked_by": list(x.blocked_by)})
    return out


def blocked_pr_line(p):
    return (f"open PR {p['url']} for {p['service']} {p['mode'] or 'peer keys'} — now blocked: "
            f"{'; '.join(p['blocked_by'])}")


def plan_doc(fleet, st, actions):
    return {"fleet": fleet.name, "actions": [action_dict(x) for x in actions],
            "blocked_pull_requests": blocked_prs(st, actions)}


def status_doc(fleet, st, actions, refreshed, now=None):
    """The `aegis fleet status --json` document. st: the folded state; actions: the plan; refreshed: executor.refresh."""
    services = []
    for sid in sorted(fleet.services):
        mine = [x for x in actions if x.service == sid and x.kind != "violation"]
        blocked = []
        for x in mine:
            blocked += [r for r in x.blocked_by if r not in blocked]
        services.append({"id": sid, "mode": st.modes.get(sid, ("classical", None))[0], "manual": sid in st.manual,
                         "code_pr": st.code_pr.get(sid), "code_shipped": st.code_shipped.get(sid),
                         "hold": st.holds[sid]["reasons"] if sid in st.holds else None, "blocked_by": blocked,
                         "next": [action_dict(x) for x in mine]})
    return {"fleet": fleet.name,
            "graph": {"sha3": graph_sha3(fleet), "acknowledged": st.graph_sha3, "changed": graph_changed(fleet, st)},
            "violations": [{"service": x.service, "reason": x.blocked_by[0]} for x in actions if x.kind == "violation"],
            "blocked_pull_requests": blocked_prs(st, actions),
            "services": services, "suggested_edges": [list(e) for e in sorted(st.suggested_open)],
            "pull_requests": refreshed,
            "claims": [{"claim_id": cid, "service": c["service"], "head": c["head"], "holder_id": c.get("holder_id"),
                        "expires_utc": c["expires_utc"], "items": list(c["items"]),
                        "not_ready": list(c.get("not_ready") or []),
                        "results": dict(st.item_results.get((c["service"], cid), {})),
                        "expired": None if now is None else epoch(c["expires_utc"]) <= now}
                       for cid, c in st.claims.items() if not c["ended"]]}
