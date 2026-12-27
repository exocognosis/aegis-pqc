"""Eligibility: may this work item be sent to a model at all?

Two layers, both checked before any model call:
1. Policy preconditions (intrinsic, never overridable): every finding of the item has an accepted rule id, a
   supported language and no forbidden context flag, and the item has at least one ANCHOR: a finding with the
   required evidence whose matched code is one of the policy's exact patterns. The other findings are COMPANIONS
   (code with no matching pattern, or a string literal with a companion flag); they are migrated with the
   anchor, recorded with role "companion", and allowed only when the scope says so (`companions: true`);
   an override never admits them.
2. Pilot scope (the versioned allow-list): the policy, language and matched pattern are allowed by the scope file,
   no file is excluded, the item is small enough. An explicit override (with a reason) lets an out-of-scope item
   proceed; the override is recorded in the run record and in the signed bundle.

After a patch applies, `lost_findings` re-scans the patched tree: every code finding outside the item (other
rules, other items) must still be present with the same stable ID, so a patch cannot rewrite ineligible code
that happens to sit in the item's directory."""
from __future__ import annotations

from ..scanner import scan_path
from ..scope import Scope
from ..suppress import silenced
from .workitems import WorkItem, policy_sha3


def check(item: WorkItem, inventory: dict, scope: Scope, override: bool = False, rollout: str | None = None) -> dict:
    """rollout: the item's strategy (Orchestrator._strategy); None derives it from the scope (Go is always cutover)."""
    pol = item.policy
    if rollout is None:
        rollout = scope.strategy(pol.id, item.language)
    by_id = {f.get("id"): f for f in inventory["findings"]}
    failures, scope_failures, matched = [], [], []
    if not item.findings:
        failures.append("work item has no findings")
    anchors, companion_blocked = 0, []
    for fid in item.findings:
        f = by_id.get(fid)
        if f is None:
            failures.append(f"{fid}: not in the inventory"); continue
        where = f"{f['file']}:{f['line']} ({fid})"
        if f["rule"] not in pol.accepted_rules:
            failures.append(f"{where}: rule {f['rule']} not accepted by policy")
        if pol.usage and f.get("usage") != pol.usage:
            failures.append(f"{where}: not {pol.usage}")
        if f["language"] not in pol.languages:
            failures.append(f"{where}: language {f['language']} not supported by policy")
        flags = set(f.get("context_flags", ()))
        bad = sorted(flags & set(pol.forbidden_flags))
        if bad:
            failures.append(f"{where}: context {', '.join(bad)}")
        missing = [e for e in pol.required_evidence if e not in f.get("evidence", ())]
        pat = pol.pattern_for(f["language"], f.get("matched_text", ""))
        is_companion_kind = bool(flags & set(pol.companion_flags))
        below = []
        if pat is not None and not missing and not is_companion_kind:
            below = [e for e in pol.anchor_evidence if e not in f.get("evidence", ())]
            if f.get("confidence", 0.0) < pol.min_confidence:
                below.append(f"confidence {f.get('confidence', 0.0)} < {pol.min_confidence}")
            if below:
                failures.append(f"{where}: matches pattern {pat.id} but is below the policy's anchor bar "
                                f"({', '.join(below)})")
        anchor = pat is not None and not missing and not is_companion_kind and not below
        if missing and not (flags & set(pol.companion_flags)):
            failures.append(f"{where}: missing evidence {', '.join(missing)}")
        anchors += anchor
        matched.append({"id": fid, "rule": f["rule"], "pattern": pat.id if anchor else None,
                        "role": "anchor" if anchor else "companion"})
        # scope layer
        entry = scope.entry(pol.id)
        if entry is None:
            continue
        if f["language"] not in entry["languages"]:
            scope_failures.append(f"{where}: language {f['language']} not in scope")
        if anchor:
            if pat.id not in entry["patterns"]:
                scope_failures.append(f"{where}: pattern {pat.id} not in scope")
            sm = [e for e in scope.document["eligibility_evidence"] if e not in f.get("evidence", ())]
            if sm:
                scope_failures.append(f"{where}: scope requires evidence {', '.join(sm)}")
        elif not scope.companions:
            companion_blocked.append(f"{where}: companion finding (`{f.get('matched_text', '')[:60]}`) not allowed by scope")
    if item.findings and not anchors:
        failures.append("no anchor: no finding with code evidence matches a supported pattern")
    if scope.entry(pol.id) is None:
        scope_failures.insert(0, f"policy {pol.id} not in scope")
    for path in item.files:
        g = scope.excluded(path)
        if g:
            scope_failures.append(f"{path}: excluded by scope pattern {g}")
    if len(item.files) > scope.document["max_files_per_item"]:
        scope_failures.append(f"{len(item.files)} files exceeds max_files_per_item {scope.document['max_files_per_item']}")
    pre_ok = not failures
    in_scope = not scope_failures and not companion_blocked
    # Companions are admitted only by a scope that sets companions: true, never by an override: they are often
    # wire identifiers (SSH key types, JOSE crv/alg) whose rewrite breaks interoperability.
    eligible = pre_ok and not companion_blocked and (in_scope or override)
    if not pre_ok:
        verdict = "HOLD - precondition failed: " + "; ".join(failures[:5])
    elif companion_blocked:
        verdict = f"HOLD - out of pilot scope {scope.id}@{scope.version}: " + "; ".join(companion_blocked[:5])
    elif not eligible:
        verdict = f"HOLD - out of pilot scope {scope.id}@{scope.version}: " + "; ".join(scope_failures[:5])
    else:
        verdict = ""
    return {"eligible": eligible, "preconditions_passed": pre_ok, "in_scope": in_scope,
            "scope_overridden": bool(override and eligible and not in_scope),
            "failures": failures, "scope_failures": scope_failures + companion_blocked,
            "findings": sorted(matched, key=lambda x: x["id"]),
            "policy": {"id": pol.id, "language": item.language, "sha3": policy_sha3(pol, item.language, rollout)}, "verdict": verdict}


def protected_ids(inventory: dict, item: WorkItem) -> frozenset:
    """Code findings a patch for this item must leave untouched."""
    out = set()
    for f in inventory["findings"]:
        flags = set(f.get("context_flags", ()))
        if not f.get("id") or f["id"] in item.findings or "comment" in flags:
            continue
        if "test" in flags and f["rule"] in item.policy.accepted_rules:
            continue  # the item may update tests of the code it migrates
        out.add(f["id"])
    return frozenset(out)


def item_sites(inventory: dict, item: WorkItem) -> tuple[tuple[str, ...], tuple[tuple[str, str], ...]]:
    """(the item's findings, findings of the item's own rules in its files that it does not migrate, with why) as
    `path:line symbol (RULE)`. The second list is what a human kept out (a suppression or the baseline); it is
    protected (see protected_ids), and the brief names it so a model does not take the whole file as its task."""
    def site(f):
        return f"{f['file']}:{f['line']} {f.get('symbol', '<module>')} ({f['rule']})"
    in_item, kept = [], []
    for f in sorted(inventory["findings"], key=lambda f: (f["file"], f["line"], f["rule"])):
        if f.get("id") in item.findings:
            in_item.append(site(f))
            continue
        flags = set(f.get("context_flags", ()))
        if (f["file"] in item.files and f["rule"] in item.policy.accepted_rules and f.get("id")
                and not flags & {"comment", "test"}):
            kept.append((site(f), silenced(f) or "not in this work item"))
    return tuple(in_item), tuple(kept)


def lost_findings(tree: str, protected: frozenset, before: dict) -> list[dict]:
    """Protected findings no longer present (same stable ID) in the patched tree."""
    now = {f["id"] for f in scan_path(tree)["findings"]}
    return [before[i] for i in sorted(protected - now)]
