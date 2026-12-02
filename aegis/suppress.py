"""Suppressions and baselines: silence known noise without code changes, and never invisibly.

Suppression file (versioned JSON, default `<repo>/.aegis/suppressions.json`)::

    {"version": 1,
     "suppressions": [
       {"id": "F1-...", "reason": "...", "expires": "2027-06-30", "author": "..."},
       {"path": "app/report/*.py", "rule": "RSA_KEYGEN", "reason": "...", "expires": "2027-06-30", "author": "..."}]}

Each entry matches by stable finding id, or by path glob + rule id; reason, expires (ISO date) and author are
required. Loading fails closed: unknown keys, a missing field, a bad date or an unknown rule are errors. An expired
entry is not applied and is listed under `expired`.

Baseline: a previous inventory (or `{"version": 1, "ids": [...]}`). Findings whose stable id is in it are marked
`baseline: true`; ids in the baseline that no longer occur are listed as resolved.

Suppressed and baseline findings stay in the inventory (with the reason) and in patch protection; they leave
ranking (exposure counts, blast radius, CBOM, planner) and remediation planning. The suppression file's hash and
the applied ids are recorded in the inventory, whose hash is signed into every bundle (scanner amendment 7)."""
from __future__ import annotations

import datetime
import fnmatch
import hashlib
import json
import os

DEFAULT_FILE = os.path.join(".aegis", "suppressions.json")
_ENTRY_REQUIRED = {"reason", "expires", "author"}
_ENTRY_KEYS = _ENTRY_REQUIRED | {"id", "path", "rule"}


class SuppressionError(ValueError):
    pass


def _canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _req(cond, msg):
    if not cond:
        raise SuppressionError(msg)


def validate(doc) -> None:
    from .rules import RULES
    rules = {r[0] for r in RULES}
    _req(isinstance(doc, dict) and set(doc) == {"version", "suppressions"},
         "suppression file keys must be exactly ['suppressions', 'version']")
    _req(doc["version"] == 1, f"unsupported suppression file version {doc['version']!r}")
    _req(isinstance(doc["suppressions"], list), "suppressions must be a list")
    for i, e in enumerate(doc["suppressions"]):
        where = f"suppressions[{i}]"
        _req(isinstance(e, dict) and set(e) <= _ENTRY_KEYS, f"{where}: keys must be a subset of {sorted(_ENTRY_KEYS)}")
        missing = _ENTRY_REQUIRED - set(e)
        _req(not missing, f"{where}: missing {sorted(missing)}")
        for k in _ENTRY_REQUIRED:
            _req(isinstance(e[k], str) and e[k].strip(), f"{where}: {k} must be a non-empty string")
        try:
            datetime.date.fromisoformat(e["expires"])
        except ValueError:
            raise SuppressionError(f"{where}: expires must be an ISO date (YYYY-MM-DD)") from None
        by_id = "id" in e
        by_path = "path" in e or "rule" in e
        _req(by_id != by_path, f"{where}: match by `id`, or by `path` + `rule`, not both or neither")
        if by_id:
            _req(isinstance(e["id"], str) and e["id"].startswith("F1-"), f"{where}: id must be a stable finding id")
        else:
            _req("path" in e and "rule" in e, f"{where}: path and rule go together")
            _req(e["rule"] in rules, f"{where}: unknown rule {e['rule']!r}")


def load(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, json.JSONDecodeError) as e:
        raise SuppressionError(f"cannot load suppression file {os.path.basename(path)}: {type(e).__name__}") from None
    validate(doc)
    return doc


def apply_suppressions(findings: list, doc: dict | None, source: str | None, today: datetime.date | None = None) -> dict:
    """Mark suppressed findings in place; return the inventory's `suppressions` record."""
    if doc is None:
        return {"file": None, "sha3": None, "applied": [], "expired": [], "unused": []}
    today = today or datetime.date.today()
    active, expired = [], []
    for e in doc["suppressions"]:
        (expired if datetime.date.fromisoformat(e["expires"]) < today else active).append(e)
    used = set()
    for f in findings:
        for n, e in enumerate(active):
            hit = (e.get("id") == f.get("id")) if "id" in e else (
                f["rule"] == e["rule"] and fnmatch.fnmatchcase(f["file"].replace("\\", "/"), e["path"]))
            if hit:
                f["suppression"] = {"reason": e["reason"], "expires": e["expires"], "author": e["author"],
                                    "match": "id" if "id" in e else "path+rule"}
                used.add(n)
                break
    return {"file": source, "sha3": hashlib.sha3_256(_canonical(doc)).hexdigest(),
            "applied": sorted(f["id"] for f in findings if f.get("suppression")),
            "expired": expired, "unused": [e for n, e in enumerate(active) if n not in used]}


def load_baseline(path: str) -> set:
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, json.JSONDecodeError) as e:
        raise SuppressionError(f"cannot load baseline {os.path.basename(path)}: {type(e).__name__}") from None
    if isinstance(doc, dict) and "findings" in doc:
        ids = [f.get("id") for f in doc["findings"]]
    elif isinstance(doc, dict) and doc.get("version") == 1 and isinstance(doc.get("ids"), list):
        ids = doc["ids"]
    else:
        raise SuppressionError("baseline must be an inventory or {\"version\": 1, \"ids\": [...]}")
    return {i for i in ids if isinstance(i, str) and i.startswith("F1-")}


def apply_baseline(findings: list, ids: set | None, source: str | None) -> dict:
    if ids is None:
        return {"file": None, "known": 0, "new": len(findings), "resolved": []}
    present = set()
    for f in findings:
        if f.get("id") in ids:
            f["baseline"] = True
            present.add(f["id"])
    return {"file": source, "sha3": hashlib.sha3_256(_canonical(sorted(ids))).hexdigest(), "known": len(present),
            "new": len(findings) - len(present), "resolved": sorted(ids - present)}


def baseline_document(inventory: dict) -> dict:
    """What `aegis scan --write-baseline` writes: every current finding id."""
    return {"version": 1, "ids": sorted(f["id"] for f in inventory["findings"] if f.get("id"))}


def silenced(f) -> str | None:
    """Why a finding is silenced (suppressed or in the baseline), or None."""
    if f.get("suppression"):
        return "suppressed: " + f["suppression"]["reason"]
    if f.get("baseline"):
        return "in baseline: accepted known finding"
    return None
