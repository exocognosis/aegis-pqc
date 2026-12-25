"""SARIF 2.1.0 export of a scan inventory, for GitHub code scanning and other SARIF consumers.

One SARIF rule per Aegis detection rule; one result per finding. Levels: confirmed findings with severity >= 8
are `error`, other confirmed findings `warning`, findings below the confidence threshold or in tests `note`.
Each result carries the stable finding ID as a partial fingerprint (`aegisFindingId/v1`), so code scanning keeps
an alert's identity across line shifts, and the quantum-risk axes (HNDL / TNFL), replacement, standard,
confidence and evidence as properties. Pure function of the inventory: nothing here changes detection."""
from __future__ import annotations

from . import __version__
from .findings import is_confirmed
from .rules import RULES

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/exocognosis/aegis-pqc"


def _level(f: dict) -> str:
    if not is_confirmed(f) or {"test", "test_like"} & set(f.get("context_flags", ())):
        return "note"
    return "error" if f.get("severity", 0) >= 8 else "warning"


def _rule(r) -> dict:
    rid, _rx, alg, cat, sev, hndl, repl, std = r[:8]
    axes = "harvest-now-decrypt-later" if hndl else "trust-now-forge-later / integrity"
    return {"id": rid, "name": rid.title().replace("_", ""),
            "shortDescription": {"text": f"Quantum-vulnerable {alg} ({cat})"},
            "fullDescription": {"text": f"{alg} is quantum-vulnerable ({axes}). Migrate to {repl} ({std}). "
                                        "NIST IR 8547: deprecated after 2030, disallowed after 2035."},
            "help": {"text": f"Replacement: {repl} ({std}).",
                     "markdown": f"**Replacement:** {repl} ({std}).\n\nSee NIST IR 8547 for the transition timeline."},
            "defaultConfiguration": {"level": "error" if sev >= 8 else "warning"},
            "properties": {"tags": ["security", "cryptography", "post-quantum", cat],
                           "security-severity": f"{min(sev, 10):.1f}"}}


def to_sarif(inventory: dict) -> dict:
    rules = [_rule(r) for r in RULES]
    index = {r["id"]: i for i, r in enumerate(rules)}
    results = []
    for f in inventory["findings"]:
        res = {"ruleId": f["rule"], "level": _level(f),
               "message": {"text": f"{f.get('algorithm', f['rule'])}: migrate to {f.get('replacement', 'a PQC hybrid')} "
                                   f"({f.get('standard', '')}). Confidence {f.get('confidence', 0):.2f}."},
               "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["file"], "uriBaseId": "%SRCROOT%"},
                                                   "region": {"startLine": max(int(f.get("line", 1)), 1)}}}],
               "properties": {"harvest_now_decrypt_later": bool(f.get("harvest_now_decrypt_later")),
                              "trust_now_forge_later": bool(f.get("trust_now_forge_later")),
                              "tnfl_horizon": f.get("tnfl_horizon"), "replacement": f.get("replacement"),
                              "standard": f.get("standard"), "confidence": f.get("confidence"),
                              "evidence": list(f.get("evidence", ())), "context_flags": list(f.get("context_flags", ()))}}
        if f["rule"] in index:
            res["ruleIndex"] = index[f["rule"]]
        if f.get("id"):
            res["partialFingerprints"] = {"aegisFindingId/v1": f["id"]}
        results.append(res)
    skipped = inventory.get("files_not_scanned")
    extra = {} if skipped is None else {"properties": {"files_not_scanned": skipped}}
    return {"$schema": SCHEMA, "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "Aegis-PQC", "version": __version__, "informationUri": INFO_URI,
                                          "rules": rules}},
                      "columnKind": "utf16CodeUnits", "results": results, **extra}]}
