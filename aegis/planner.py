from .findings import ranked
from .standards import select
from .tls_budget import plan_advisory

# Rules whose plan step gets the TLS first-flight byte budget (aegis/tls_budget.py).
TLS_BUDGET_RULES = ("X509", "TLS_CLASSICAL")

# Execution order by quantum risk: long-lived trust-now-forge-later evidence first (its window closes for good at
# CRQC: it must be re-anchored while the classical signature still proves the original), then harvest-now-decrypt-
# later (recorded traffic is exposed today), then other TNFL, then the rest. Same order as the dashboard.
RISK_ORDER = ("TNFL-long-lived", "HNDL", "TNFL")


def risk_rank(axes) -> int:
    return next((i for i, a in enumerate(RISK_ORDER) if a in axes), len(RISK_ORDER))


def plan(inventory):
    steps=[]
    for alg,count in inventory["by_algorithm"].items():
        match=[f for f in ranked(inventory["findings"]) if f["algorithm"]==alg]
        axes=[]
        if any(f["harvest_now_decrypt_later"] for f in match): axes.append("HNDL")
        if any(f.get("tnfl_horizon")=="long-lived" for f in match): axes.append("TNFL-long-lived")
        elif any(f.get("trust_now_forge_later") for f in match): axes.append("TNFL")
        surface = "key-agreement" if ("ECDH" in alg or "X25519" in alg) else "signature"
        horizon = "long-lived" if any(f.get("tnfl_horizon")=="long-lived" for f in match) else "standard"
        std = select(surface, horizon)
        steps.append({"algorithm":alg,"sites":count,"replacement":match[0]["replacement"],
          "standard":f"{std['algorithm']} ({[k for k,v in __import__('aegis.standards',fromlist=['STANDARDS']).STANDARDS.items() if v is std][0]})",
          "risk_axes":axes,
          "priority":("P0 - "+" + ".join(axes)) if ("HNDL" in axes or "TNFL-long-lived" in axes) else "P1",
          "tnfl_action":("RE-ANCHOR NOW: countersign the existing long-lived evidence NOW with ML-DSA-65 (FIPS 204) plus an SLH-DSA anchor (FIPS 205, hash-based, for the longest-lived records) while the classical signature is still unforgeable, so its provenance survives the day the classical scheme falls. Hybrid-sign all new evidence. Waiting is the loss: after CRQC, nobody can tell the original from a forgery." if "TNFL-long-lived" in axes else ("Hybrid-sign new artifacts; inventory what already-signed evidence must still verify after 2035 and re-anchor that subset." if "TNFL" in axes else None)),
          "approach":"hybrid first (classical + PQC in parallel), differential-test, then pure PQC cutover",
          "verification":["differential fuzz vs classical implementation","mutation gate: tests must fail when PQC fix is reverted","byte-for-byte behavioral equivalence on non-crypto outputs"]})
        if any(f.get("rule") in TLS_BUDGET_RULES for f in match):
            steps[-1]["tls_first_flight"]=plan_advisory()
    steps.sort(key=lambda s:(risk_rank(s["risk_axes"]),-s["sites"],s["algorithm"]))
    return {"phases":["1. Inventory (done by scanner)","2. Hybrid migration per algorithm, smallest blast radius first","3. Mutation-gated verification","4. Attestation bundle + PR","5. Pure PQC cutover after interop window"],"steps":steps}
