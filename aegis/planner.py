from .findings import ranked
from . import policy_profile
from .standards import registry, select
from .tls_budget import plan_advisory

# Rules whose plan step gets the TLS first-flight byte budget (aegis/tls_budget.py).
TLS_BUDGET_RULES = ("X509", "TLS_CLASSICAL")

# Execution order by quantum risk: long-lived trust-now-forge-later evidence first (its window closes for good at
# CRQC: it must be re-anchored while the classical signature still proves the original), then harvest-now-decrypt-
# later (recorded traffic is exposed today), then other TNFL, then the rest. Same order as the dashboard.
RISK_ORDER = ("TNFL-long-lived", "HNDL", "TNFL")


def risk_rank(axes) -> int:
    return next((i for i, a in enumerate(RISK_ORDER) if a in axes), len(RISK_ORDER))


def plan(inventory, mode_equivalence=None):
    """mode_equivalence: an aegis.mode_equivalence.evaluate() report. When given, steps it concerns carry a
    `mode_equivalence` block (Layer 1 decision); without it the plan is unchanged."""
    steps=[]
    profile=policy_profile.of(inventory); cnsa=profile!=policy_profile.DEFAULT
    for alg,count in inventory["by_algorithm"].items():
        match=[f for f in ranked(inventory["findings"]) if f["algorithm"]==alg]
        axes=[]
        if any(f["harvest_now_decrypt_later"] for f in match): axes.append("HNDL")
        if any(f.get("tnfl_horizon")=="long-lived" for f in match): axes.append("TNFL-long-lived")
        elif any(f.get("trust_now_forge_later") for f in match): axes.append("TNFL")
        tls = any(f.get("rule") == "TLS_CLASSICAL" for f in match)  # what ML-KEM fixes in a TLS stack is the key exchange
        surface = "key-agreement" if ("ECDH" in alg or "X25519" in alg or tls) else "signature"
        horizon = "long-lived" if any(f.get("tnfl_horizon")=="long-lived" for f in match) else "standard"
        std = select(surface, horizon, profile)
        steps.append({"algorithm":alg,"sites":count,"replacement":match[0]["replacement"],
          "standard":f"{std['algorithm']} ({[k for k,v in registry(profile).items() if v is std][0]})",
          "risk_axes":axes,
          "priority":("P0 - "+" + ".join(axes)) if ("HNDL" in axes or "TNFL-long-lived" in axes) else "P1",
          "tnfl_action":("RE-ANCHOR NOW: countersign the existing long-lived evidence NOW with ML-DSA-65 (FIPS 204) plus an SLH-DSA anchor (FIPS 205, hash-based, for the longest-lived records) while the classical signature is still unforgeable, so its provenance survives the day the classical scheme falls. Hybrid-sign all new evidence. Waiting is the loss: after CRQC, nobody can tell the original from a forgery." if "TNFL-long-lived" in axes else ("Hybrid-sign new artifacts; inventory what already-signed evidence must still verify after 2035 and re-anchor that subset." if "TNFL" in axes else None)),
          "approach":"hybrid first (classical + PQC in parallel), differential-test, then pure PQC cutover",
          "verification":["differential fuzz vs classical implementation","mutation gate: tests must fail when PQC fix is reverted","byte-for-byte behavioral equivalence on non-crypto outputs"]})
        # Sites whose function or file already uses ML-KEM/ML-DSA (findings flag `already_hybrid`).
        present=sum(1 for f in match if "already_hybrid" in f.get("context_flags",()))
        steps[-1]["pqc_present_sites"]=present
        if match and present==len(match):
            steps[-1]["pqc_status"]="present"
            steps[-1]["pqc_note"]=("Every site already sits beside post-quantum code ("+", ".join(inventory.get("pqc_present",{}).get("algorithms") or ["ML-KEM/ML-DSA"])+"): the work is making post-quantum the default for new keys and retiring the classical path, not adding post-quantum.")
        elif present:
            steps[-1]["pqc_status"]="partial"
            steps[-1]["pqc_note"]=f"{present} of {len(match)} sites already sit beside post-quantum code; migrate the rest and make post-quantum the default."
        if mode_equivalence is not None:
            from .mode_equivalence import plan_attachment
            me = plan_attachment(mode_equivalence, match)
            if me:
                steps[-1]["mode_equivalence"] = me
        if any(f.get("rule") in TLS_BUDGET_RULES for f in match) and not cnsa:
            steps[-1]["tls_first_flight"]=plan_advisory()  # sized for ML-DSA-65 / ML-KEM-768 chains only
        if cnsa:
            if steps[-1]["tnfl_action"]: steps[-1]["tnfl_action"]=policy_profile.render(steps[-1]["tnfl_action"], profile)
            steps[-1]["policy_notes"]=[policy_profile.HYBRID_NOTE]+([policy_profile.SLH_NOTE] if horizon=="long-lived" else [])
    for v in (inventory.get("policy") or {}).get("violations", ()):
        kex=v["algorithm"].startswith(("ML-KEM","Kyber"))
        steps.append({"algorithm":v["algorithm"],"sites":len(v["sites"]),"replacement":v["required"],
          "standard":f"{v['required']} ({'FIPS 203' if kex else 'FIPS 205' if v['algorithm'].startswith('SLH') else 'FIPS 204'})",
          "risk_axes":[],"priority":"P1 - POLICY","tnfl_action":None,"policy_violation":True,"locations":v["sites"],
          "approach":f"already post-quantum, but below the {profile} parameter set: raise it to {v['required']}",
          "verification":["every signature, key and ciphertext size limit re-checked for the larger set"]})
    steps.sort(key=lambda s:(risk_rank(s["risk_axes"]),-s["sites"],s["algorithm"]))
    out = {"phases":["1. Inventory (done by scanner)","2. Hybrid migration per algorithm, smallest blast radius first","3. Mutation-gated verification","4. Attestation bundle + PR","5. Pure PQC cutover after interop window"],"steps":steps}
    if cnsa: out["policy_profile"] = profile
    if mode_equivalence is not None:
        out["mode_equivalence"] = {"verdict": mode_equivalence["verdict"], "hold_reasons": mode_equivalence["hold_reasons"]}
    return out
