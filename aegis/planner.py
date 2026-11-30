def plan(inventory):
    steps=[]
    for alg,count in inventory["by_algorithm"].items():
        match=[f for f in inventory["findings"] if f["algorithm"]==alg]
        axes=[]
        if any(f["harvest_now_decrypt_later"] for f in match): axes.append("HNDL")
        if any(f.get("tnfl_horizon")=="long-lived" for f in match): axes.append("TNFL-long-lived")
        elif any(f.get("trust_now_forge_later") for f in match): axes.append("TNFL")
        steps.append({"algorithm":alg,"sites":count,"replacement":match[0]["replacement"],
          "risk_axes":axes,
          "priority":("P0 - "+" + ".join(axes)) if ("HNDL" in axes or "TNFL-long-lived" in axes) else "P1",
          "tnfl_action":("RE-ANCHOR NOW: countersign the existing long-lived evidence with ML-DSA-65 while the classical signature is still unforgeable, so its provenance survives the day the classical scheme falls. Hybrid-sign all new evidence. Waiting is the loss: after CRQC, nobody can tell the original from a forgery." if "TNFL-long-lived" in axes else ("Hybrid-sign new artifacts; inventory what already-signed evidence must still verify after 2035 and re-anchor that subset." if "TNFL" in axes else None)),
          "approach":"hybrid first (classical + PQC in parallel), differential-test, then pure PQC cutover",
          "verification":["differential fuzz vs classical implementation","mutation gate: tests must fail when PQC fix is reverted","byte-for-byte behavioral equivalence on non-crypto outputs"]})
    steps.sort(key=lambda s:(s["priority"],-s["sites"]))
    return {"phases":["1. Inventory (done by scanner)","2. Hybrid migration per algorithm, smallest blast radius first","3. Mutation-gated verification","4. Attestation bundle + PR","5. Pure PQC cutover after interop window"],"steps":steps}
