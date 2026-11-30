def plan(inventory):
    steps=[]
    for alg,count in inventory["by_algorithm"].items():
        match=[f for f in inventory["findings"] if f["algorithm"]==alg]
        steps.append({"algorithm":alg,"sites":count,"replacement":match[0]["replacement"],
          "priority":"P0 - harvest-now-decrypt-later" if any(f["harvest_now_decrypt_later"] for f in match) else "P1",
          "approach":"hybrid first (classical + PQC in parallel), differential-test, then pure PQC cutover",
          "verification":["differential fuzz vs classical implementation","mutation gate: tests must fail when PQC fix is reverted","byte-for-byte behavioral equivalence on non-crypto outputs"]})
    steps.sort(key=lambda s:(s["priority"],-s["sites"]))
    return {"phases":["1. Inventory (done by scanner)","2. Hybrid migration per algorithm, smallest blast radius first","3. Mutation-gated verification","4. Attestation bundle + PR","5. Pure PQC cutover after interop window"],"steps":steps}
