"""Differential fuzz harness (seeded, reproducible).
Signer mode: random payloads must verify under the hybrid signer, 1-bit
tampered signatures must be rejected, classical-only signatures must be
rejected, and the classical reference must accept its own signatures (sanity).
KEX mode: agreements must match, and a 1-bit tamper anywhere in the transcript
must change the derived secret (or raise).
Also emits cross-language test vectors (payload, hybrid signature, public
material) that a Rust or Go verifier can check without Python."""
import importlib.util, json, os, random, sys
def _load(tree, mod, fname):
    spec=importlib.util.spec_from_file_location(mod, os.path.join(tree,fname))
    m=importlib.util.module_from_spec(spec); sys.path.insert(0, tree); spec.loader.exec_module(m); return m
def _payload(rng):
    kind=rng.randrange(5)
    if kind==0: return bytes(rng.randrange(256) for _ in range(rng.randrange(0,64)))
    if kind==1: return bytes(rng.randrange(256) for _ in range(rng.randrange(64,4096)))
    if kind==2: return (b'{"sub":"user-%d","amt":%d}' % (rng.randrange(10**6), rng.randrange(10**4)))
    if kind==3: return (b"A"*rng.randrange(0,512))
    return ("payload-%d-" % rng.randrange(10**9)).encode()*rng.randrange(1,20)
def fuzz_signer(tree, cases=500, seed=42):
    rng=random.Random(seed)
    ts=_load(tree,"ts_mod","token_service.py"); ref=_load(tree,"ref_mod",os.path.join("reference","reference_original.py"))
    h, c = ts.TokenService(), ref.TokenService()
    stats={"cases":cases,"accept_ok":0,"tamper_rejected":0,"classical_rejected":0,"classical_sanity":0,"failures":[]}
    vectors=[]
    for i in range(cases):
        m=_payload(rng); sig=h.sign(m)
        if h.verify(m,sig): stats["accept_ok"]+=1
        else: stats["failures"].append({"case":i,"kind":"accept"})
        bad=bytearray(sig); pos=rng.randrange(len(bad)); bad[pos]^=(1<<rng.randrange(8))
        if not h.verify(m,bytes(bad)): stats["tamper_rejected"]+=1
        else: stats["failures"].append({"case":i,"kind":"tamper"})
        csig=c.sign(m)
        if c.verify(m,csig): stats["classical_sanity"]+=1
        if not h.verify(m,csig): stats["classical_rejected"]+=1
        else: stats["failures"].append({"case":i,"kind":"classical_accepted"})
        if i<8: vectors.append({"payload_hex":m.hex(),"hybrid_signature_hex":sig.hex(),
            "ed25519_pk_hex":h.public_key_bytes().hex(),"ml_dsa_65_pk_hex":h.public_material()["ml_dsa_65"].hex()})
    stats["passed"]=not stats["failures"] and stats["accept_ok"]==cases
    return stats, vectors
def fuzz_kex(tree, cases=200, seed=42):
    rng=random.Random(seed)
    ke=_load(tree,"kex_mod","key_exchange.py")
    stats={"cases":cases,"agreement_ok":0,"tamper_changes_secret":0,"failures":[]}
    for i in range(cases):
        a,b=ke.KeyExchange(),ke.KeyExchange()
        t,s1=a.initiate(b.public_material())
        try: s2=b.respond(t)
        except Exception: stats["failures"].append({"case":i,"kind":"respond_raised"}); continue
        if s1==s2: stats["agreement_ok"]+=1
        else: stats["failures"].append({"case":i,"kind":"agreement"})
        bad=bytearray(t); pos=rng.randrange(len(bad)); bad[pos]^=(1<<rng.randrange(8))
        try: s3=b.respond(bytes(bad)); changed = s3!=s1
        except Exception: changed=True
        if changed: stats["tamper_changes_secret"]+=1
        else: stats["failures"].append({"case":i,"kind":"tamper_no_effect"})
    stats["passed"]=not stats["failures"] and stats["agreement_ok"]==cases
    return stats, []
def fuzz_tree(tree, cases=500, seed=42):
    if os.path.exists(os.path.join(tree,"hybrid_kex.py")): return ("kex",)+fuzz_kex(tree, min(cases,200), seed)
    return ("signer",)+fuzz_signer(tree, cases, seed)
