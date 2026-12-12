"""Differential fuzz harness (seeded, reproducible).
Signer mode: random payloads must verify under the hybrid signer, 1-bit
tampered signatures must be rejected, classical-only signatures must be
rejected, and the classical reference must accept its own signatures (sanity).
KEX mode: agreements must match, and a 1-bit tamper anywhere in the transcript
must change the derived secret (or raise).
Malformed inputs (both modes): truncated, oversized, random-length and
length-field-corrupted signatures must make verify return False without
raising; truncated, oversized and random transcripts must make respond raise
or return a different secret. A crash-free False is what a parser must give
for hostile input.
Also emits cross-language test vectors (payload, hybrid signature, public
material) that a Rust or Go verifier can check without Python."""
import importlib.util, json, os, random, re, sys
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
def _malformed(rng, valid, hdr_len):
    """Hostile variants of a valid blob: truncations (incl. at the header and field boundaries),
    oversized tails, random bytes, and (when the blob has a u16 length after a header) a corrupted length."""
    n=len(valid); cuts={0,1,hdr_len,hdr_len+2,hdr_len+2+64,n-1,rng.randrange(n)}
    out=[("truncated",valid[:k]) for k in sorted(c for c in cuts if 0<=c<n)]
    out.append(("oversized",valid+bytes(rng.randrange(256) for _ in range(rng.randrange(1,4097)))))
    out.append(("random",bytes(rng.randrange(256) for _ in range(rng.randrange(0,2*n)))))
    if n>=hdr_len+2:
        b=bytearray(valid); b[hdr_len:hdr_len+2]=rng.randrange(65536).to_bytes(2,"big"); out.append(("length_field",bytes(b)))
    return out
def _hdr_len(blob):
    m=re.match(rb"AEGIS-HYBRID-(?:KEX-)?\d+", blob)
    return m.end() if m else 0
def _verify(h, stats, i, m, sig, what):
    """h.verify, with a raise recorded as a failure (the API contract is a bool) and read as not-accepted."""
    try: return h.verify(m, sig)
    except Exception as e:
        stats["failures"].append({"case":i,"kind":"verify_raised","input":what,"error":type(e).__name__}); return None
def fuzz_signer(tree, cases=500, seed=42):
    rng=random.Random(seed)
    ts=_load(tree,"ts_mod","token_service.py"); ref=_load(tree,"ref_mod",os.path.join("reference","reference_original.py"))
    h, c = ts.TokenService(), ref.TokenService()
    stats={"cases":cases,"accept_ok":0,"tamper_rejected":0,"classical_rejected":0,"classical_sanity":0,
           "malformed_rejected":0,"failures":[]}
    vectors=[]
    for i in range(cases):
        m=_payload(rng); sig=h.sign(m)
        if _verify(h,stats,i,m,sig,"valid"): stats["accept_ok"]+=1
        else: stats["failures"].append({"case":i,"kind":"accept"})
        bad=bytearray(sig); pos=rng.randrange(len(bad)); bad[pos]^=(1<<rng.randrange(8))
        ok=_verify(h,stats,i,m,bytes(bad),"tampered")
        if ok is False: stats["tamper_rejected"]+=1
        elif ok: stats["failures"].append({"case":i,"kind":"tamper"})
        csig=c.sign(m)
        if c.verify(m,csig): stats["classical_sanity"]+=1
        ok=_verify(h,stats,i,m,csig,"classical")
        if ok is False: stats["classical_rejected"]+=1
        elif ok: stats["failures"].append({"case":i,"kind":"classical_accepted"})
        for kind,blob in _malformed(rng,sig,_hdr_len(sig)):
            ok=_verify(h,stats,i,m,blob,kind)
            if ok is False: stats["malformed_rejected"]+=1
            elif ok is not None: stats["failures"].append({"case":i,"kind":"malformed_accepted","input":kind})
        if i<8: vectors.append({"payload_hex":m.hex(),"hybrid_signature_hex":sig.hex(),
            "ed25519_pk_hex":h.public_key_bytes().hex(),"ml_dsa_65_pk_hex":h.public_material()["ml_dsa_65"].hex()})
    stats["passed"]=not stats["failures"] and stats["accept_ok"]==cases
    return stats, vectors
def fuzz_kex(tree, cases=200, seed=42):
    rng=random.Random(seed)
    ke=_load(tree,"kex_mod","key_exchange.py")
    stats={"cases":cases,"agreement_ok":0,"tamper_changes_secret":0,"malformed_rejected":0,"failures":[]}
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
        for kind,blob in _malformed(rng,t,_hdr_len(t)):
            if kind=="length_field": continue  # the transcript has no length field
            try: s4=b.respond(blob); rejected = s4!=s1
            except Exception: rejected=True
            if rejected: stats["malformed_rejected"]+=1
            else: stats["failures"].append({"case":i,"kind":"malformed_accepted","input":kind})
    stats["passed"]=not stats["failures"] and stats["agreement_ok"]==cases
    return stats, []
def fuzz_tree(tree, cases=500, seed=42):
    if os.path.exists(os.path.join(tree,"hybrid_kex.py")): return ("kex",)+fuzz_kex(tree, min(cases,200), seed)
    return ("signer",)+fuzz_signer(tree, cases, seed)
