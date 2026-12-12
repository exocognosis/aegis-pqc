"""Mutation/Fuzz Gatekeeper, real execution edition.
Copies a migrated tree, injects one mutant at a time, runs the tree's test
command in the copy. A mutant is KILLED when the tests fail. The gate passes
only at a 100% kill rate. Mutants: downgrade (strip the PQC verify), bit-flip
(corrupt a signature byte offset in the signer), accept-all (verify returns True)."""
import os, shutil, subprocess, sys, tempfile
MUTANTS = [
 ("downgrade-strip-ml-dsa-verify", "hybrid_signer.py",
  "ml_dsa_65.verify(self._ml_pk, _DOM + payload, ml_sig)", "pass  # MUTANT: PQC verify stripped"),
 ("bitflip-signature-slice", "hybrid_signer.py",
  "ml_sig = signature[len(_HDR)+2+n:]", "ml_sig = signature[len(_HDR)+3+n:]  # MUTANT: off-by-one slice"),
 ("accept-all-verify", "hybrid_signer.py",
  "if not signature.startswith(_HDR): return False", "if False: return False  # MUTANT: header check removed"),
]
def _run_tests(tree, timeout=120):
    r=subprocess.run([sys.executable,"-m","pytest","-q","tests/"], cwd=tree, capture_output=True, text=True, timeout=timeout)
    return r.returncode==0
def run_mutation_gate(tree, timeout=120):
    baseline=_run_tests(tree)
    results=[]
    for name, fn, old, new in MUTANTS:
        path=os.path.join(tree,fn); original=open(path).read()
        if old not in original: results.append({"mutant":name,"status":"NOT_APPLICABLE"}); continue
        with tempfile.TemporaryDirectory() as td:
            copy=os.path.join(td,"tree"); shutil.copytree(tree, copy, ignore=shutil.ignore_patterns("__pycache__",".venv"))
            p=os.path.join(copy,fn); open(p,"w").write(open(p).read().replace(old,new))
            passed=_run_tests(copy, timeout)
        results.append({"mutant":name,"status":"SURVIVED" if passed else "KILLED"})
    applicable=[r for r in results if r["status"]!="NOT_APPLICABLE"]
    killed=sum(1 for r in applicable if r["status"]=="KILLED")
    return {"baseline_tests_pass":baseline,"mutants":results,"applicable":len(applicable),
            "killed":killed,"kill_rate":(killed/len(applicable) if applicable else 0),
            "passed": baseline and applicable and killed==len(applicable)}

RS_MUTANTS = [
 ("downgrade-strip-ml-dsa-verify", "src/hybrid.rs",
  "self.ml_pk.verify_digest(|d| Ok(d.update(payload)), &ml_sig).is_ok()", "true /* MUTANT: PQC verify stripped */"),
 ("bitflip-signature-slice", "src/hybrid.rs",
  "let (ed_part, ml_part) = body.split_at(64);", "let (ed_part, ml_part) = body.split_at(63); // MUTANT: off-by-one slice"),
 ("accept-all-verify", "src/hybrid.rs",
  "if !signature.starts_with(HDR) { return false; }", "if false { return false; } // MUTANT: header check removed"),
]
def _run_cmd(tree, cmd, timeout):
    """Run a test command (argv list, never a shell string) in tree.
    NOTE: this executes the target repo's own tests; run it only on trusted
    trees or inside a sandbox (no network, resource limits). See P2 plan."""
    if isinstance(cmd, str): raise TypeError("cmd must be an argv list, not a shell string")
    env=dict(os.environ); env.setdefault("GOFLAGS","-mod=mod")
    try:
        r=subprocess.run(cmd, cwd=tree, capture_output=True, text=True, timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        return False
    return r.returncode==0
def run_mutation_gate_cmd(tree, mutants, cmd, timeout=600):
    baseline=_run_cmd(tree, cmd, timeout); results=[]
    for name, fn, old, new in mutants:
        if old not in open(os.path.join(tree,fn)).read():
            results.append({"mutant":name,"status":"NOT_APPLICABLE"}); continue
        with tempfile.TemporaryDirectory() as td:
            copy=os.path.join(td,"tree")
            shutil.copytree(tree, copy, ignore=shutil.ignore_patterns("__pycache__",".venv","target"))
            p=os.path.join(copy,fn); open(p,"w").write(open(p).read().replace(old,new))
            passed=_run_cmd(copy, cmd, timeout)
        results.append({"mutant":name,"status":"SURVIVED" if passed else "KILLED"})
    applicable=[r for r in results if r["status"]!="NOT_APPLICABLE"]
    killed=sum(1 for r in applicable if r["status"]=="KILLED")
    return {"baseline_tests_pass":baseline,"mutants":results,"applicable":len(applicable),"killed":killed,
            "kill_rate":(killed/len(applicable) if applicable else 0),
            "passed": baseline and bool(applicable) and killed==len(applicable)}

KEX_MUTANTS = [
 ("downgrade-strip-ml-kem-from-combiner", "hybrid_kex.py",
  "return hashlib.sha3_256(ml_ss + x_shared + eph_pk + recipient_pk + _LABEL).digest()", "return hashlib.sha3_256(x_shared + eph_pk + recipient_pk + _LABEL).digest()  # MUTANT: ML-KEM stripped from combiner"),
 ("bitflip-ciphertext-slice", "hybrid_kex.py",
  "eph_pk, ct = body[:32], body[32:32 + _CT_LEN]", "eph_pk, ct = body[:32], body[31:31 + _CT_LEN]  # MUTANT: off-by-one ciphertext slice"),
 ("accept-classical-transcript", "hybrid_kex.py",
  'if not transcript.startswith(_HDR): raise ValueError("not a hybrid transcript")', "if False: raise ValueError(\"not a hybrid transcript\")  # MUTANT: header check removed"),
]

GO_MUTANTS = [
 ("downgrade-strip-ml-dsa-verify", "hybrid.go",
  "return mldsa65.Verify(s.mlPk, payload, nil, mlSig)", "return true // MUTANT: PQC verify stripped"),
 ("bitflip-signature-slice", "hybrid.go",
  "edSig, mlSig := body[:ed25519.SignatureSize], body[ed25519.SignatureSize:]", "edSig, mlSig := body[:ed25519.SignatureSize], body[ed25519.SignatureSize-1:] // MUTANT: off-by-one slice"),
 ("accept-all-verify", "hybrid.go",
  "if !bytes.HasPrefix(signature, hdr) {", "if false { // MUTANT: header check removed"),
]
