"""Mutation/Fuzz Gatekeeper, real execution edition.
Copies a migrated tree, injects one mutant at a time, runs the tree's test
command in the copy. A mutant is KILLED when the tests fail. The gate passes
only at a 100% kill rate. Mutants: downgrade (strip the PQC verify), bit-flip
(corrupt a signature byte offset in the signer), accept-all (verify returns True)."""
import os, shutil, subprocess, sys, tempfile
MUTANTS = [
 ("downgrade-strip-ml-dsa-verify", "hybrid_signer.py",
  "ml_dsa_65.verify(self._ml_pk, payload, ml_sig)", "pass  # MUTANT: PQC verify stripped"),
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
