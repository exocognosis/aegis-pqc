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
def run_mutation_gate(tree, timeout=120):
    return run_mutation_gate_cmd(tree, MUTANTS, [sys.executable,"-m","pytest","-q","tests/"], timeout)

RS_MUTANTS = [
 ("downgrade-strip-ml-dsa-verify", "src/hybrid.rs",
  "self.ml_pk.verify_digest(|d| { d.update(DOM); d.update(payload); Ok(()) }, &ml_sig).is_ok()", "{ let _ = &ml_sig; true } /* MUTANT: PQC verify stripped */"),
 ("bitflip-signature-slice", "src/hybrid.rs",
  "let (ed_part, ml_part) = body.split_at(64);", "let (ed_part, ml_part) = body.split_at(63); // MUTANT: off-by-one slice"),
 ("accept-all-verify", "src/hybrid.rs",
  "if !signature.starts_with(HDR) { return false; }", "if false { return false; } // MUTANT: header check removed"),
]
def _run_cmd(tree, cmd, timeout, extra_env=None):
    """Run a test command (argv list, never a shell string) in tree.
    NOTE: this executes the target repo's own tests; run it only on trusted
    trees or inside a sandbox (no network, resource limits). See P2 plan."""
    if isinstance(cmd, str): raise TypeError("cmd must be an argv list, not a shell string")
    env=dict(os.environ); env.setdefault("GOFLAGS","-mod=mod"); env.update(extra_env or {})
    try:
        r=subprocess.run(cmd, cwd=tree, capture_output=True, text=True, timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        return False
    return r.returncode==0
# Compiled languages: how to build the tests without running them. A mutant that does not compile fails the test
# command without any test judging it, so it is BUILD_FAILED, never KILLED.
BUILD_ONLY = {"go": ["go","test","-run","^$","./..."], "cargo": ["cargo","test","--quiet","--no-run"]}
def run_mutation_gate_cmd(tree, mutants, cmd, timeout=600):
    """Every listed mutant must apply, build and be killed. A mutant whose text is no longer in the file is
    NOT_APPLICABLE and FAILS the gate: a template edit that outdates a mutant would otherwise drop it silently, and
    the gate would pass without testing that the post-quantum check can be removed."""
    results=[]; build=BUILD_ONLY.get(cmd[0])
    with tempfile.TemporaryDirectory() as shared:
        # Cargo: dependencies compile once for all mutants. The crate under test is keyed by its own path, so each
        # mutant copy is still built from its own source.
        env={"CARGO_TARGET_DIR":os.path.join(shared,"target")} if cmd[0]=="cargo" else None
        baseline=_run_cmd(tree, cmd, timeout, env)
        for name, fn, old, new in mutants:
            with open(os.path.join(tree,fn)) as f: applies=old in f.read()
            if not applies:
                results.append({"mutant":name,"status":"NOT_APPLICABLE"}); continue
            with tempfile.TemporaryDirectory() as td:
                copy=os.path.join(td,"tree")
                shutil.copytree(tree, copy, ignore=shutil.ignore_patterns("__pycache__",".venv","target"))
                p=os.path.join(copy,fn)
                with open(p) as f: text=f.read()
                with open(p,"w") as f: f.write(text.replace(old,new))
                if build and not _run_cmd(copy, build, timeout, env): status="BUILD_FAILED"
                else: status="SURVIVED" if _run_cmd(copy, cmd, timeout, env) else "KILLED"
            results.append({"mutant":name,"status":status})
    killed=sum(1 for r in results if r["status"]=="KILLED")
    return {"baseline_tests_pass":baseline,"mutants":results,"applicable":sum(1 for r in results if r["status"]!="NOT_APPLICABLE"),
            "killed":killed,"kill_rate":(killed/len(results) if results else 0),
            "passed": baseline and bool(results) and killed==len(results)}

KEX_MUTANTS = [
 ("downgrade-strip-ml-kem-from-combiner", "hybrid_kex.py",
  "return hashlib.sha3_256(ml_ss + x_shared + eph_pk + recipient_pk + _LABEL).digest()", "return hashlib.sha3_256(x_shared + eph_pk + recipient_pk + _LABEL).digest()  # MUTANT: ML-KEM stripped from combiner"),
 ("bitflip-ciphertext-slice", "hybrid_kex.py",
  "eph_pk, ct = body[:32], body[32:]", "eph_pk, ct = body[:32], body[31:-1]  # MUTANT: off-by-one ciphertext slice"),
 ("accept-classical-transcript", "hybrid_kex.py",
  'if not transcript.startswith(_HDR): raise ValueError("not a hybrid transcript")', "if False: raise ValueError(\"not a hybrid transcript\")  # MUTANT: header check removed"),
]

RS_AWSLC_MUTANTS = [
 ("downgrade-strip-ml-dsa-verify", "src/hybrid.rs",
  "UnparsedPublicKey::new(&ML_DSA_65, &self.ml_pk).verify(&msg, ml_part).is_ok()", "{ let _ = (&ML_DSA_65, &self.ml_pk, ml_part); true } /* MUTANT: PQC verify stripped */"),
 *RS_MUTANTS[1:],
]
GO_MUTANTS = [
 ("downgrade-strip-ml-dsa-verify", "hybrid.go",
  "return mldsa.Verify(s.mlPk, domMsg(payload), mlSig, nil) == nil", "return len(mlSig) >= 0 // MUTANT: PQC verify stripped"),
 ("bitflip-signature-slice", "hybrid.go",
  "edSig, mlSig := body[:ed25519.SignatureSize], body[ed25519.SignatureSize:]", "edSig, mlSig := body[:ed25519.SignatureSize], body[ed25519.SignatureSize-1:] // MUTANT: off-by-one slice"),
 ("accept-all-verify", "hybrid.go",
  "if !bytes.HasPrefix(signature, hdr) {", "if false && !bytes.HasPrefix(signature, hdr) { // MUTANT: header check removed"),
]
GO_CIRCL_MUTANTS = [
 ("downgrade-strip-ml-dsa-verify", "hybrid.go",
  "return mldsa65.Verify(s.mlPk, domMsg(payload), nil, mlSig)", "return len(mlSig) >= 0 // MUTANT: PQC verify stripped"),
 *GO_MUTANTS[1:],
]
GO_KEX_MUTANTS = [
 ("downgrade-strip-ml-kem-from-combiner", "hybrid_kex.go",
  "\th.Write(mlSS)\n", "\t_ = mlSS // MUTANT: ML-KEM stripped from combiner\n"),
 ("bitflip-ciphertext-slice", "hybrid_kex.go",
  "ephPk, ct := body[:xLen], body[xLen:]", "ephPk, ct := body[:xLen], body[xLen-1:len(body)-1] // MUTANT: off-by-one ciphertext slice"),
 ("accept-classical-transcript", "hybrid_kex.go",
  "if !bytes.HasPrefix(transcript, kexHdr) {", "if false && !bytes.HasPrefix(transcript, kexHdr) { // MUTANT: header check removed"),
]
