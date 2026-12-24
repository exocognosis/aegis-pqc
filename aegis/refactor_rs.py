"""Refactorer worker, pattern family RS-ED25519-001 (Rust)."""
import os, shutil
from .rs_template import HYBRID_RS, HYBRID_RS_AWSLC, LIB_RS, DIFF_TEST, CARGO_TOML, CARGO_TOML_AWSLC
def refactor_rs_ed25519(src_dir, out_dir, backend="rustcrypto"):
    signer, manifest = (HYBRID_RS_AWSLC, CARGO_TOML_AWSLC) if backend=="aws-lc-rs" else (HYBRID_RS, CARGO_TOML)
    src=open(os.path.join(src_dir,"src","lib.rs")).read()
    if "ed25519_dalek" not in src or "TokenService" not in src:
        raise ValueError("pattern RS-ED25519-001 not found")
    if os.path.exists(out_dir): shutil.rmtree(out_dir)
    shutil.copytree(src_dir, out_dir, ignore=shutil.ignore_patterns("target"))
    os.makedirs(os.path.join(out_dir,"reference"), exist_ok=True)
    shutil.copy(os.path.join(src_dir,"src","lib.rs"), os.path.join(out_dir,"reference","reference_original.rs"))
    open(os.path.join(out_dir,"src","hybrid.rs"),"w").write(signer)
    open(os.path.join(out_dir,"src","lib.rs"),"w").write(LIB_RS)
    open(os.path.join(out_dir,"Cargo.toml"),"w").write(manifest)
    os.makedirs(os.path.join(out_dir,"tests"), exist_ok=True)
    open(os.path.join(out_dir,"tests","differential.rs"),"w").write(DIFF_TEST)
    return {"pattern":"RS-ED25519-001","out":out_dir,
            "files_written":["src/hybrid.rs","src/lib.rs","Cargo.toml","tests/differential.rs","reference/reference_original.rs"]}
