"""Refactorer worker, pattern family GO-ED25519-001. Runs `go mod tidy` in the
output tree so the CIRCL dependency is pinned in go.mod/go.sum."""
import os, shutil, subprocess
from .go_template import HYBRID_GO, LIB_GO, TEST_GO
def refactor_go_ed25519(src_dir, out_dir):
    src=open(os.path.join(src_dir,"token_service.go")).read()
    if "crypto/ed25519" not in src or "TokenService" not in src:
        raise ValueError("pattern GO-ED25519-001 not found")
    if os.path.exists(out_dir): shutil.rmtree(out_dir)
    shutil.copytree(src_dir, out_dir)
    os.makedirs(os.path.join(out_dir,"reference"), exist_ok=True)
    shutil.copy(os.path.join(src_dir,"token_service.go"), os.path.join(out_dir,"reference","reference_original.go.txt"))
    open(os.path.join(out_dir,"hybrid.go"),"w").write(HYBRID_GO)
    open(os.path.join(out_dir,"token_service.go"),"w").write(LIB_GO)
    open(os.path.join(out_dir,"token_service_test.go"),"w").write(TEST_GO)
    env=dict(os.environ)
    env["PATH"]=env.get("PATH","") + ":" + os.path.expanduser("~/tools/go/bin") + ":" + os.path.expanduser("~/.cargo/bin")
    env.setdefault("GOPATH", os.path.expanduser("~/go"))
    env["GOFLAGS"]="-mod=mod"
    r=subprocess.run(["go","mod","tidy"], cwd=out_dir, env=env, capture_output=True, text=True, timeout=300)
    if r.returncode!=0: raise RuntimeError("go mod tidy failed: "+r.stderr[-500:])
    return {"pattern":"GO-ED25519-001","out":out_dir,
            "files_written":["hybrid.go","token_service.go","token_service_test.go","go.mod","go.sum","reference/reference_original.go.txt"]}
