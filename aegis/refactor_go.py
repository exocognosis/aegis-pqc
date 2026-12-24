"""Refactorer worker, pattern families GO-ED25519-001 and GO-X25519-001.

The default target is the Go standard library: crypto/mldsa (Go 1.27+) and crypto/mlkem (Go 1.24+). The `go` directive is
raised to the release that has the package, so an older toolchain names the version it needs (or fetches it) instead of
failing on an unknown import. `backend="circl"` keeps the cloudflare/circl ML-DSA signer. `go mod tidy` pins what is
left in go.mod/go.sum; the standard library targets need no module."""
import os, shutil, subprocess
from . import deps, providers
from .go_template import (HYBRID_GO, HYBRID_GO_CIRCL, HYBRID_KEX_GO, KEX_LIB_GO, KEX_TEST_GO, LIB_GO, TEST_GO)
def _env():
    env=dict(os.environ)
    env["PATH"]=env.get("PATH","") + ":" + os.path.expanduser("~/tools/go/bin") + ":" + os.path.expanduser("~/.cargo/bin")
    env.setdefault("GOPATH", os.path.expanduser("~/go"))
    env["GOFLAGS"]="-mod=mod"
    return env
def _refactor(src_dir, out_dir, pattern, source, files):
    if os.path.exists(out_dir): shutil.rmtree(out_dir)
    shutil.copytree(src_dir, out_dir)
    os.makedirs(os.path.join(out_dir,"reference"), exist_ok=True)
    shutil.copy(os.path.join(src_dir,source), os.path.join(out_dir,"reference","reference_original.go.txt"))
    for name, text in files.items():
        with open(os.path.join(out_dir,name),"w",encoding="utf-8") as f: f.write(text)
    raised=deps.raise_go_directive(out_dir, providers.go_minimum(files.values()))
    if raised:
        with open(os.path.join(out_dir,"go.mod"),"w",encoding="utf-8") as f: f.write(raised[1])
    r=subprocess.run(["go","mod","tidy"], cwd=out_dir, env=_env(), capture_output=True, text=True, timeout=300)
    if r.returncode!=0: raise RuntimeError("go mod tidy failed: "+r.stderr[-500:])
    mods=[n for n in ("go.mod","go.sum") if os.path.exists(os.path.join(out_dir,n))]
    return {"pattern":pattern,"out":out_dir,"files_written":[*files,*mods,"reference/reference_original.go.txt"]}
def refactor_go_ed25519(src_dir, out_dir, backend="stdlib"):
    with open(os.path.join(src_dir,"token_service.go")) as f: src=f.read()
    if "crypto/ed25519" not in src or "TokenService" not in src:
        raise ValueError("pattern GO-ED25519-001 not found")
    return _refactor(src_dir, out_dir, "GO-ED25519-001", "token_service.go",
                     {"hybrid.go":HYBRID_GO_CIRCL if backend=="circl" else HYBRID_GO,"token_service.go":LIB_GO,"token_service_test.go":TEST_GO})
def refactor_go_x25519(src_dir, out_dir, backend="stdlib"):
    if backend!="stdlib":
        raise ValueError("GO-X25519-001 always uses the standard library (crypto/mlkem, Go 1.24+); drop --crypto-backend "+backend)
    with open(os.path.join(src_dir,"key_exchange.go")) as f: src=f.read()
    if "crypto/ecdh" not in src or "type KeyExchange struct" not in src:
        raise ValueError("pattern GO-X25519-001 not found")
    return _refactor(src_dir, out_dir, "GO-X25519-001", "key_exchange.go",
                     {"hybrid_kex.go":HYBRID_KEX_GO,"key_exchange.go":KEX_LIB_GO,"key_exchange_test.go":KEX_TEST_GO})
