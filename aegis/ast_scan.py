"""AST-aware scan pass for Python: precise crypto API detection that does not
fire on comments or strings, complementing the line-regex pass."""
import ast, os
from .rules import TNFL_BASE, TNFL_LONG_LIVED
CALL_RULES = {("hashlib","md5"):"SHA1_MD5", ("hashlib","sha1"):"SHA1_MD5",
  ("ed25519","SigningKey"):"ED25519", ("ed25519","VerifyingKey"):"ED25519",
  ("rsa","generate_private_key"):"RSA_KEYGEN", ("jwt","encode"):"JWT_CLASSICAL",
  ("jwt","decode"):"JWT_CLASSICAL"}
ALG = {"SHA1_MD5":("SHA-1/MD5","hash",2,False,"SHA-256/512 (no PQC impact)"),
       "ED25519":("Ed25519","signature",3,False,"Hybrid Ed25519 + ML-DSA-65"),
       "RSA_KEYGEN":("RSA","signature/keygen",3,True,"ML-DSA-65 / ML-KEM-768"),
       "JWT_CLASSICAL":("JWT RS256/ES256","signature",2,False,"ML-DSA JWT (alg migration)")}
def scan_python_file(path, rel):
    if not os.path.isfile(path): return []  # a named pipe would block
    try: tree=ast.parse(open(path, encoding="utf-8", errors="ignore").read())
    except Exception: return []
    aliases={}; from_imports={}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names: aliases[a.asname or a.name.split(".")[0]]=a.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module:
            for a in node.names: from_imports[a.asname or a.name]=(node.module.split(".")[0], a.name)
    out=[]
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call): continue
        f=node.func; mod=attr=None
        if isinstance(f, ast.Attribute):
            attr=f.attr
            if isinstance(f.value, ast.Name): mod=aliases.get(f.value.id, f.value.id)
        elif isinstance(f, ast.Name) and f.id in from_imports:
            mod, attr = from_imports[f.id]
        rid=CALL_RULES.get((mod,attr))
        if not rid: continue
        alg,cat,sev,hndl,rep=ALG[rid]
        tnfl=TNFL_BASE.get(rid, False)
        out.append({"rule":rid,"file":rel,"line":node.lineno,"language":"Python","algorithm":alg,"category":cat,
          "severity":sev,"harvest_now_decrypt_later":hndl,"replacement":rep,"source":"ast",
          "trust_now_forge_later":tnfl,"tnfl_horizon":"standard" if tnfl else "n/a",
          "tnfl_reason":"AST-verified signature API call." if tnfl else "Not an authenticity surface.",
          "snippet":f"{mod}.{attr}(...) [AST]"})
    return out
def ast_pass(root, existing):
    found=[]
    for dirpath,_dirs,files in os.walk(root):
        for fn in files:
            if fn.endswith(".py"):
                p=os.path.join(dirpath,fn); rel=os.path.relpath(p,root)
                for af in scan_python_file(p, rel):
                    dup=any(e["file"]==af["file"] and e["algorithm"]==af["algorithm"] and abs(e["line"]-af["line"])<=3 for e in existing)
                    if not dup: found.append(af)
    return found
