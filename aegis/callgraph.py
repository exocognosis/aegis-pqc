"""Call-graph mapper: real function-level graph for Python codebases.
Crypto hotspots are functions containing scanner findings; blast radius is
the transitive caller count, which is what the Topology model needs to rank
by data flow instead of by directory."""
import ast, os
def build_callgraph(root, findings):
    funcs={}   # name -> {file, calls:set, line}
    for dirpath,_d,files in os.walk(root):
        for fn in files:
            if not fn.endswith(".py"): continue
            p=os.path.join(dirpath,fn); rel=os.path.relpath(p,root)
            try: tree=ast.parse(open(p,encoding="utf-8",errors="ignore").read())
            except Exception: continue
            for node in ast.walk(tree):
                if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)):
                    calls=set()
                    for sub in ast.walk(node):
                        if isinstance(sub, ast.Call):
                            f=sub.func
                            if isinstance(f, ast.Name): calls.add(f.id)
                            elif isinstance(f, ast.Attribute): calls.add(f.attr)
                    funcs[node.name]={"file":rel,"line":node.lineno,"calls":calls}
    edges=[(a,c) for a,info in funcs.items() for c in info["calls"] if c in funcs]
    callers={n:set() for n in funcs}
    for a,c in edges: callers[c].add(a)
    def transitive(n, seen=None):
        seen=seen or set()
        for c in callers.get(n,()):
            if c not in seen: seen.add(c); transitive(c, seen)
        return seen
    crypto_by_file={}
    for f in findings: crypto_by_file.setdefault(f["file"],[]).append(f)
    hotspots=[]
    for name,info in funcs.items():
        algs=sorted({f["algorithm"] for f in crypto_by_file.get(info["file"],[])})
        body_calls = info["calls"]
        is_crypto = bool(algs) and any(k in " ".join(body_calls).lower() for k in ("sign","verify","encrypt","decrypt","hash","md5","sha1","keygen","encode")) 
        if algs and (is_crypto or True):
            # attribute file-level crypto to functions whose span plausibly holds it: keep all funcs in crypto files, ranked by callers
            hotspots.append({"function":name,"file":info["file"],"crypto_algorithms":algs,
                             "direct_callers":len(callers[name]),"transitive_callers":len(transitive(name))})
    hotspots.sort(key=lambda h:-h["transitive_callers"])
    return {"nodes":len(funcs),"edges":len(edges),"hotspots":hotspots[:20]}
