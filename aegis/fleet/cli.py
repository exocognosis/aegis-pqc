"""`aegis fleet ...` (fleet planner design, section 10). Thin wiring over the fleet modules.

Exit codes: 0 ok, 1 other error, 2 usage or manifest error, 3 ledger verification failure, 4 operator or writer key
error (no TTY, wrong passphrase, key missing), 5 forge conflict or error in `next` (partial results are printed).

Every command except `init`, `verify`, `trust update` and `repin` loads the manifest and verifies the ledger first.
`trust update` cannot: the edited manifest no longer matches the ledger by design, so it checks the chain only
(ledger.trust_update); `repin` checks chain and manifest but not the genesis pin it replaces (ledger.repin).
Operator-only commands (`init`, `edge`, `key add`, `confirm`, `override`, `trust update`, `repin`, `ack-graph`) end in
operator_key.sign, which needs an interactive prompt.
"""
import argparse
import json
import os
import re
import sys
import time

from .. import keystore
from . import discover, executor, keys, ledger as L, manifest, operator_key, planner
from .report import blocked_pr_line, plan_doc, status_doc
from .forge import ForgeError
from .state import MODES, state_from_ledger


def _forge():
    """The forge for real runs. Tests replace this module attribute (there is deliberately no CLI flag)."""
    from .forge import GhCliForge
    return GhCliForge()


def _now():
    return time.time()


def _out(*a):
    print(*a)


def _common(p):
    p.add_argument("--manifest", default="aegis-fleet.toml")
    p.add_argument("--fleet-dir", default=".aegis-fleet")


def _parser():
    ap = argparse.ArgumentParser(prog="aegis fleet", allow_abbrev=False)
    sub = ap.add_subparsers(dest="cmd", required=True)

    def add(parent, name, **kw):
        p = parent.add_parser(name, allow_abbrev=False, **kw)
        _common(p)
        return p

    p = add(sub, "init", help="starter manifest (with --from-repos) and the genesis entry")
    p.add_argument("--from-repos", nargs="+", metavar="REPO")
    p.add_argument("--name", help="fleet name for a starter manifest (default: the current directory's name)")
    p = add(sub, "trust")
    ts = p.add_subparsers(dest="sub", required=True)
    add(ts, "update")
    add(sub, "repin", help="pin this machine to a rebuilt ledger (signed by an operator already pinned here)")
    add(sub, "ack-graph", help="acknowledge the current manifest graph (services, roles, keys, lifetimes, edges)")
    add(sub, "discover")
    p = add(sub, "edge")
    es = p.add_subparsers(dest="sub", required=True)
    for n in ("accept", "reject"):
        q = add(es, n)
        q.add_argument("verifier"); q.add_argument("signer")
    p = add(sub, "key")
    ks = p.add_subparsers(dest="sub", required=True)
    q = add(ks, "add")
    q.add_argument("signer"); q.add_argument("file"); q.add_argument("--ed25519")
    p = add(sub, "peer-keys")
    p.add_argument("verifier"); p.add_argument("--out")
    p = add(sub, "plan")
    p.add_argument("--json", action="store_true")
    p = add(sub, "next")
    p.add_argument("--execute", action="store_true")
    p.add_argument("--max-repos", type=int)
    p.add_argument("--no-ci", action="store_true",
                   help="do not check CI on open code pull requests (default: a failing check's log is fed back to a "
                        "new remediation that updates the same pull request, at most --ci-attempts times)")
    p.add_argument("--ci-attempts", type=int, default=executor.DEFAULT_CI_ATTEMPTS,
                   help=f"CI-driven fixes per pull request (default {executor.DEFAULT_CI_ATTEMPTS})")
    p.add_argument("--answers", metavar="DIR", help="answer-book mode: replay each service's answers from "
                   "DIR/<service>/NN-<op>.json (no API calls; a missing answer writes its request file there and "
                   "the item HOLDs; see inference/adapters/answer_book.py). Overrides --provider")
    p.add_argument("--answers-model", default="unknown-model", help="model name recorded for --answers runs")
    from ..cli import _provider_args
    _provider_args(p)
    p = add(sub, "confirm")
    p.add_argument("service"); p.add_argument("mode", choices=MODES); p.add_argument("--manual", action="store_true")
    p.add_argument("--peer-keys", nargs="?", const="", default=None, metavar="SHA3")
    p = add(sub, "override")
    p.add_argument("signer"); p.add_argument("what", choices=["external-verifiers"]); p.add_argument("--reason", required=True)
    p = add(sub, "status")
    p.add_argument("--json", action="store_true")
    p = add(sub, "verify")
    p.add_argument("--trust", metavar="FP")
    return ap


# ---------------------------------------------------------------- helpers

def _open(a, verify=True):
    fleet = manifest.load(a.manifest)
    led = L.Ledger(a.fleet_dir, fleet)
    if verify:
        led.verify()
    return fleet, led


def _state(fleet, led):
    return state_from_ledger(led.entries(), fleet)


def _slug(repo, taken):
    base = re.sub(r"[^a-z0-9._-]+", "-", os.path.basename(repo.rstrip("/")).removesuffix(".git").lower()).strip("-._")
    base = base or "service"
    sid, i = base, 2
    while sid in taken:
        sid, i = f"{base}-{i}", i + 1
    taken.add(sid)
    return sid


def _starter(a):
    from .. import signing
    writer = keystore.fp(signing.load_keypair()[0])
    operator = operator_key.fingerprint()
    taken = set()
    q = lambda s: json.dumps(s)  # a JSON string is a valid TOML basic string
    lines = ["# Starter fleet manifest written by `aegis fleet init --from-repos`.",
             "# Edit each service: roles (signer and/or verifier), signer_ed25519_public_keys and",
             "# max_signature_lifetime for signers, language, path, and the [[trust]] edges.", "",
             "version = 1", f"fleet = {q(a.name or os.path.basename(os.getcwd()) or 'fleet')}", ""]
    for repo in a.from_repos:
        lines += ["[[service]]", f"id = {q(_slug(repo, taken))}", f"repo = {q(repo)}", 'language = "Python"',
                  'roles = ["verifier"]', ""]
    lines += ["[ledger]", f"writers = [{q(writer)}]", f"operators = [{q(operator)}]", ""]
    with open(a.manifest, "x") as f:  # "x": never overwrite
        f.write("\n".join(lines))


# ---------------------------------------------------------------- commands

def _init(a):
    if a.from_repos and not os.path.exists(a.manifest):
        _starter(a)
        _out(f"wrote starter manifest {a.manifest}; edit roles, keys and trust edges")
    os.makedirs(a.fleet_dir, exist_ok=True)
    fleet = manifest.load(a.manifest)
    e = L.init_genesis(a.fleet_dir, fleet, L.actor("cli"))
    _out(f"genesis written (seq {e['seq']}, signer {e['signer_fp']})")
    if not L.pin_matches(a.fleet_dir, [e]):
        _out("this fleet directory is pinned to a different genesis on this machine: every command refuses this "
             "ledger until an operator pinned here runs `aegis fleet repin`")
    return 0


def _ack_graph(a):
    fleet, led = _open(a)
    e = executor.graph_ack(led, L.actor("cli"))
    current = manifest.graph_sha3(fleet)
    _out(f"manifest graph {current} already acknowledged" if e is None
         else f"manifest graph {current} acknowledged (seq {e['seq']})")
    return 0


def _repin(a):
    r = L.repin(a.fleet_dir, manifest.load(a.manifest))
    _out(f"genesis {r['genesis_sha3']} pinned" + (f" (repinned, signed by {r['signer_fp']})" if r["repinned"]
                                                  else " (already pinned or first sight; no signature needed)"))
    return 0


def _trust_update(a):
    fleet = manifest.load(a.manifest)
    e = L.trust_update(a.fleet_dir, fleet, L.actor("cli"))
    _out(f"trust updated (seq {e['seq']})")
    return 0


def _discover(a):
    fleet, led = _open(a)
    work = os.path.join(a.fleet_dir, "work")
    checkouts = {sid: executor.Checkout(svc, os.path.join(os.path.abspath(work), sid)).path
                 for sid, svc in fleet.services.items()}
    sugg = discover.suggest(fleet, checkouts, _state(fleet, led))
    written = discover.record(led, sugg, L.actor("cli"))
    for s in sugg:
        _out(f"suggested: {s['verifier']} verifies {s['signer']} ({len(s['evidence'])} evidence)")
    _out(f"{len(sugg)} suggestion(s), {len(written)} recorded")
    return 0


def _edge(a):
    fleet, led = _open(a)
    fn = executor.edge_accept if a.sub == "accept" else executor.edge_reject
    e = fn(led, a.verifier, a.signer, L.actor("cli"))
    _out(f"edge {a.verifier} <- {a.signer} {'accepted' if a.sub == 'accept' else 'rejected'} (seq {e['seq']})")
    return 0


def _read_key(path):
    raw = open(path, "rb").read()
    if len(raw) != keys.ML_DSA_65_PK_LEN:
        try:
            raw = bytes.fromhex(raw.decode().strip())
        except (ValueError, UnicodeDecodeError):
            pass
    return raw


def _key_add(a):
    fleet, led = _open(a)
    e = keys.add_key(led, fleet, a.signer, _read_key(a.file), a.ed25519, L.actor("cli"))
    _out(f"key collected for {a.signer} (seq {e['seq']})")
    return 0


def _peer_keys(a):
    fleet, led = _open(a)
    svc = fleet.services.get(a.verifier)
    if svc is None or "verifier" not in svc.roles:
        print(f"error: {a.verifier!r} is not a verifier in the manifest", file=sys.stderr)
        return 2
    st = _state(fleet, led)
    mapping = keys.peer_keys(fleet, st, a.verifier)
    # the JSON goes to stdout (or --out); the hash line always goes to stderr, so stdout stays pipeable
    if a.out:
        sha = keys.write_peer_keys(a.out, mapping)
    else:
        sha = planner.peer_keys_sha3(fleet, st, a.verifier)
        _out(json.dumps(mapping, sort_keys=True, separators=(",", ":")))
    print(f"peer_keys_sha3 {sha}", file=sys.stderr)
    return 0


def _plan(a):
    fleet, led = _open(a)
    st = _state(fleet, led)
    actions = planner.plan(fleet, st, _now())
    doc = plan_doc(fleet, st, actions)
    if a.json:
        _out(json.dumps(doc, indent=2))
        return 0
    # violations first, then open config pull requests that must not be merged now, then the rest
    actions = [x for x in actions if x.kind == "violation"] + [None] + [x for x in actions if x.kind != "violation"]
    for x in actions:
        if x is None:
            for p in doc["blocked_pull_requests"]:
                _out(blocked_pr_line(p))
            continue
        what = x.kind if x.target_mode is None or x.kind == "violation" else f"{x.kind} -> {x.target_mode}"
        tag = "VIOLATION" if x.kind == "violation" else ("ALLOW" if x.allowed else "BLOCK")
        _out(f"{tag:9} {x.service}: {what}" + ("" if x.allowed and x.kind != "violation" else f"  [{'; '.join(x.blocked_by)}]"))
    return 0


def _apply_defaults(a, fleet, argv):
    d = fleet.defaults
    for k in ("model", "base_url", "region", "project"):
        if getattr(a, k, None) is None and d.get(k):
            setattr(a, k, d[k])
    if "--provider" not in argv and d.get("provider"):
        a.provider = d["provider"]


def _next(a, argv):
    from .. import cli as aegis_cli
    from ..remediate.orchestrator import Budgets
    from ..sandbox import SandboxRunner
    fleet, led = _open(a)
    _apply_defaults(a, fleet, argv)
    if a.answers:
        from ..inference.adapters import AnswerBookPort
        if not os.path.isdir(a.answers):
            print(f"error: --answers: not a directory: {a.answers}", file=sys.stderr)
            return 2
        port = lambda sid: AnswerBookPort(os.path.join(a.answers, sid), model=a.answers_model)
    else:
        port = lambda _sid: aegis_cli._make_port(a)
    forge = _forge()
    actor = L.actor("cli")
    failed = False
    for r in executor.refresh(led, fleet, forge, actor):
        _out(f"pr {r['url']}: {r.get('state') or 'error: ' + r['error']}")
        failed |= "error" in r
    dry = not a.execute
    sandbox = SandboxRunner(backend=a.sandbox, image=a.image, limits=aegis_cli._limits(a))
    budgets = Budgets(patch_attempts=a.attempts, test_attempts=a.test_attempts)
    orch_opts = {"allow_unsandboxed": a.allow_unsandboxed, **aegis_cli._deps_opts(a)}
    cap = a.max_repos if a.max_repos is not None else fleet.defaults.get("max_repos_per_run", 5)
    calls = 0
    if not a.no_ci:
        for r in executor.ci(fleet, led, forge, port=port, workdir=os.path.join(a.fleet_dir, "work"), dry_run=dry,
                             actor=actor, sandbox=sandbox, budgets=budgets, orchestrator_options=orch_opts,
                             max_attempts=a.ci_attempts, max_repos=cap):
            rest = {k: v for k, v in r.items() if k not in ("service", "pr")}
            _out(f"ci {r['pr']} ({r['service']}): {json.dumps(rest, sort_keys=True)}")
            failed |= "conflict" in r or "error" in r
            calls += r.get("estimated_model_calls") or 0
            cap -= 1 if r.get("model_run") else 0  # a CI fix uses the same per-run cap as code actions
        cap = max(0, cap)
    actions = planner.plan(fleet, _state(fleet, led), _now())
    results = executor.execute(
        fleet, led, forge, actions, port=port,
        workdir=os.path.join(a.fleet_dir, "work"), dry_run=dry, max_repos=cap, actor=actor,
        sandbox=sandbox, budgets=budgets, orchestrator_options=orch_opts)
    if dry:
        _out("DRY RUN: nothing pushed, no model calls. Pass --execute to act.")
    for r in results:
        what = r["kind"] if not r.get("target_mode") or r["kind"] == "violation" else f"{r['kind']} -> {r['target_mode']}"
        rest = {k: v for k, v in r.items() if k not in ("service", "kind", "target_mode", "dry_run")}
        calls += r.get("estimated_model_calls") or 0
        _out(f"{r['service']}: {what}  {json.dumps(rest, sort_keys=True)}" if rest else f"{r['service']}: {what}")
        failed |= "conflict" in r or "error" in r
    if dry:
        _out(f"estimated model calls: {calls}")
    return 5 if failed else 0


def _confirm(a):
    fleet, led = _open(a)
    st = _state(fleet, led)
    expected = planner.peer_keys_sha3(fleet, st, a.service) if a.service in fleet.services else None
    if a.peer_keys == "":
        _out("--peer-keys needs the SHA3-256 of the peer-key file you deployed (retype it).")
        _out(f"current expected value for {a.service}: {expected}")
        return 2
    if a.peer_keys is not None and expected is not None and a.peer_keys.lower() != expected:
        print(f"warning: {a.peer_keys} is not the current peer-key hash ({expected}); the verifier will show stale",
              file=sys.stderr)
    e = executor.confirm(led, fleet, a.service, a.mode, manual=a.manual, peer_keys_sha3=a.peer_keys, now=_now(),
                         actor=L.actor("cli"))
    _out(f"{a.service} confirmed at {a.mode} (seq {e['seq']}" + (", OUT OF ORDER" if e["data"]["out_of_order"] else "") + ")")
    return 0


def _override(a):
    fleet, led = _open(a)
    e = executor.override(led, a.signer, a.reason, L.actor("cli"))
    _out(f"override recorded for {a.signer} (seq {e['seq']})")
    return 0


def _status(a):
    fleet, led = _open(a)
    refreshed = []
    try:
        refreshed = executor.refresh(led, fleet, _forge(), L.actor("cli"))
    except (ForgeError, OSError) as err:
        refreshed = [{"url": "", "error": str(err)}]
    st = _state(fleet, led)
    actions = planner.plan(fleet, st, _now())
    doc = status_doc(fleet, st, actions, refreshed, now=_now())
    services = doc["services"]
    if a.json:
        _out(json.dumps(doc, indent=2))
        return 0
    if doc["graph"]["changed"]:
        _out(f"GRAPH CHANGED: {planner.GRAPH_CHANGED}")
    for v in doc["violations"]:
        _out(f"VIOLATION {v['service']}: {v['reason']}")
    for p in doc["blocked_pull_requests"]:
        _out(blocked_pr_line(p))
    for s in services:
        _out(f"{s['id']}: mode={s['mode']}{' (manual)' if s['manual'] else ''} code_pr={s['code_pr'] or 'none'}")
        if s["hold"]:
            _out(f"    hold: {'; '.join(s['hold'])}")
        for r in s["blocked_by"]:
            _out(f"    blocked: {r}")
        if s["code_shipped"]:
            _out(f"    shipped locally at {s['code_shipped'][:12]} (signed bundles under the fleet directory)")
    for c in doc["claims"]:
        done = ", ".join(f"{i}={v}" for i, v in c["results"].items()) or "no results yet"
        state = "EXPIRED" if c["expired"] else f"expires {c['expires_utc']} UTC"
        _out(f"claim {c['claim_id']} on {c['service']} ({state}): {done}")
    for v, s in doc["suggested_edges"]:
        _out(f"suggested edge (unconfirmed): {v} verifies {s}")
    for r in refreshed:
        if "error" in r:
            print(f"warning: pull request refresh failed for {r['url'] or 'forge'}: {r['error']}", file=sys.stderr)
    return 0


def _verify(a):
    try:
        fleet = manifest.load(a.manifest)
    except (manifest.ManifestError, OSError):
        fleet = None
    entries, state = L.Ledger(a.fleet_dir, fleet).verify()
    trust = a.trust.strip().lower() if a.trust else None
    # the root of trust is the genesis entry's operators: a later-added operator is not proof of origin
    if trust is not None and trust not in entries[0]["data"]["operators"]:
        raise L.LedgerError(f"{trust} is not an operator of this ledger's genesis entry (the root of trust)")
    # signatures cover seq and prev_sha3, so an entry signed by the trusted key proves the prefix up to it is genuine;
    # a forged genesis can list the real operator but cannot carry its signature
    if trust is not None and not any(e["signer_fp"] == trust for e in entries):
        raise L.LedgerError(f"operator {trust} has not signed any entry of this ledger, so it does not vouch for it")
    _out(f"ledger ok: {len(entries)} entries, genesis {entries[0]['entry_sha3']} signed by {entries[0]['signer_fp']},"
         f" operators {', '.join(state['operators'])}"
         + ("" if fleet is not None else " (manifest not checked)")
         + (f"; operator {trust} pinned" if trust else "; self-consistent only (no --trust)"))
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    try:
        a = _parser().parse_args(argv)
    except SystemExit as e:
        return 2 if e.code else 0
    key = (a.cmd, getattr(a, "sub", None))
    try:
        if a.cmd == "next":
            return _next(a, argv)
        fn = {("init", None): _init, ("trust", "update"): _trust_update, ("repin", None): _repin, ("ack-graph", None): _ack_graph, ("discover", None): _discover,
              ("edge", "accept"): _edge, ("edge", "reject"): _edge, ("key", "add"): _key_add,
              ("peer-keys", None): _peer_keys, ("plan", None): _plan, ("confirm", None): _confirm,
              ("override", None): _override, ("status", None): _status, ("verify", None): _verify}[key]
        return fn(a)
    except L.LedgerError as e:
        print(f"ledger verification failed: {e}", file=sys.stderr)
        return 3
    except (operator_key.OperatorKeyError, keystore.KeyMissing) as e:
        print(f"key error: {e}", file=sys.stderr)
        return 4
    except (manifest.ManifestError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except (ForgeError, executor.CheckoutError, discover.DiscoverError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 5 if a.cmd == "next" and isinstance(e, ForgeError) else 1
