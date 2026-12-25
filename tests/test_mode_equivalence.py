"""Layer 1: cryptographic mode equivalence (aegis/mode_equivalence.py)."""
import json
import os
import shutil
import textwrap

import pytest

from aegis import mode_equivalence as me
from aegis.holds import explain_hold, hold_action

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _src(body: str) -> str:
    return textwrap.dedent(body).lstrip("\n")


def _sig(body: str, decisions=None):
    return me.signing_decisions(_src(body), "svc.py", decisions)


def _kex(body: str, rel: str = "kex.py"):
    return me.kex_holds_source(_src(body), rel)


# ---------------------------------------------------------------- the pinned backend is hedged only (tested, not assumed)
def test_pinned_ml_dsa_is_hedged_and_ml_kem_is_randomized():
    sign = pytest.importorskip("pqcrypto.sign.ml_dsa_65")
    kem = pytest.importorskip("pqcrypto.kem.ml_kem_768")
    pk, sk = sign.keygen()
    assert sign.sign(sk, b"m") != sign.sign(sk, b"m")
    kpk, _ = kem.keygen()
    assert kem.encaps(kpk)[0] != kem.encaps(kpk)[0]
    assert me.PINNED_BACKEND not in me.VERIFIED_DETERMINISTIC_BACKENDS


# ---------------------------------------------------------------- rule 1: signing mode
HEDGED = """
from pqcrypto.sign import ml_dsa_65
import hashlib
SEEN = {}
def issue(sk, msg, old):
    s = ml_dsa_65.sign(sk, msg)
    {SINK}
"""


@pytest.mark.parametrize("sink,kind", [
    ("return s == old", "equality"),
    ("return hashlib.sha256(s).hexdigest()", "hash"),
    ("SEEN[s] = msg", "map_key"),
])
def test_hedged_signature_in_mode_sink_requires_decision(sink, kind):
    (d,) = _sig(HEDGED.replace("{SINK}", sink))
    assert (d.artifact, d.sink_kind, d.source_mode, d.effect) == ("signature", kind, "hedged", "never_matches")
    assert d.status == "requires_decision" and d.resolution is None
    assert d.options == ("consumer_refactor", "deterministic_mode")
    assert "pqcrypto==1.0.0 is hedged only" in d.note and "fault-injection" in d.note
    assert "invalidate signature-keyed state at cutover" in d.note


@pytest.mark.parametrize("sink,kind", [
    ("return s == old", "equality"),
    ("return hashlib.sha256(s).digest()", "hash"),
    ("CACHE[s] = msg", "map_key"),
])
def test_deterministic_ed25519_site_relies_on_determinism(sink, kind):
    (d,) = _sig(f"""
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        import hashlib
        CACHE = {{}}
        def issue(k: Ed25519PrivateKey, msg, old):
            s = k.sign(msg)
            {sink}
        """)
    assert (d.sink_kind, d.origin, d.source_mode, d.effect) == (kind, "classical", "deterministic",
                                                                 "relies_on_determinism")
    assert d.status == "requires_decision"


@pytest.mark.parametrize("call,mode,effect", [
    ("k.sign(msg, ec.ECDSA(hashes.SHA256()))", "randomized", "already_randomized"),
    ("k.sign(msg, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))", "deterministic", "relies_on_determinism"),
])
def test_ecdsa_mode_read_from_the_call(call, mode, effect):
    (d,) = _sig(f"""
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import hashes
        def issue(k, msg, old):
            s = {call}
            return s == old
        """)
    assert (d.source_mode, d.effect) == (mode, effect)


def test_consumer_refactor_to_canonical_payload_clears_the_site():
    assert _sig("""
        from pqcrypto.sign import ml_dsa_65
        import hashlib
        SEEN = {}
        def issue(sk, key_id, msg):
            s = ml_dsa_65.sign(sk, msg)
            SEEN[hashlib.sha256(key_id + msg).digest()] = s
            return s
        """) == []


def test_ciphertext_sink_has_only_the_refactor_option():
    (d,) = _sig("""
        from pqcrypto.kem import ml_kem_768
        def wrap(pk, old):
            ct, ss = ml_kem_768.encaps(pk)
            return ct == old
        """)
    assert (d.artifact, d.effect, d.options) == ("ciphertext", "never_matches", ("consumer_refactor",))
    assert "no mode makes ciphertexts comparable" in d.note


def test_public_key_sinks_stay_in_layer_2():
    assert _sig("""
        from pqcrypto.sign import ml_dsa_65
        import hashlib
        def kid():
            pk, sk = ml_dsa_65.keygen()
            return hashlib.sha256(pk).hexdigest()
        """) == []


# ---------------------------------------------------------------- decisions file
def _decision(**kw):
    d = {"path": "svc.py", "function": "issue", "resolution": "deterministic_mode", "backend": "acme-mldsa-2",
         "tradeoff_note": "HSM in a shielded enclosure; fault injection out of the threat model", "author": "sec",
         "expires": "2099-01-01"}
    d.update(kw)
    return {"version": 1, "decisions": [{k: v for k, v in d.items() if v is not None}]}


def test_deterministic_mode_rejected_for_unverified_backend():
    pol = me.validate_decisions(_decision())
    assert pol["entries"] == [] and "not verified" in pol["rejected"][0]["rejected"]
    (d,) = _sig(HEDGED.replace("{SINK}", "return s == old"), pol)
    assert d.status == "requires_decision"


def test_deterministic_mode_accepted_for_verified_backend_with_note(monkeypatch):
    monkeypatch.setitem(me.VERIFIED_DETERMINISTIC_BACKENDS, "acme-mldsa-2", "tests/test_acme.py")
    pol = me.validate_decisions(_decision())
    (d,) = _sig(HEDGED.replace("{SINK}", "return s == old"), pol)
    assert (d.status, d.resolution) == ("resolved", "deterministic_mode")
    assert "fault injection out of the threat model" in d.note


def test_deterministic_mode_needs_a_tradeoff_note(monkeypatch):
    monkeypatch.setitem(me.VERIFIED_DETERMINISTIC_BACKENDS, "acme-mldsa-2", "tests/test_acme.py")
    pol = me.validate_decisions(_decision(tradeoff_note=" "))
    assert pol["entries"] == [] and "tradeoff_note" in pol["rejected"][0]["rejected"]


@pytest.mark.parametrize("doc", [
    {"version": 2, "decisions": []},
    _decision(resolution="consumer_refactor"),
    _decision(expires="soon"),
    {"version": 1, "decisions": [{"path": "x", "resolution": "deterministic_mode", "author": "a",
                                  "expires": "2099-01-01", "surprise": 1}]},
])
def test_malformed_decisions_fail_closed(doc):
    with pytest.raises(me.DecisionsError):
        me.validate_decisions(doc)


# ---------------------------------------------------------------- rule 2: non-isomorphic key exchange
def test_static_static_dh_holds():
    (h,), _ = _kex("""
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
        PEER = bytes.fromhex("11" * 32)
        class Link:
            def __init__(self, path):
                self._sk = serialization.load_pem_private_key(open(path, "rb").read(), None)
                self._peer = X25519PublicKey.from_public_bytes(PEER)
            def session_key(self):
                return self._sk.exchange(self._peer)
        """)
    assert (h.pattern, h.function, h.line) == ("static_static", "Link.session_key", 9)
    assert "no static-static form" in h.detail


def test_static_ecdh_with_configured_peer_holds():
    (h,), _ = _kex("""
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import serialization
        def shared(path, peer_pem):
            sk = serialization.load_pem_private_key(open(path, "rb").read(), None)
            peer = serialization.load_pem_public_key(peer_pem)
            return sk.exchange(ec.ECDH(), peer)
        """)
    assert h.pattern == "static_static"


def test_triple_dh_holds():
    holds, _ = _kex("""
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        def x3dh(ik_bytes, spk_peer, ik_peer):
            ik = X25519PrivateKey.from_private_bytes(ik_bytes)
            ek = X25519PrivateKey.generate()
            return ik.exchange(spk_peer) + ek.exchange(ik_peer) + ek.exchange(spk_peer)
        """)
    assert [h.pattern for h in holds] == ["multi_dh"] and "3 DH operations" in holds[0].detail


@pytest.mark.parametrize("name,held", [
    ("Noise_IK_25519_ChaChaPoly_BLAKE2s", True),
    ("Noise_XX_25519_AESGCM_SHA256", True),
    ("Noise_KKpsk2_448_ChaChaPoly_BLAKE2b", True),
    ("Noise_NN_25519_ChaChaPoly_SHA256", False),
    ("Noise_NNpsk0_25519_ChaChaPoly_SHA256", False),
    ("Noise_XXpsk0+psk3_25519_ChaChaPoly_BLAKE2s", True),
    ("Noise_XXhfs_25519+Kyber1024_ChaChaPoly_BLAKE2b", True),
    ("Noise_NNhfs_25519+Kyber1024_ChaChaPoly_BLAKE2b", False),
])
def test_noise_static_patterns_hold(name, held):
    holds, _ = me.kex_holds_source(f'PROTO = b"{name}"\n', "noise.go")
    assert bool(holds) is held
    if held:
        assert holds[0].pattern == "noise_static" and holds[0].line == 1


def test_ephemeral_static_is_a_kem_shape_and_does_not_hold():
    holds, adv = _kex("""
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        class Server:
            def __init__(self):
                self._sk = X25519PrivateKey.generate()
            def accept(self, transcript):
                shared = self._sk.exchange(X25519PublicKey.from_public_bytes(transcript))
                return HKDF(hashes.SHA256(), 32, None, b"v1" + transcript).derive(shared)
        def seal_to(peer_bundle):
            eph = X25519PrivateKey.generate()
            shared = eph.exchange(X25519PublicKey.from_public_bytes(peer_bundle))
            return HKDF(hashes.SHA256(), 32, None, eph.public_key().public_bytes_raw()).derive(shared)
        """)
    assert holds == [] and adv == []


def test_handshake_object_with_per_session_keys_does_not_hold():
    holds, _ = _kex("""
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        class Handshake:
            def __init__(self):
                self._eph = X25519PrivateKey.generate()
            def receive(self, msg):
                self._peer = X25519PublicKey.from_public_bytes(msg)
            def finish(self, transcript):
                shared = self._eph.exchange(self._peer)
                return HKDF(hashes.SHA256(), 32, None, transcript).derive(shared)
        """)
    assert holds == []


def test_unbound_dh_output_gets_transcript_binding_advisory():
    holds, (a,) = _kex("""
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        def seal_to(peer_bytes):
            eph = X25519PrivateKey.generate()
            shared = eph.exchange(X25519PublicKey.from_public_bytes(peer_bytes))
            return HKDF(hashes.SHA256(), 32, None, b"app").derive(shared)
        """)
    assert holds == [] and (a.kind, a.function) == ("transcript_binding", "seal_to")


def test_generated_hybrid_template_and_bench_are_clean():
    from aegis.kex_template import HYBRID_KEX
    assert me.kex_holds_source(HYBRID_KEX, "hybrid_kex.py") == ([], [])
    bench = os.path.join(ROOT, "bench", "pqc-netgate", "src")
    if os.path.isdir(bench):
        assert me.evaluate(bench, {"entries": []})["verdict"] == "SHIP"
    fx = os.path.join(ROOT, "tests", "fixtures", "remediation", "kex_channel", "before")
    assert me.key_exchange_check(fx) == ([], [])


# ---------------------------------------------------------------- report, plan, holds
def _tree(tmp_path, files: dict) -> str:
    for rel, body in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(_src(body))
    return str(tmp_path)


STATIC = """
from cryptography.hazmat.primitives import serialization
def shared(path, peer_pem):
    sk = serialization.load_pem_private_key(open(path, "rb").read(), None)
    return sk.exchange(serialization.load_pem_public_key(peer_pem))
"""


def test_evaluate_report_and_main_exit_codes(tmp_path, capsys):
    root = _tree(tmp_path, {"svc.py": HEDGED.replace("{SINK}", "return s == old"), "kex.py": STATIC,
                            "tests/test_svc.py": HEDGED.replace("{SINK}", "return s == old")})
    rep = me.evaluate(root)
    assert rep["schema"] == me.SCHEMA and rep["verdict"] == "HOLD"
    assert [s["file"] for s in rep["signing"]] == ["svc.py"]          # tests are not consumers
    assert [h["pattern"] for h in rep["key_exchange"]] == ["static_static"]
    assert rep["hold_reasons"][0].startswith("signing mode: 1 ") and rep["hold_reasons"][1].startswith("key exchange shape")
    assert rep["backends"]["pqcrypto==1.0.0"] == {"deterministic_ml_dsa": False}
    assert me.main([root]) == 1
    assert json.loads(capsys.readouterr().out) == json.loads(me.to_json(rep))
    clean = tmp_path / "clean"
    clean.mkdir()
    assert me.main([str(clean)]) == 0


def test_plan_routes_blocks_by_rule_and_file(tmp_path):
    """ECDSA signs (its label says ECDH); SHA-1 and other steps get nothing; sites stay with their step's files."""
    from aegis.planner import plan
    from aegis.scanner import scan_path
    root = _tree(tmp_path, {"ecdsa_svc.py": """
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import hashes
        SEEN = {}
        def issue(k, msg):
            s = k.sign(msg, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
            SEEN[s] = msg
            return s
        """, "legacy.py": """
        import hashlib
        def etag(b):
            return hashlib.sha1(b).hexdigest()
        """})
    inv = scan_path(root)
    pl = plan(inv, mode_equivalence=me.evaluate(root))
    by = {s["algorithm"]: s.get("mode_equivalence") for s in pl["steps"]}
    assert by["ECDSA/ECDH"]["rule"] == "signing_mode_equivalence"
    assert [x["file"] for x in by["ECDSA/ECDH"]["sites"]] == ["ecdsa_svc.py"]
    assert by["SHA-1/MD5"] is None


def test_plan_unchanged_without_report_and_annotated_with_one(tmp_path):
    from aegis.planner import plan
    from aegis.scanner import scan_path
    root = _tree(tmp_path, {"svc.py": """
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        CACHE = {}
        def issue(k: Ed25519PrivateKey, msg):
            s = k.sign(msg)
            CACHE[s] = msg
            return s
        """, "kex.py": """
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
        def shared(path, peer_path):
            sk = X25519PrivateKey.from_private_bytes(open(path, "rb").read())
            return sk.exchange(X25519PublicKey.from_public_bytes(open(peer_path, "rb").read()))
        """})
    inv = scan_path(root)
    base = plan(inv)
    assert json.dumps(base, sort_keys=True) == json.dumps(plan(inv, None), sort_keys=True)
    assert all("mode_equivalence" not in s for s in base["steps"]) and "mode_equivalence" not in base
    pl = plan(inv, mode_equivalence=me.evaluate(root))
    by = {s["algorithm"]: s.get("mode_equivalence") for s in pl["steps"]}
    sig = by["Ed25519"]
    assert sig["rule"] == "signing_mode_equivalence" and sig["verdict"] == "HOLD"
    assert sig["deterministic_mode_available"] is False and "canonical signed payload" in sig["required_action"]
    kex = by["X25519/ECDH"]
    assert kex["rule"] == "non_isomorphic_key_exchange" and kex["verdict"] == "HOLD"
    assert pl["mode_equivalence"]["verdict"] == "HOLD"


@pytest.mark.parametrize("verdict,kind,action", [
    ("HOLD - key exchange shape: 1 non-isomorphic pattern(s): kex.py:4 ...", "architecture", "stop"),
    ("HOLD - signing mode: 2 randomized-output site(s) hashed, keyed or compared: ...", "patch", "retry"),
])
def test_hold_kinds_and_actions(verdict, kind, action):
    assert explain_hold(verdict)["kind"] == kind
    assert hold_action(verdict)["action"] == action


# ---------------------------------------------------------------- gate hooks
def test_orchestrator_holds_static_dh_before_any_model_call(tmp_path):
    from aegis.inference.adapters import RecordedPort
    from aegis.remediate.orchestrator import Budgets, Orchestrator
    from aegis.sandbox import SandboxRunner
    src = os.path.join(ROOT, "tests", "fixtures", "remediation", "kex_channel", "before")
    repo = tmp_path / "repo"
    shutil.copytree(src, repo, ignore=shutil.ignore_patterns("__pycache__"))
    p = repo / "channel" / "session.py"
    p.write_text(p.read_text().replace("self._sk = X25519PrivateKey.generate()",
                                       "self._sk = X25519PrivateKey.from_private_bytes(open('k', 'rb').read())\n"
                                       "        self._peer = X25519PublicKey.from_public_bytes(open('p', 'rb').read())")
                 + "\n    def static_key(self) -> bytes:\n        return self._sk.exchange(self._peer)\n")
    port = RecordedPort([])
    rec = Orchestrator(port, SandboxRunner(backend="none"), Budgets(), allow_unsandboxed=True,
                       rollout="cutover").run(str(repo), str(tmp_path / "out"))
    (it,) = rec["items"]
    assert it["verdict"].startswith("HOLD - key exchange shape: 1 non-isomorphic pattern(s): channel/session.py:")
    assert "static_static" in it["verdict"] and port.calls == []
    assert "mode_equivalence" not in it


def test_post_patch_signing_mode_check(tmp_path):
    from aegis.remediate.orchestrator import ItemRun, Orchestrator
    from types import SimpleNamespace
    pre, tree = tmp_path / "pre", tmp_path / "tree"
    _tree(pre, {"svc.py": "x = 1\n"})
    _tree(tree, {"svc.py": HEDGED.replace("{SINK}", "SEEN[s] = msg")})
    w = SimpleNamespace(language="Python", files=("svc.py",))
    it = ItemRun("i", "p", "Python", "", ["svc.py"])
    note, verdict = Orchestrator._signing_mode_reason(None, str(pre), str(tree), w, it)
    assert verdict.startswith("HOLD - signing mode: 1 randomized-output site(s)") and "svc.py:6" in verdict
    assert hold_action(verdict)["action"] == "retry"
    assert it.mode_equivalence["sites"][0]["sink_kind"] == "map_key"
    _tree(tree, {"svc.py": HEDGED.replace("{SINK}", "SEEN[msg] = s")})       # refactored consumer
    it2 = ItemRun("i", "p", "Python", "", ["svc.py"])
    assert Orchestrator._signing_mode_reason(None, str(pre), str(tree), w, it2) is None
    assert it2.mode_equivalence is None



FX = os.path.join(ROOT, "tests", "fixtures", "remediation")


@pytest.mark.parametrize("name,rel,consumer", [
    ("token", "token_service.py", "t.sign(p)"),                       # cutover: HybridSigner behind the service
    ("staged_services", "signer/service.py", "svc.sign(p)"),          # staged: rollout.sign(...) wrapper
])
def test_post_patch_gate_sees_wrapped_hybrid_signers(name, rel, consumer, tmp_path):
    """Layer 2 reads a wrapped hybrid signer as classical; the post-patch gate must still HOLD a keyed signature in
    the migrated file, and pass the shipped after tree."""
    from aegis.remediate.orchestrator import ItemRun, Orchestrator
    from types import SimpleNamespace
    pre, tree = os.path.join(FX, name, "before"), tmp_path / "after"
    shutil.copytree(os.path.join(FX, name, "after"), tree, ignore=shutil.ignore_patterns("__pycache__"))
    w = SimpleNamespace(language="Python", files=(rel,))
    assert Orchestrator._signing_mode_reason(None, pre, str(tree), w, ItemRun("i", "p", "Python", "", [])) is None
    with open(tree / rel, "a", encoding="utf-8") as fh:
        fh.write(f"\n\nISSUED = {{}}\n\n\ndef issue(t, svc, p):\n    s = {consumer}\n    ISSUED[s] = p\n    return s\n")
    late = Orchestrator._signing_mode_reason(None, pre, str(tree), w, ItemRun("i", "p", "Python", "", []))
    assert late and late[1].startswith("HOLD - signing mode: 1 ") and f"{rel}:" in late[1]


def test_decisions_file_is_read_from_the_pristine_copy(tmp_path, monkeypatch):
    from aegis.remediate.orchestrator import ItemRun, Orchestrator
    from types import SimpleNamespace
    monkeypatch.setitem(me.VERIFIED_DETERMINISTIC_BACKENDS, "acme-mldsa-2", "tests/test_acme.py")
    pre, tree = tmp_path / "pre", tmp_path / "tree"
    body = HEDGED.replace("{SINK}", "return s == old")
    _tree(tree, {"svc.py": body, ".aegis/mode-equivalence.json": json.dumps(_decision())})
    _tree(pre, {"svc.py": body})
    w = SimpleNamespace(language="Python", files=("svc.py",))
    assert Orchestrator._signing_mode_reason(None, str(pre), str(tree), w, ItemRun("i", "p", "Python", "", []))
    _tree(pre, {".aegis/mode-equivalence.json": json.dumps(_decision())})
    assert Orchestrator._signing_mode_reason(None, str(pre), str(tree), w, ItemRun("i", "p", "Python", "", [])) is None


def test_post_patch_gate_scans_files_the_patch_wrote(tmp_path):
    from aegis.remediate.orchestrator import ItemRun, Orchestrator
    from types import SimpleNamespace
    pre, tree = tmp_path / "pre", tmp_path / "tree"
    _tree(pre, {"svc.py": "x = 1\n"})
    _tree(tree, {"svc.py": "x = 1\n", "cache.py": HEDGED.replace("{SINK}", "SEEN[s] = msg")})
    it = ItemRun("i", "p", "Python", "", ["svc.py"])
    it.applied_diff = "--- /dev/null\n+++ b/cache.py\n@@ -0,0 +1 @@\n+x\n"
    late = Orchestrator._signing_mode_reason(None, str(pre), str(tree), SimpleNamespace(language="Python",
                                                                                       files=("svc.py",)), it)
    assert late and "cache.py:" in late[1]


def test_utf8_bom_source_is_read(tmp_path):
    (tmp_path / "kex.py").write_bytes(b"\xef\xbb\xbf" + _src(STATIC).encode())
    assert [h.pattern for h in me.key_exchange_check(str(tmp_path))[0]] == ["static_static"]


@pytest.mark.parametrize("name", ["noise.mjs", "noise.tsx", "noise.cxx", "noise.hpp"])
def test_noise_static_check_reads_every_scanned_extension(tmp_path, name):
    (tmp_path / name).write_text('const P = "Noise_IK_25519_ChaChaPoly_BLAKE2s";\n')
    holds, _ = me.key_exchange_check(str(tmp_path))
    assert [h.file for h in holds] == [name]
