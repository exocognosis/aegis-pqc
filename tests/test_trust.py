"""Adversarial tests for the attestation trust model. Every forgery must FAIL."""
import base64, copy, hashlib, importlib.util, json, os
from aegis.attest import bundle, merkle_root, signing_message, fingerprint
from aegis.signing import verify_bundle
from aegis.scanner import scan_path
from aegis.planner import plan
from aegis.reanchor import reanchor, verify_anchor

ROOT = os.path.join(os.path.dirname(__file__), "..")
SAMPLE = os.path.join(ROOT, "examples", "vuln-sample")
_spec = importlib.util.spec_from_file_location("aegis_verify", os.path.join(ROOT, "tools", "aegis-verify.py"))
standalone = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(standalone)


def _run(gate_passed=False):
    inv = scan_path(SAMPLE); pl = plan(inv)
    return {"inventory": inv, "plan": pl, "bundle": bundle(inv, pl, {"passed": gate_passed})}


def _attacker_resign(b):
    """Re-sign an edited bundle with a fresh attacker key, as a forger would."""
    from pqcrypto.sign import ml_dsa_65
    pk, sk = ml_dsa_65.keygen()
    body = {k: v for k, v in b.items() if k != "signature"}
    b["signature"] = {**b["signature"], "public_key_b64": base64.b64encode(bytes(pk)).decode(),
                      "key_id": fingerprint(bytes(pk)),
                      "signature_b64": base64.b64encode(bytes(ml_dsa_65.sign(sk, signing_message(body)))).decode()}
    return b


def test_genuine_bundle_verifies_both_verifiers(aegis_home):
    run = _run(True); fp = [aegis_home["bundle"]]
    assert verify_bundle(run["bundle"], fp)[0]
    ok, checks = standalone.verify_bundle(run, set(fp)); assert ok, checks


def test_unpinned_signer_never_verifies():
    run = _run(True)
    assert not verify_bundle(run["bundle"], [])[0]
    assert not standalone.verify_bundle(run, set())[0]


def test_verdict_flip_fails(aegis_home):
    run = _run(False); fp = [aegis_home["bundle"]]
    forged = copy.deepcopy(run)
    forged["bundle"]["verdict"] = "SHIP"; forged["bundle"]["mutation_gate"] = {"passed": True}
    assert not verify_bundle(forged["bundle"], fp)[0]
    assert not standalone.verify_bundle(forged, set(fp))[0]


def test_any_field_edit_fails(aegis_home):
    fp = [aegis_home["bundle"]]
    for field, value in [("tool_version", "9.9.9"), ("plan_hash", "00" * 32), ("inventory_hash", "00" * 32),
                         ("merkle_root", "00" * 32), ("created_at_utc", "1970-01-01T00:00:00+00:00")]:
        run = _run(True); run["bundle"][field] = value
        assert not verify_bundle(run["bundle"], fp)[0], field
        assert not standalone.verify_bundle(run, set(fp))[0], field


def test_attacker_resigned_bundle_fails(aegis_home):
    run = _run(False); fp = [aegis_home["bundle"]]
    run["bundle"]["verdict"] = "SHIP"
    _attacker_resign(run["bundle"])
    # The forgery is internally consistent: it verifies only if you trust the embedded key.
    assert verify_bundle(run["bundle"], [run["bundle"]["signature"]["key_id"]])[0]
    assert not verify_bundle(run["bundle"], fp)[0]
    assert not standalone.verify_bundle(run, set(fp))[0]


def test_standalone_detects_inventory_substitution(aegis_home):
    run = _run(True); fp = {aegis_home["bundle"]}
    run["inventory"]["findings"] = run["inventory"]["findings"][1:]
    ok, checks = standalone.verify_bundle(run, fp)
    assert not ok and checks["inventory_hash_matches"] is False and checks["merkle_root_recomputed_matches"] is False


def test_standalone_detects_plan_substitution_with_merkle(aegis_home):
    run = _run(True); fp = {aegis_home["bundle"]}
    run["plan"]["steps"] = run["plan"]["steps"][:-1]
    ok, checks = standalone.verify_bundle(run, fp)
    assert not ok and checks["merkle_root_recomputed_matches"] is False


def test_merkle_odd_leaf_duplication_does_not_collide():
    assert merkle_root(["a", "b", "c"]) != merkle_root(["a", "b", "c", "c"])
    assert merkle_root(["a"]) != merkle_root(["a", "a"])


def test_merkle_leaf_node_domain_separation():
    # An interior node must not be presentable as a leaf (second-preimage).
    h = lambda b: hashlib.sha3_256(b).digest()
    inner = h(b"\x01" + h(b"\x00a") + h(b"\x00b"))
    assert merkle_root(["a", "b"]) == inner.hex()
    assert merkle_root([h(b"\x00a") + h(b"\x00b")]) != inner.hex()


def test_merkle_rfc6962_vectors_shape():
    # Empty tree = SHA3-256(""); single leaf = SHA3-256(0x00 || leaf).
    assert merkle_root([]) == hashlib.sha3_256(b"").hexdigest()
    assert merkle_root([b"x"]) == hashlib.sha3_256(b"\x00x").hexdigest()


def _anchor_trust(h):
    return [h["anchor_ml"], h["anchor_slh"]]


def test_anchor_hash_swap_fails(aegis_home):
    ev, forged = b"original evidence", b"forged evidence"
    a = reanchor(ev, label="rec")
    a["evidence_sha3_256"] = hashlib.sha3_256(forged).hexdigest()
    r = verify_anchor(a, forged, _anchor_trust(aegis_home))
    assert r["verdict"] == "FAILED" and r["payload_binds_evidence"] is False
    assert not standalone.verify_anchor(a, forged, set(_anchor_trust(aegis_home)))[0]


def test_anchor_label_or_time_edit_fails(aegis_home):
    ev = b"evidence"
    for field, value in [("label", "other"), ("anchored_at_utc", "2020-01-01T00:00:00+00:00")]:
        a = reanchor(ev, label="rec"); a[field] = value
        assert verify_anchor(a, ev, _anchor_trust(aegis_home))["verdict"] == "FAILED", field


def test_anchor_unpinned_or_attacker_keys_fail(aegis_home):
    from pqcrypto.sign import ml_dsa_65, slh_dsa_sha2_128f
    ev = b"evidence"; a = reanchor(ev, label="rec")
    assert verify_anchor(a, ev, [])["verdict"] == "FAILED"
    payload = a["payload"].encode()
    for field, alg in (("ml_dsa_65", ml_dsa_65), ("slh_dsa_sha2_128f", slh_dsa_sha2_128f)):
        pk, sk = alg.keygen()
        a[field]["public_key_b64"] = base64.b64encode(bytes(pk)).decode()
        a[field]["signature_b64"] = base64.b64encode(bytes(alg.sign(sk, payload))).decode()
    assert verify_anchor(a, ev, _anchor_trust(aegis_home))["verdict"] == "FAILED"


def test_genuine_anchor_verifies_standalone(aegis_home):
    ev = b"evidence"; a = reanchor(ev, label="rec")
    ok, checks = standalone.verify_anchor(json.loads(json.dumps(a)), ev, set(_anchor_trust(aegis_home)))
    assert ok, checks


def test_missing_key_is_an_error_not_a_new_identity(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_HOME", str(tmp_path / "empty"))
    inv = scan_path(SAMPLE); b = bundle(inv, plan(inv))
    assert b["signature"]["status"].startswith("UNSIGNED") and "keygen" in b["signature"]["status"]
    shipped = bundle(inv, plan(inv), {"passed": True})
    assert shipped["verdict"].startswith("HOLD"), "unsigned bundle must never carry SHIP"
    assert not (tmp_path / "empty").exists()


def test_keygen_refuses_overwrite_and_sets_0600(tmp_path, monkeypatch):
    from aegis.signing import keygen
    monkeypatch.setenv("AEGIS_HOME", str(tmp_path))
    keygen()
    assert oct(os.stat(tmp_path / "aegis.key.json").st_mode & 0o777) == "0o600"
    try: keygen(); assert False, "existing key overwritten"
    except FileExistsError: pass


def test_rekor_entry_signed_by_an_unpinned_log_does_not_count(aegis_home):
    """A self-made 'transparency log' (attacker-held key) yields a well-formed rekor field; it must not verify."""
    from aegis.reanchor import reanchor, verify_anchor
    from test_rekor import FakeRekor
    attacker, real = FakeRekor(), FakeRekor()
    a = reanchor(b"evidence", rekor_url="https://rekor.example", rekor_transport=attacker)
    trusted = [aegis_home["anchor_ml"], aegis_home["anchor_slh"]]
    c = verify_anchor(a, b"evidence", trusted, rekor_keys=[real.pem], require_rekor=True)
    assert c["rekor_log_pinned"] is False and c["rekor_set_valid"] is False and c["verdict"] == "FAILED"
