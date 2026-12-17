"""The size budget uses the run's security level (aegis/levels.py), not fixed L3 sizes."""
import os
import shutil

import pytest

from aegis import size_budget as sb
from aegis.holds import explain_hold


def _w(tmp_path, rel, text):
    p = tmp_path / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)


def test_hybrid_bytes_per_level():
    # Classical half (Ed25519: 64-byte signature, 32-byte key; X25519: 32 bytes) plus FIPS 204 / FIPS 203 sizes.
    assert sb.hybrid_bytes("ED25519", "L1") == {"signature": 64 + 2420, "public_key": 32 + 1312}
    assert sb.hybrid_bytes("ED25519", "L5") == {"signature": 64 + 4627, "public_key": 32 + 2592}
    assert sb.hybrid_bytes("ECDH_X25519", "L1") == {"ciphertext": 32 + 768, "public_key": 32 + 800}
    assert sb.hybrid_bytes("ECDH_X25519", "L5") == {"ciphertext": 32 + 1568, "public_key": 32 + 1568}
    for rule in ("ED25519", "ECDH_X25519"):
        assert sb.hybrid_bytes(rule) == sb.hybrid_bytes(rule, "L3") == sb.HYBRID_BYTES[rule]
    assert sb.hybrid_bytes("RSA", "L5") == {}
    with pytest.raises(ValueError):
        sb.hybrid_bytes("ED25519", "L2")


def test_limits_that_fit_l3_but_not_l5(tmp_path):
    _w(tmp_path, "svc/schema.sql", "signature VARCHAR(5000)\npubkey VARBINARY(2000)\n"
                                   "kem_ciphertext VARBINARY(1500)\n")
    _w(tmp_path, "svc/net.py", "MAX_HEADER_SIZE = 6000\n")
    root = str(tmp_path)
    for rule in ("ED25519", "ECDH_X25519"):
        assert sb.check(root, "svc", rule) == sb.check(root, "svc", rule, level="L3") == []
    sig = {(v.name, v.needed) for v in sb.check(root, "svc", "ED25519", level="L5")}
    assert sig == {("signature", 6256), ("pubkey", 2624), ("MAX_HEADER_SIZE", 6256)}
    kem = {(v.name, v.needed) for v in sb.check(root, "svc", "ECDH_X25519", level="L5")}
    assert kem == {("kem_ciphertext", 1600)}  # the 1,600-byte L5 KEM public key fits VARBINARY(2000)


def test_l5_kem_public_key_exceeds_a_datagram(tmp_path):
    # 32 + 1,568 = 1,600 bytes at L5, over the 1,472-byte UDP payload; 1,216 at L3 and 832 at L1 fit.
    _w(tmp_path, "a/net.py", "import socket\ns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
                             "s.sendto(encap(peer), addr)\n")
    root = str(tmp_path)
    assert sb.check(root, "a", "ECDH_X25519", level="L1") == sb.check(root, "a", "ECDH_X25519") == []
    (v,) = sb.check(root, "a", "ECDH_X25519", level="L5")
    assert (v.artifact, v.limit, v.needed) == ("datagram", 1472, 1600)


def test_limit_that_fits_l1_but_not_l3(tmp_path):
    _w(tmp_path, "schema.sql", "signature VARCHAR(4000)\n")
    assert sb.check(str(tmp_path), "", "ED25519", level="L1") == []
    (v,) = sb.check(str(tmp_path), "", "ED25519", level="L3")
    assert (v.limit, v.needed) == (4000, 4500)


def test_hold_reason_names_a_non_default_level(tmp_path):
    _w(tmp_path, "schema.sql", "signature VARCHAR(5000)\n")
    found = sb.check(str(tmp_path), "", "ED25519", level="L5")
    assert "hybrid artifact at L5: schema.sql:1 signature holds 5000 chars, the hybrid signature needs 6256" in \
        sb.hold_reason(found, level="L5")
    assert " at L3" not in sb.hold_reason(found)  # default-level text is unchanged
    e = explain_hold("HOLD - " + sb.hold_reason(found, level="L5"))
    assert e["kind"] == "architecture" and e["action"] == "stop"


def test_assumption_sites_per_level(tmp_path):
    _w(tmp_path, "svc/tokens.py", "def check(sig):\n    if len(sig) != 64:\n        raise ValueError\n")
    _w(tmp_path, "svc/web.py",
       "def login(resp, tok):\n    resp.set_cookie('session', tok)\n    return signer.sign(tok)\n")
    root = str(tmp_path)
    l5 = "\n".join(sb.assumption_sites(root, "svc", "ED25519", level="L5"))
    assert "the hybrid one is 4691" in l5 and "6256 base64" in l5
    l1 = "\n".join(sb.assumption_sites(root, "svc", "ED25519", level="L1"))
    assert "the hybrid one is 2484" in l1
    # A 3,312-character L1 signature fits a 4,096-byte cookie: no cookie warning at L1.
    assert "svc/web.py" not in l1
    assert "svc/web.py:2:" in "\n".join(sb.assumption_sites(root, "svc", "ED25519"))


def _run(tmp_path, name, level):
    from aegis.inference.adapters import RecordedPort
    from aegis.remediate.orchestrator import Budgets, Orchestrator
    from aegis.remediate.workitems import plan as plan_items
    from aegis.sandbox import SandboxRunner
    from aegis.scanner import scan_path
    src = os.path.join(os.path.dirname(__file__), "fixtures", "remediation", "wrapper", "before")
    repo = tmp_path / name
    shutil.copytree(src, repo, ignore=shutil.ignore_patterns("__pycache__"))
    (w,) = plan_items(scan_path(str(repo)))[0]
    (repo / (w.directory or ".") / "schema.sql").write_text("CREATE TABLE s (signature VARCHAR(5000));\n")
    port = RecordedPort([])
    rec = Orchestrator(port, SandboxRunner(backend="none"), Budgets(), allow_unsandboxed=True,
                       rollout="cutover", security_level=level).run(str(repo), str(tmp_path / f"{name}-out"))
    (it,) = rec["items"]
    return it["verdict"] or ""


def test_orchestrator_checks_the_run_level(tmp_path):
    """A 5,000-character column fits the L3 signature (4,500 base64 characters) but not the L5 one (6,256)."""
    v5 = _run(tmp_path, "l5", "L5")
    assert v5.startswith("HOLD - size budget: 1 declared limit(s) cannot hold the hybrid artifact at L5")
    assert "needs 6256" in v5
    assert not _run(tmp_path, "l3", "L3").startswith("HOLD - size budget")
