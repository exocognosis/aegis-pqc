"""--security-level: L3 output is byte-identical to the templates; L1/L5 render working code."""
import importlib.util
import types

import pytest

from aegis import levels
from aegis.go_template import HYBRID_GO, HYBRID_GO_CIRCL, HYBRID_KEX_GO
from aegis.hybrid_template import HYBRID_SIGNER
from aegis.kex_template import HYBRID_KEX
from aegis.remediate import rule_first
from aegis.remediate.workitems import POLICIES, policy_definition, policy_sha3
from aegis.rs_template import HYBRID_RS, HYBRID_RS_AWSLC

ALL = (HYBRID_SIGNER, HYBRID_KEX, HYBRID_GO, HYBRID_GO_CIRCL, HYBRID_KEX_GO, HYBRID_RS, HYBRID_RS_AWSLC)


def _load(tmp_path, name, src):
    p = tmp_path / f"{name}.py"
    p.write_text(src)
    spec = importlib.util.spec_from_file_location(name, p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def test_l3_is_identity():
    for t in ALL:
        assert levels.render(t, "L3") is t
    for p in POLICIES:
        assert p.at_level("L3") is p
        for lang in p.languages:
            assert "security_level" not in policy_definition(p, lang)


def test_unknown_level_rejected():
    with pytest.raises(ValueError):
        levels.render("x", "L2")


@pytest.mark.parametrize("level,dsa,kem,sig", [("L1", "44", "512", 2420), ("L5", "87", "1024", 4627)])
def test_render_names_and_sizes(level, dsa, kem, sig):
    for t in ALL:
        out = levels.render(t, level)
        assert "65" not in "".join(x for x in ("ml_dsa_65", "MlDsa65", "mldsa65", "ML-DSA-65") if x in out)
        assert "768" not in "".join(x for x in ("ml_kem_768", "ML-KEM-768") if x in out)
    assert f"_ML_SIG_LEN = {sig}" in levels.render(HYBRID_SIGNER, level)
    assert f"[u8; {sig}]" in levels.render(HYBRID_RS, level)
    assert f"mldsa.MLDSA{dsa}()" in levels.render(HYBRID_GO, level)
    assert f"mldsa{dsa}." in levels.render(HYBRID_GO_CIRCL, level)
    k = levels.render(HYBRID_KEX, level)
    assert f"ml_kem_{kem}" in k and "X-Wing-style ordering" in k
    assert levels.algorithms(level) == {"signature": f"ML-DSA-{dsa}", "kem": f"ML-KEM-{kem}"}


@pytest.mark.parametrize("level", ["L1", "L5"])
def test_rendered_python_signer_and_kex_work(tmp_path, level):
    s = _load(tmp_path, f"signer_{level}", levels.render(HYBRID_SIGNER, level)).HybridSigner()
    sig = s.sign(b"payload")
    assert s.verify(b"payload", sig) and not s.verify(b"other", sig)
    assert len(sig) == len(b"AEGIS-HYBRID-2") + 2 + 64 + levels.LEVELS[level]["dsa_sig"]
    # A signature from another level is rejected, not misread.
    l3 = _load(tmp_path, f"signer_l3_{level}", HYBRID_SIGNER).HybridSigner()
    assert not s.verify(b"payload", l3.sign(b"payload"))

    kex = _load(tmp_path, f"kex_{level}", levels.render(HYBRID_KEX, level))
    a, b = kex.HybridKeyExchange(), kex.HybridKeyExchange()
    transcript, k1 = a.initiate(b.public_material())
    assert b.respond(transcript) == k1


def test_policy_at_level_keeps_id_and_changes_hash():
    p = POLICIES[0]
    p5 = p.at_level("L5")
    assert p5.id == p.id and "ML-DSA-87" in p5.task and "ML-DSA-65" not in p5.task
    d = policy_definition(p5, "Python")
    assert d["security_level"] == "L5"
    assert policy_sha3(p5, "Python") != policy_sha3(p, "Python")


def test_rule_first_candidate_renders(tmp_path):
    import os
    root = os.path.join(os.path.dirname(__file__), "..", "examples", "py-token-service")
    item = types.SimpleNamespace(directory="")
    elig = {"findings": [{"pattern": "PY-ED25519-001", "role": "anchor"}]}
    c3 = rule_first.candidate(root, item, elig)
    c5 = rule_first.candidate(root, item, elig, security_level="L5")
    assert c3.template_sha3 != c5.template_sha3
    assert "ml_dsa_87" in c5.files["hybrid_signer.py"] and "ml_dsa_65" not in c5.files["hybrid_signer.py"]
    assert rule_first.candidate(root, item, elig, security_level="L3").template_sha3 == c3.template_sha3


# --crypto-provider -----------------------------------------------------------------------------
from aegis import providers  # noqa: E402


def test_pqcrypto_provider_is_identity():
    for t in (HYBRID_SIGNER, HYBRID_KEX):
        assert providers.render(t, "pqcrypto") is t
    for p in POLICIES:
        assert p.at_level("L3", "pqcrypto") is p


@pytest.mark.parametrize("level", ["L3", "L5", "L1"])
def test_openssl_signer_works_without_pqcrypto(tmp_path, level):
    src = providers.render(levels.render(HYBRID_SIGNER, level), "openssl")
    assert "pqcrypto" not in src
    s = _load(tmp_path, f"ossl_signer_{level}", src).HybridSigner()
    sig = s.sign(b"payload")
    assert s.verify(b"payload", sig) and not s.verify(b"payload!", sig)
    bad = bytearray(sig); bad[-1] ^= 1
    assert not s.verify(b"payload", bytes(bad))


@pytest.mark.parametrize("level", ["L3", "L5"])
def test_openssl_kex_works(tmp_path, level):
    src = providers.render(levels.render(HYBRID_KEX, level), "openssl")
    assert "pqcrypto" not in src
    kex = _load(tmp_path, f"ossl_kex_{level}", src)
    a, b = kex.HybridKeyExchange(), kex.HybridKeyExchange()
    transcript, k1 = a.initiate(b.public_material())
    assert b.respond(transcript) == k1


def test_openssl_refuses_ml_kem_512():
    with pytest.raises(ValueError, match="ML-KEM-512"):
        providers.render(levels.render(HYBRID_KEX, "L1"), "openssl")


def test_openssl_policy_and_candidate():
    import os
    p = POLICIES[0].at_level("L3", "openssl")
    assert p.id == POLICIES[0].id and "pyca/cryptography" in p.task
    assert policy_definition(p, "Python")["crypto_provider"] == "openssl"
    assert "crypto_provider" in policy_definition(p, "Go")  # task text differs too, so the hash must say why
    root = os.path.join(os.path.dirname(__file__), "..", "examples", "py-token-service")
    c = rule_first.candidate(root, types.SimpleNamespace(directory=""),
                             {"findings": [{"pattern": "PY-ED25519-001", "role": "anchor"}]}, crypto_provider="openssl")
    assert "pqcrypto" not in c.files["hybrid_signer.py"]
    assert {d["name"] for d in c.new_dependencies} == {"cryptography"}
