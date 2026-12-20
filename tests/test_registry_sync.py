"""ADR 0001 Phase 3: Python template constants must agree with the AlgorithmRegistry (core/registry/algorithms.v1.json).
Templates do not yet resolve primitives through the registry (deferred under D4); this test stops them drifting."""
import json
import os
import re

from aegis import hybrid_template, kex_template, levels

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REG = {a["id"]: a for a in json.load(open(os.path.join(ROOT, "core", "registry", "algorithms.v1.json")))["algorithms"]}


def p(alg, key):
    return REG[alg]["params"][key]


def test_levels_match_registry():
    for lvl, v in levels.LEVELS.items():
        dsa, kem = f"ML-DSA-{v['dsa']}", f"ML-KEM-{v['kem']}"
        assert v["dsa_sig"] == p(dsa, "sig") and v["dsa_pk"] == p(dsa, "pk"), lvl
        assert v["kem_ct"] == p(kem, "ct") and v["kem_pk"] == p(kem, "ek"), lvl
        assert REG[dsa]["bindings"]["pqcrypto"] == f"ml_dsa_{v['dsa']}"
        assert REG[kem]["bindings"]["pqcrypto"] == f"ml_kem_{v['kem']}"


def _const(text, name):
    m = re.search(rf"^{name} = (\d+)$", text, re.M)
    assert m, f"{name} not found in template"
    return int(m.group(1))


def test_template_constants_match_registry():
    assert _const(hybrid_template.HYBRID_SIGNER, "_ML_SIG_LEN") == p("ML-DSA-65", "sig")
    assert _const(kex_template.HYBRID_KEX, "_CT_LEN") == p("ML-KEM-768", "ct")


def test_registry_sizes_match_an_implementation():
    """ML-KEM / ML-DSA sizes against pqcrypto (PQClean). SLH-DSA sizes were measured with OpenSSL 3.5.10 (ADR §11)."""
    import importlib
    import pytest
    pytest.importorskip("pqcrypto")
    for n in ("44", "65", "87"):
        m = importlib.import_module(f"pqcrypto.sign.ml_dsa_{n}")
        assert (m.PUBLIC_KEY_SIZE, m.SECRET_KEY_SIZE, m.SIGNATURE_SIZE) == \
            (p(f"ML-DSA-{n}", "pk"), p(f"ML-DSA-{n}", "sk"), p(f"ML-DSA-{n}", "sig"))
    for n in ("512", "768", "1024"):
        m = importlib.import_module(f"pqcrypto.kem.ml_kem_{n}")
        assert (m.PUBLIC_KEY_SIZE, m.SECRET_KEY_SIZE, m.CIPHERTEXT_SIZE, m.SHARED_SECRET_SIZE) == \
            (p(f"ML-KEM-{n}", "ek"), p(f"ML-KEM-{n}", "dk"), p(f"ML-KEM-{n}", "ct"), p(f"ML-KEM-{n}", "ss"))
