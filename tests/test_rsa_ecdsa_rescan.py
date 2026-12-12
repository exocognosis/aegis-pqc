"""Post-patch re-scan and mixed-scheme files for the RSA/ECDSA policies (ledger rulings 15 and 17, design section 6).

Ed25519 and X25519 items judge exactly the sites they judged before the RSA/ECDSA signature-site findings existed;
RSA/ECDSA items judge only their own rule's sites, never `non_signature` ones; and a file that mixes signature schemes
HOLDs RSA/ECDSA items before any model call (`mixed_signature`)."""
import ast
import os

from aegis.remediate import rescan
from aegis.scanner import scan_path
from aegis.ts_detect import PY_PREFIX, _PySig, _py_resolver, is_sig_site_finding

HEAD = ("from cryptography.hazmat.primitives import hashes, serialization\n"
        "from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa\n")

# Ed25519 signer plus multi-line pyca RSA sign/verify calls (review probe4/probe5): the receiver of `.sign(` sits on
# a line that only the RSA signature-site pass flags.
ED_RSA = ("from cryptography.hazmat.primitives import hashes, serialization\n"
          "from cryptography.hazmat.primitives.asymmetric import ed25519, padding\n"
          "\n\nclass S:\n    def __init__(self):\n        self._ed = ed25519.Ed25519PrivateKey.generate()\n\n"
          "    def e(self, d):\n        return self._ed.sign(d)\n\n"
          "def r(pem, d):\n    key = serialization.load_pem_private_key(pem, None)\n    return key.sign(\n        d,\n"
          "        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),\n        hashes.SHA256(),\n    )\n"
          "\n\ndef v(pub, s, d):\n    pub.verify(\n        s, d,\n        padding.PKCS1v15(),\n        hashes.SHA256())\n")
ED_RSA_POST = "from pqcrypto.sign import ml_dsa_65\nimport aegis_pqc_rollout as rollout\n" + ED_RSA.replace(
    "    def e(self, d):\n        return self._ed.sign(d)\n",
    "    def e(self, d, ml_sk):\n        return rollout.sign(rollout.mode(), d, self._ed.sign, "
    "lambda p: ml_dsa_65.sign(ml_sk, p))\n")

MIXED = HEAD + ("\n\ndef a(k, d):\n    return k.sign(d, padding.PKCS1v15(), hashes.SHA256())\n\n"
                "def b(k, d):\n    return k.sign(d, ec.ECDSA(hashes.SHA256()))\n")
MIXED_POST = HEAD + ("from . import aegis_pqc_rollout as rollout\nfrom pqcrypto.sign import ml_dsa_65\n"
                     "\n\ndef a(k, d):\n    return k.sign(d, padding.PKCS1v15(), hashes.SHA256())\n\n"
                     "def b(k, d, ml_sk):\n    return rollout.sign(rollout.mode(), d, "
                     "lambda p: k.sign(p, ec.ECDSA(hashes.SHA256())),\n"
                     "                        lambda p: ml_dsa_65.sign(ml_sk, p))\n")


def _tree(tmp_path, name, files):
    root = tmp_path / name
    for rel, src in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(src)
    return str(root)


def _uncovered(tmp_path, pre_src, post_src, rel, rules=None):
    pre = _tree(tmp_path, "pre", {rel: pre_src})
    post = _tree(tmp_path, "post", {rel: post_src})
    return rescan.uncovered(pre, scan_path(pre), post, scan_path(post), [rel], rules)


def test_sig_site_predicate_matches_the_signature_site_pass_only():
    src = HEAD + ("\n\ndef s(pem, d):\n    k = serialization.load_pem_private_key(pem, None)\n"
                  "    return k.sign(d, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), "
                  "hashes.SHA256())\n\ndef e(k, d):\n    return k.sign(d, ec.ECDSA(hashes.SHA256()))\n\n"
                  "def x(k, p):\n    return k.exchange(ec.ECDH(), p)\n\n"
                  "def o(pub, m):\n    return pub.encrypt(m, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), "
                  "algorithm=hashes.SHA256(), label=None))\n")
    tree = ast.parse(src)
    sig = _PySig(tree, _py_resolver(tree))
    whats = [w for _n, _r, w in sig.sites + sig.loads]
    assert len(whats) == 5
    for rule, what in [(r, w) for _n, r, w in sig.sites + sig.loads]:
        assert is_sig_site_finding({"rule": rule, "language": "Python", "parser": "tree-sitter", "resolved": what})
    for prefix, rule in PY_PREFIX:  # the first pass resolves calls, types and imports to these names
        if rule:
            for what in (prefix, prefix + ".X", "import " + prefix):
                assert not is_sig_site_finding({"rule": rule, "language": "Python", "parser": "tree-sitter",
                                                "resolved": what})
    # Regex and stdlib-AST findings never come from the signature-site pass.
    assert not is_sig_site_finding({"rule": "RSA_KEYGEN", "language": "Python", "source": "ast",
                                    "resolved": "sign(x)"})


def test_ed25519_item_ignores_multiline_rsa_sites_as_at_base(tmp_path):
    """Regression (ruling 15a): the Ed25519 half migrated, the RSA code untouched. At bdf6ec7 the re-scan saw only the
    Ed25519 site (the multi-line RSA calls' receivers sit on lines no finding flagged), so the item passed."""
    pre = _tree(tmp_path, "base", {"svc/s.py": ED_RSA})
    inv = scan_path(pre)
    assert [(s.line, s.symbol) for s, _ in rescan.sites(pre, inv, ["svc/s.py"])] == [(10, "S.e")]
    assert [(s.line, s.symbol) for s, _ in rescan.sites(pre, inv, ["svc/s.py"], ("ED25519",))] == [(10, "S.e")]
    assert _uncovered(tmp_path, ED_RSA, ED_RSA_POST, "svc/s.py", ("ED25519",)) == []
    assert _uncovered(tmp_path / "d", ED_RSA, ED_RSA_POST, "svc/s.py") == []


def test_rsa_ecdsa_item_judges_only_its_own_rule(tmp_path):
    """Ruling 15b: an ECDSA patch in a file that also signs with RSA is judged on its ECDSA sites only."""
    assert _uncovered(tmp_path, MIXED, MIXED_POST, "svc/signer.py", ("ECDSA",)) == []
    left = _uncovered(tmp_path / "r", MIXED, MIXED, "svc/signer.py", ("RSA_KEYGEN",))
    assert [(s.symbol, s.kind) for s in left] == [("a", "sign")]
    left = _uncovered(tmp_path / "e", MIXED, MIXED, "svc/signer.py", ("ECDSA",))
    assert [(s.symbol, s.kind) for s in left] == [("b", "sign")]


# ---------------------------------------------------------------- mixed_signature (ruling 15)

def _flags(tmp_path, src, rel="svc/signer.py"):
    root = _tree(tmp_path, "scan", {rel: src})
    return [(f["line"], f["rule"], f["context_flags"]) for f in scan_path(root)["findings"] if f["file"] == rel]


def test_mixed_signature_flags_rsa_and_ecdsa_in_a_mixed_file(tmp_path):
    fs = _flags(tmp_path, MIXED)
    assert {r for _l, r, _f in fs} == {"RSA_KEYGEN", "ECDSA"}
    assert all("mixed_signature" in fl for _l, _r, fl in fs), fs


def test_mixed_signature_with_ed25519_flags_only_rsa_ecdsa(tmp_path):
    fs = _flags(tmp_path, ED_RSA)
    assert all(("mixed_signature" in fl) == (r in ("RSA_KEYGEN", "ECDSA")) for _l, r, fl in fs), fs
    assert {r for _l, r, _f in fs} == {"ED25519", "RSA_KEYGEN"}


def test_no_mixed_signature_for_one_scheme_or_a_mention(tmp_path):
    rsa_only = ("from cryptography.hazmat.primitives import hashes\n"
                "from cryptography.hazmat.primitives.asymmetric import padding\n\n\n"
                "def a(k, d):\n    # was ECDSA before; see ed25519 notes\n"
                "    return k.sign(d, padding.PKCS1v15(), hashes.SHA256())\n")
    fs = _flags(tmp_path, rsa_only)
    assert fs and not any("mixed_signature" in fl for _l, _r, fl in fs), fs
    # Another scheme only in a test file is not a code finding.
    root = _tree(tmp_path, "t", {"tests/test_mixed.py": MIXED})
    assert not any("mixed_signature" in f["context_flags"] for f in scan_path(root)["findings"])


def test_mixed_rsa_ecdsa_file_holds_before_any_model_call(tmp_path):
    import test_remediate as tr
    from aegis.remediate.orchestrator import Budgets, Orchestrator
    from aegis.sandbox import SandboxRunner
    src = _tree(tmp_path, "before", {"svc/__init__.py": "", "svc/signer.py": MIXED,
                                     "tests/test_ok.py": "def test_ok():\n    assert True\n"})
    port = tr.RecordedPort([])
    o = Orchestrator(port, SandboxRunner(backend="none"), Budgets(patch_attempts=1, test_attempts=1),
                     allow_unsandboxed=True)
    rec = o.run(src, str(tmp_path / "out"))
    assert port.calls == []
    assert sorted(it["policy"] for it in rec["items"]) == ["ECDSA -> HYBRID-ECDSA-MLDSA65",
                                                           "RSA -> HYBRID-RSA-MLDSA65"]
    for it in rec["items"]:
        assert it["verdict"].startswith("HOLD - precondition failed") and "mixed_signature" in it["verdict"], it


def test_rsa_item_rescan_still_reports_classical_site_in_non_signature_file(tmp_path):
    """`non_signature` is file-wide: the PKCS1v15 signer `s` is still an uncovered classical site although the file
    also has an OAEP encrypt. Such items HOLD before the model; the re-scan never ignores the flag. Ed25519 items keep the base behaviour."""
    src = ("from cryptography.hazmat.primitives import hashes\n"
           "from cryptography.hazmat.primitives.asymmetric import padding\n\n\n"
           "def s(k, d):\n    return k.sign(d, padding.PKCS1v15(), hashes.SHA256())\n\n\n"
           "def o(pub, m):\n    return pub.encrypt(m, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), "
           "algorithm=hashes.SHA256(), label=None))\n")
    root = _tree(tmp_path, "scan", {"svc/box.py": src})
    inv = scan_path(root)
    rsa = [f for f in inv["findings"] if f["rule"] == "RSA_KEYGEN"]
    assert rsa and all("non_signature" in f["context_flags"] for f in rsa)
    assert [s.symbol for s in _uncovered(tmp_path, src, src, "svc/box.py", ("RSA_KEYGEN",))] == ["s"]
    assert [s.symbol for s in _uncovered(tmp_path / "ed", src, src, "svc/box.py", ("ED25519",))] == ["s"]


def test_patch_adding_encrypt_cannot_hide_leftover_rsa_sign_site(tmp_path):
    """A patch that adds a 2-arg `.encrypt` (file-wide `non_signature`) must not blank the leftover RSA site."""
    pre = ("from cryptography.hazmat.primitives import hashes\n"
           "from cryptography.hazmat.primitives.asymmetric import padding\n\n\n"
           "def a(k, d):\n    return k.sign(d, padding.PKCS1v15(), hashes.SHA256())\n\n\n"
           "def b(k, d):\n    return k.sign(d, padding.PKCS1v15(), hashes.SHA256())\n")
    post = pre.replace("def a(k, d):\n    return k.sign(d, padding.PKCS1v15(), hashes.SHA256())",
                       "def a(k, d):\n    return hybrid_sign(k, d)") + "\n\ndef c(box, k, v):\n    return box.encrypt(k, v)\n"
    assert [s.symbol for s in _uncovered(tmp_path, pre, post, "svc/box.py", ("RSA_KEYGEN",))] == ["b"]
