"""pyca/cryptography RSA and ECDSA signature sites and their item-level flags (design section 2 and 7a)."""
import os

from aegis.findings import HYBRID_RULES
from aegis.scanner import scan_path

NEW_FLAGS = {"non_signature", "external_format", "prehashed", "curve_secp256k1"}
HERE = os.path.dirname(__file__)

PSS = "padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)"
HEAD = ("from cryptography.hazmat.primitives import hashes, serialization\n"
        "from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils\n")


def _scan(tmp_path, src, name="signer.py"):
    (tmp_path / name).write_text(src)
    return [f for f in scan_path(str(tmp_path))["findings"] if f["file"] == name]


def _at(fs, line, rule):
    return [f for f in fs if f["line"] == line and f["rule"] == rule]


def _line_of(src, needle):
    return next(i for i, ln in enumerate(src.splitlines(), 1) if needle in ln)


def test_pem_loaded_rsa_pss_sign_is_found(tmp_path):
    src = HEAD + ("\n\ndef rsa_sign(pem, data):\n"
                  "    key = serialization.load_pem_private_key(pem, password=None)\n"
                  "    return key.sign(\n"
                  "        data,\n"
                  f"        {PSS},\n"
                  "        hashes.SHA256(),\n"
                  "    )\n")
    fs = _scan(tmp_path, src)
    sign = _at(fs, _line_of(src, "key.sign("), "RSA_KEYGEN")
    assert len(sign) == 1 and sign[0]["source"] == "ast"
    assert _at(fs, _line_of(src, "load_pem_private_key"), "RSA_KEYGEN")  # key loading in the same function
    for f in fs:
        assert not NEW_FLAGS & set(f["context_flags"]), f


def test_sign_with_padding_in_a_local_name_is_found(tmp_path):
    src = HEAD + ("\n\ndef rsa_sign(key, data):\n"
                  "    pad = padding.PKCS1v15()\n"
                  "    return key.sign(data, pad, hashes.SHA256())\n")
    fs = _scan(tmp_path, src)
    assert _at(fs, _line_of(src, "key.sign("), "RSA_KEYGEN")


def test_ecdsa_verify_is_found(tmp_path):
    src = HEAD + ("\n\ndef check(pub, s, d):\n"
                  "    pub.verify(\n"
                  "        s, d,\n"
                  "        ec.ECDSA(hashes.SHA256()),\n"
                  "    )\n")
    fs = _scan(tmp_path, src)
    assert len(_at(fs, _line_of(src, "pub.verify("), "ECDSA")) == 1


def test_ed25519_sign_is_not_an_rsa_or_ecdsa_site(tmp_path):
    src = ("from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\n\n"
           "def s(d):\n    k = Ed25519PrivateKey.generate()\n    return k.sign(\n        d)\n")
    fs = _scan(tmp_path, src)
    assert {f["rule"] for f in fs} == {"ED25519"}
    assert not _at(fs, _line_of(src, "k.sign("), "ED25519")


def test_oaep_encrypt_flagged_non_signature(tmp_path):
    src = HEAD + ("\n\ndef enc(pub, m):\n"
                  "    return pub.encrypt(m, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), "
                  "algorithm=hashes.SHA256(), label=None))\n\n\n"
                  "def dec(key, c):\n"
                  "    return key.decrypt(\n"
                  "        c,\n"
                  "        padding.PKCS1v15(),\n"
                  "    )\n")
    fs = _scan(tmp_path, src)
    on_line = _at(fs, _line_of(src, "pub.encrypt("), "RSA_KEYGEN")
    assert on_line and all("non_signature" in f["context_flags"] for f in on_line)
    cont = _at(fs, _line_of(src, "padding.PKCS1v15(),"), "RSA_KEYGEN")  # continuation line of a decrypt call
    assert cont and all("non_signature" in f["context_flags"] for f in cont)


def test_encrypt_and_exchange_through_a_local_name_are_flagged(tmp_path):
    # The call line has no inline pyca call: the site itself is the finding, so the item HOLDs.
    src = HEAD + ("\nPAD = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)\n"
                  "ALG = ec.ECDH()\n\n\n"
                  "def enc(pub, m):\n    return pub.encrypt(m, PAD)\n\n\n"
                  "def agree(k, peer):\n    return k.exchange(ALG, peer)\n")
    fs = _scan(tmp_path, src)
    enc = _at(fs, _line_of(src, "pub.encrypt("), "RSA_KEYGEN")
    assert len(enc) == 1 and "non_signature" in enc[0]["context_flags"]
    ex = _at(fs, _line_of(src, "k.exchange("), "ECDSA")
    assert len(ex) == 1 and "non_signature" in ex[0]["context_flags"]


def test_ecdh_exchange_flagged_non_signature(tmp_path):
    src = HEAD + ("\n\ndef agree(peer, n):\n"
                  "    k = ec.derive_private_key(n, ec.SECP384R1())\n"
                  "    return k.exchange(ec.ECDH(), peer)\n\n\n"
                  "def agree2(k, data):\n"
                  "    return k.exchange(\n"
                  "        ec.ECDH(),\n"
                  "        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), data),\n"
                  "    )\n")
    fs = _scan(tmp_path, src)
    # A one-line `ec.ECDH()` exchange is an ECDH_X25519 finding (sibling rule, unchanged); every RSA/ECDSA finding
    # inside an exchange call carries the flag, here the continuation line of the second call.
    first = _line_of(src, "return k.exchange(ec.ECDH()")
    assert all("non_signature" in f["context_flags"] for f in _at(fs, first, "ECDSA") + _at(fs, first, "RSA_KEYGEN"))
    cont = _at(fs, _line_of(src, "from_encoded_point"), "ECDSA")
    assert cont and all("non_signature" in f["context_flags"] for f in cont)
    der = _at(fs, _line_of(src, "derive_private_key"), "ECDSA")  # derived key used only for exchange
    assert der and all("non_signature" in f["context_flags"] for f in der)
    assert all("non_signature" not in f["context_flags"] for f in fs if f["rule"] not in ("RSA_KEYGEN", "ECDSA"))


def test_derived_key_that_signs_is_not_non_signature(tmp_path):
    src = HEAD + ("\n\ndef sign(n, d):\n"
                  "    k = ec.derive_private_key(n, ec.SECP384R1())\n"
                  "    return k.sign(d, ec.ECDSA(hashes.SHA256()))\n")
    fs = _scan(tmp_path, src)
    assert all("non_signature" not in f["context_flags"] for f in fs)


def test_jwt_import_flags_whole_file_external_format(tmp_path):
    src = "import jwt\n" + HEAD + ("\n\ndef rsa_sign(key, data):\n"
                                   f"    return key.sign(data, {PSS}, hashes.SHA256())\n\n\n"
                                   "def gen():\n    return ec.generate_private_key(ec.SECP256R1())\n")
    fs = _scan(tmp_path, src)
    sig = [f for f in fs if f["rule"] in ("RSA_KEYGEN", "ECDSA")]
    assert {f["rule"] for f in sig} == {"RSA_KEYGEN", "ECDSA"}
    assert all("external_format" in f["context_flags"] for f in sig)
    # Only the two rules of the RSA/ECDSA policies carry it: other rules' output (JWT here) is unchanged.
    assert all("external_format" not in f["context_flags"] for f in fs if f not in sig)


def test_external_format_from_imports_and_openssh(tmp_path):
    body = f"\n\ndef rsa_sign(key, data):\n    return key.sign(data, {PSS}, hashes.SHA256())\n"
    for i, extra in enumerate(["from cryptography import x509\n",
                               "from cryptography.hazmat.primitives.serialization import pkcs7\n",
                               "from OpenSSL import crypto\n", "import paramiko\n"]):
        d = tmp_path / str(i); d.mkdir()
        fs = _scan(d, extra + HEAD + body)
        sig = [f for f in fs if f["rule"] == "RSA_KEYGEN"]
        assert sig and all("external_format" in f["context_flags"] for f in sig), extra
    d = tmp_path / "ssh"; d.mkdir()
    fs = _scan(d, HEAD + body + ("\n\ndef pub(key):\n    return key.public_key().public_bytes("
                                 "serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)\n"))
    sig = [f for f in fs if f["rule"] == "RSA_KEYGEN"]
    assert sig and all("external_format" in f["context_flags"] for f in sig)
    d = tmp_path / "comment"; d.mkdir()  # a mention in a comment is not a use
    fs = _scan(d, HEAD + "# import jwt; Encoding.OpenSSH\n" + body)
    assert all("external_format" not in f["context_flags"] for f in fs)


def test_prehashed_flagged(tmp_path):
    src = HEAD + ("\n\ndef sign_digest(key, digest):\n"
                  f"    return key.sign(digest, {PSS}, utils.Prehashed(hashes.SHA256()))\n\n\n"
                  "def sign_ec_digest(key, digest):\n"
                  "    return key.sign(\n        digest,\n        ec.ECDSA(utils.Prehashed(hashes.SHA256())),\n    )\n")
    fs = _scan(tmp_path, src)
    rsa_ = _at(fs, _line_of(src, f"key.sign(digest, {PSS}"), "RSA_KEYGEN")
    assert rsa_ and all("prehashed" in f["context_flags"] for f in rsa_)
    ec_ = [f for f in fs if f["rule"] == "ECDSA" and f["line"] > _line_of(src, "def sign_ec_digest")]
    assert len(ec_) == 2 and all("prehashed" in f["context_flags"] for f in ec_)  # the sign line and ec.ECDSA line


def test_secp256k1_flagged(tmp_path):
    src = HEAD + "\n\ndef gen():\n    return ec.generate_private_key(ec.SECP256K1())\n"
    fs = _scan(tmp_path, src)
    on = _at(fs, _line_of(src, "SECP256K1"), "ECDSA")
    assert on and all("curve_secp256k1" in f["context_flags"] for f in on)


def test_rsa_in_mldsa_file_is_already_hybrid(tmp_path):
    src = HEAD + ("from aegis_pqc_rollout import ml_dsa_65\n\n\n"
                  "def rsa_sign(key, data):\n"
                  f"    return key.sign(data, {PSS}, hashes.SHA256())\n")
    fs = _scan(tmp_path, src)
    rsa_ = _at(fs, _line_of(src, "key.sign("), "RSA_KEYGEN")
    assert rsa_ and all("already_hybrid" in f["context_flags"] for f in rsa_)


def test_hybrid_rules():
    assert HYBRID_RULES == ("ED25519", "ECDH_X25519", "RSA_KEYGEN", "ECDSA")


# Ids recorded on the base commit (b58461b), before signature sites and these flags existed.
TOKEN_IDS = {
    ("token_service.py", 1, "ED25519"): "F1-0d4ecaafaa69eed6d8afa6af3f669910",
    ("token_service.py", 2, "ED25519"): "F1-0a95a2929f0052b87c64e0b18445d361",
    ("token_service.py", 5, "ED25519"): "F1-46e6be4238244e144ee71ab3bb6fbe17",
}
SAMPLE = '''from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa


def rsa_sign(pem, data):
    key = serialization.load_pem_private_key(pem, password=None)
    return key.sign(
        data,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )


def ec_sign(data):
    key = ec.generate_private_key(ec.SECP256R1())
    return key.sign(
        data,
        ec.ECDSA(hashes.SHA256()),
    )
'''
SAMPLE_IDS = {
    ("signer.py", 2, "ECDSA"): "F1-1ec37b1b2ea02006943e4f1128ecf7d1",
    ("signer.py", 9, "RSA_KEYGEN"): "F1-bd5d81afa94e81bf7c7d702119b8cde2",
    ("signer.py", 15, "ECDSA"): "F1-f5ab88326af3838eadbec8a758f26f93",
    ("signer.py", 18, "ECDSA"): "F1-04948c67540892982a8f68adb41433dc",
}


def test_existing_ids_stable(tmp_path):
    inv = scan_path(os.path.join(HERE, "fixtures", "remediation", "token", "before"))
    got = {(f["file"], f["line"], f["rule"]): f["id"] for f in inv["findings"]}
    assert got == TOKEN_IDS  # Ed25519 only: nothing added, nothing moved
    (tmp_path / "signer.py").write_text(SAMPLE)
    got = {(f["file"], f["line"], f["rule"]): f["id"] for f in scan_path(str(tmp_path))["findings"]}
    assert {k: got.get(k) for k in SAMPLE_IDS} == SAMPLE_IDS
    added = set(got) - set(SAMPLE_IDS)
    assert added >= {("signer.py", 6, "RSA_KEYGEN"), ("signer.py", 7, "RSA_KEYGEN"), ("signer.py", 16, "ECDSA")}
    assert {r for _f, _l, r in added} <= {"RSA_KEYGEN", "ECDSA"}


def test_generated_key_used_only_for_ecdh_is_non_signature(tmp_path):
    src = HEAD + ("\n\ndef agree(peer):\n"
                  "    k = ec.generate_private_key(ec.SECP256R1())\n"
                  "    return k.exchange(ec.ECDH(), peer)\n")
    fs = _scan(tmp_path, src)
    gen = _at(fs, _line_of(src, "generate_private_key"), "ECDSA")
    assert gen and all("non_signature" in f["context_flags"] for f in gen)


def test_ecdh_anywhere_in_file_flags_every_ecdsa_finding(tmp_path):
    # File-wide (controller ruling): a module that does ECDH is held out of the ECDSA policy as a whole.
    src = HEAD + ("\n\ndef sign(key, d):\n"
                  "    return key.sign(\n        d,\n        ec.ECDSA(hashes.SHA256()),\n    )\n\n\n"
                  "def agree(k, peer):\n    return k.exchange(ec.ECDH(), peer)\n")
    fs = _scan(tmp_path, src)
    ecdsa = [f for f in fs if f["rule"] == "ECDSA"]
    assert len(ecdsa) >= 3 and all("non_signature" in f["context_flags"] for f in ecdsa)
    assert all("non_signature" not in f["context_flags"] for f in fs if f["rule"] == "RSA_KEYGEN")


def test_ecdsa_signing_only_file_has_no_non_signature(tmp_path):
    src = HEAD + ("\n\ndef sign(d):\n"
                  "    key = ec.generate_private_key(ec.SECP256R1())\n"
                  "    return key.sign(d, ec.ECDSA(hashes.SHA256()))\n")
    fs = _scan(tmp_path, src)
    assert [f for f in fs if f["rule"] == "ECDSA"]
    assert all("non_signature" not in f["context_flags"] for f in fs)


def _all_flagged(fs, rule, flag):
    sel = [f for f in fs if f["rule"] == rule]
    return bool(sel) and all(flag in f["context_flags"] for f in sel)


def test_oaep_in_an_attribute_flags_every_rsa_finding(tmp_path):
    # padding.OAEP exists only for encryption: anywhere in the module, every RSA_KEYGEN finding is non_signature.
    src = HEAD + ("\n\nclass Box:\n    def __init__(self, pub):\n        self.pub = pub\n"
                  "        self.pad = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), "
                  "label=None)\n\n    def seal(self, m):\n        return self.pub.encrypt(m, self.pad)\n")
    assert _all_flagged(_scan(tmp_path, src), "RSA_KEYGEN", "non_signature")


def test_oaep_from_a_helper_flags_every_rsa_finding(tmp_path):
    src = HEAD + ("\n\ndef _oaep():\n"
                  "    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)\n"
                  "\n\ndef unseal(pem, c):\n    key = serialization.load_pem_private_key(pem, password=None)\n"
                  "    return key.decrypt(c, _oaep())\n")
    assert _all_flagged(_scan(tmp_path, src), "RSA_KEYGEN", "non_signature")


def test_ecdh_in_an_attribute_flags_every_ecdsa_finding(tmp_path):
    src = HEAD + ("\n\nclass Agree:\n    def __init__(self):\n"
                  "        self.k = ec.generate_private_key(ec.SECP256R1())\n        self.alg = ec.ECDH()\n\n"
                  "    def run(self, peer):\n        return self.k.exchange(self.alg, peer)\n")
    fs = _scan(tmp_path, src)
    assert _all_flagged(fs, "ECDSA", "non_signature")
    assert all("non_signature" not in f["context_flags"] for f in fs if f["rule"] == "RSA_KEYGEN")


def test_rsa_keygen_outside_tests_plans_an_item(tmp_path):
    """AST-only findings carry their language, so planning a repo that generates an RSA key in non-test code yields
    an RSA work item instead of raising KeyError('language')."""
    from aegis.remediate.workitems import plan
    src = "from cryptography.hazmat.primitives.asymmetric import rsa\n\n\ndef make_key():\n    return rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
    (tmp_path / "keys.py").write_text(src)
    inv = scan_path(str(tmp_path))
    ast_only = [f for f in inv["findings"] if f.get("source") == "ast"]
    assert ast_only and all(f["language"] == "Python" for f in ast_only)
    items, _ = plan(inv)
    assert [(w.policy.id, w.files) for w in items] == [("RSA -> HYBRID-RSA-MLDSA65", ("keys.py",))]


# ---------------------------------------------------------------- non-pyca and indirect encryption (ruling 16)

RSA_HEAD = ("from cryptography.hazmat.primitives import hashes\n"
            "from cryptography.hazmat.primitives.asymmetric import padding\n")
EC_HEAD = ("from cryptography.hazmat.primitives import hashes\n"
           "from cryptography.hazmat.primitives.asymmetric import ec\n")
RSA_SIGNER = RSA_HEAD + f"\n\ndef rsa_sign(key, data):\n    return key.sign(data, {PSS}, hashes.SHA256())\n"
EC_SIGNER = EC_HEAD + "\n\ndef ec_sign(key, data):\n    return key.sign(data, ec.ECDSA(hashes.SHA256()))\n"


def _repo(tmp_path, files):
    for rel, src in files.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(src)
    inv = scan_path(str(tmp_path))
    return inv, {rel: [f for f in inv["findings"] if f["file"] == rel and f["rule"] in ("RSA_KEYGEN", "ECDSA")]
                 for rel in files}


def _items(inv):
    from aegis.remediate import eligibility
    from aegis.remediate.workitems import plan
    from aegis.scope import load
    return {w.policy.id: eligibility.check(w, inv, load()) for w in plan(inv)[0]}


def test_pycryptodome_oaep_beside_a_pyca_signer_holds(tmp_path):
    inv, by = _repo(tmp_path, {
        "svc/signer.py": RSA_SIGNER,
        "svc/box.py": ("from Crypto.PublicKey import RSA\nfrom Crypto.Cipher import PKCS1_OAEP\n\n\n"
                       "def seal(pem, m):\n    k = RSA.import_key(pem)\n    return PKCS1_OAEP.new(k).encrypt(m)\n")})
    assert by["svc/box.py"] and all({"non_signature", "non_pyca"} <= set(f["context_flags"]) for f in by["svc/box.py"])
    assert by["svc/signer.py"] and not any({"non_signature", "non_pyca"} & set(f["context_flags"])
                                           for f in by["svc/signer.py"])
    r = _items(inv)["RSA -> HYBRID-RSA-MLDSA65"]
    assert not r["eligible"] and "svc/box.py" in r["verdict"], r["verdict"]


def test_python_ecdsa_secp256k1_beside_a_pyca_signer_holds(tmp_path):
    inv, by = _repo(tmp_path, {
        "svc/signer.py": EC_SIGNER,
        "svc/wallet.py": ("from ecdsa import SigningKey, SECP256k1\n\n\n"
                          "def tx_sign(sk, h):\n    return SigningKey.from_string(sk, curve=SECP256k1).sign_digest(h)\n")})
    assert by["svc/wallet.py"] and all({"curve_secp256k1", "non_pyca"} <= set(f["context_flags"])
                                       for f in by["svc/wallet.py"])
    r = _items(inv)["ECDSA -> HYBRID-ECDSA-MLDSA65"]
    assert not r["eligible"] and "svc/wallet.py" in r["verdict"], r["verdict"]


def test_secp256k1_named_in_code_flags_the_file_and_a_comment_does_not(tmp_path):
    fs = _scan(tmp_path, EC_SIGNER + "\nCURVE_NAME = 'secp256k1'\n")
    assert _all_flagged(fs, "ECDSA", "curve_secp256k1")
    fs = _scan(tmp_path, EC_SIGNER + "\n# not secp256k1: P-256 only\n", name="other.py")
    assert fs and not any("curve_secp256k1" in f["context_flags"] for f in fs)


def test_pkcs1v15_encryption_through_a_name_flags_non_signature(tmp_path):
    src = RSA_HEAD + "\nPAD = padding.PKCS1v15\n\n\ndef seal(pub, m):\n    return pub.encrypt(m, PAD())\n"
    assert _all_flagged(_scan(tmp_path, src), "RSA_KEYGEN", "non_signature")


def test_encryption_padding_passed_as_a_parameter_flags_non_signature(tmp_path):
    src = RSA_SIGNER + "\n\ndef seal(pub, m, pad):\n    return pub.encrypt(m, pad)\n"
    assert _all_flagged(_scan(tmp_path, src), "RSA_KEYGEN", "non_signature")


def test_symmetric_encrypt_calls_do_not_flag_non_signature(tmp_path):
    src = RSA_SIGNER + ("\n\ndef box(aead, f, nonce, m):\n    return aead.encrypt(nonce, m, None), f.encrypt(m), "
                        "aead.decrypt(nonce, m, b'aad')\n")
    fs = _scan(tmp_path, src)
    assert fs and not any("non_signature" in f["context_flags"] for f in fs)


def test_non_pyca_rsa_and_ecdsa_findings_are_flagged(tmp_path):
    inv, by = _repo(tmp_path, {
        "a/rsa_lib.py": "import rsa\n\n\ndef s(m, priv):\n    return rsa.sign(m, priv, 'SHA-256')\n",
        "a/pyca.py": RSA_SIGNER})
    assert by["a/rsa_lib.py"] and all("non_pyca" in f["context_flags"] for f in by["a/rsa_lib.py"])
    assert by["a/pyca.py"] and not any("non_pyca" in f["context_flags"] for f in by["a/pyca.py"])


# ---------------------------------------------------------------- external formats (review M1)

def test_jwcrypto_flags_external_format(tmp_path):
    src = EC_HEAD + "from jwcrypto import jwk\n\n\ndef issue():\n    return jwk.JWK.from_pyca(ec.generate_private_key(ec.SECP256R1()))\n"
    assert _all_flagged(_scan(tmp_path, src), "ECDSA", "external_format")


def test_google_auth_jwt_flags_external_format(tmp_path):
    src = RSA_SIGNER + "from google.auth import jwt\n"
    assert _all_flagged(_scan(tmp_path, src), "RSA_KEYGEN", "external_format")
    src = RSA_SIGNER + "import google.auth.jwt\n"
    assert _all_flagged(_scan(tmp_path, src, name="other.py"), "RSA_KEYGEN", "external_format")


def test_standard_format_libraries_flag_external_format(tmp_path):
    for i, mod in enumerate(("jwcrypto", "joserfc", "signxml", "cose", "pycose", "fido2", "webauthn", "asn1crypto",
                             "pyhanko", "endesive", "python_jose.jose", "app.jose")):
        src = RSA_SIGNER + f"import {mod}\n"
        assert _all_flagged(_scan(tmp_path, src, name=f"m{i}.py"), "RSA_KEYGEN", "external_format"), mod


def test_a_module_merely_named_like_jwt_does_not_flag(tmp_path):
    fs = _scan(tmp_path, RSA_SIGNER + "import jwtools\nimport app.jose_helpers\n")
    assert fs and not any("external_format" in f["context_flags"] for f in fs)
