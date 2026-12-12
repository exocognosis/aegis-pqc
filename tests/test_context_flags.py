"""Scanner context flags `already_hybrid` and `wire_identifier`, and how planning and eligibility treat them.

The snippets reproduce the shapes found by the exit test (docs/exit-tests/2026-12-01-eligibility.md): paramiko's
hybrid `mlkem768x25519-sha256` key exchange, its SSH key-type registry, pyjwt's JWK `crv` handling, and
securesystemslib-style ML-DSA support next to classical Ed25519."""
from pathlib import Path

import pytest

from aegis import scope as scopes
from aegis.findings import FLAGS, is_wire_identifier, literal_value
from aegis.remediate import eligibility as elig
from aegis.remediate.workitems import POLICIES, plan
from aegis.scanner import scan_path

X25519_IMPORT = "from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey\n"
ED_IMPORT = "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey\n"

# paramiko/kex_mlkem.py shape: the hybrid lives in a class named after it; one helper method touches X25519 only.
KEX_MLKEM = X25519_IMPORT + '''from cryptography.hazmat.primitives.asymmetric import mlkem


class KexMLKEM768X25519:
    name = "mlkem768x25519-sha256"

    def start_kex(self):
        self.x25519_key = X25519PrivateKey.generate()
        self.mlkem_key = mlkem.MLKEM768PrivateKey.generate()

    def _x25519_exchange(self, peer_pub_bytes):
        peer = X25519PublicKey.from_public_bytes(peer_pub_bytes)
        return self.x25519_key.exchange(peer)
'''

# paramiko/kex_curve25519.py shape: classical X25519 only, in the same directory as the hybrid.
KEX_CURVE = X25519_IMPORT + '''

class KexCurve25519:
    def start_kex(self):
        self.key = X25519PrivateKey.generate()

    def exchange(self, peer):
        return self.key.exchange(X25519PublicKey.from_public_bytes(peer))
'''

# securesystemslib shape: ML-DSA offered as an alternative scheme in a sibling method; Ed25519 is still classical.
ALT_SCHEME = ED_IMPORT + '''

class Signer:
    def generate_ed25519(self):
        return Ed25519PrivateKey.generate()

    def generate_mldsa(self):
        from pqcrypto.sign import ml_dsa_65
        return ml_dsa_65.generate_keypair()
'''

# A hybrid signer function (Aegis' own migration output shape): both halves in one function.
HYBRID_FN = ED_IMPORT + '''

def sign_both(mldsa_sk, msg):
    from pqcrypto.sign import ml_dsa_65
    sk = Ed25519PrivateKey.generate()
    return sk.sign(msg) + ml_dsa_65.sign(mldsa_sk, msg)
'''


def _scan(tmp_path, files):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return scan_path(str(tmp_path))


def _flags(inv, file, rule=None):
    return {f["line"]: set(f["context_flags"]) for f in inv["findings"]
            if f["file"] == file and (rule is None or f["rule"] == rule)}


def _exactly_once(inv, items, unplanned):
    planned = [i for w in items for i in w.findings]
    allids = planned + [u["id"] for u in unplanned]
    assert sorted(allids) == sorted(f["id"] for f in inv["findings"])  # every finding exactly once


# ------------------------------------------------------------ flag definitions

def test_flags_are_declared_and_forbidden_by_every_policy():
    assert {"already_hybrid", "wire_identifier"} <= set(FLAGS)
    for p in POLICIES:
        assert {"already_hybrid", "wire_identifier"} <= set(p.forbidden_flags), p.id
        assert "wire_identifier" not in p.companion_flags


@pytest.mark.parametrize("raw,line,wire", [
    ('"ssh-ed25519"', 'name = "ssh-ed25519"', True),
    ("b'ssh-ed25519'", "b'ssh-ed25519',", True),
    ('"ssh-ed25519-cert-v01@openssh.com"', "", True),
    ('"sk-ssh-ed25519@openssh.com"', "", True),
    ('"curve25519-sha256"', "", True),
    ('"curve25519-sha256@libssh.org"', "", True),
    ('"mlkem768x25519-sha256"', "", True),
    ('"sntrup761x25519-sha512@openssh.com"', "", True),
    ('"ecdsa-sha2-nistp256"', "", True),
    ('b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPL1"', "", True),  # authorized_keys line
    ('"Ed25519"', 'if crv == "Ed25519":', True),               # JOSE crv
    ('"Ed25519"', '{"kty": "OKP", "crv": "Ed25519"}', True),
    ('"EdDSA"', 'header = {"alg": "EdDSA"}', True),
    ('"Ed25519"', 'if curve == "Ed25519":', True),
    # not wire identifiers
    ('"Ed25519"', 'LABEL = "Ed25519"', False),                  # no JOSE context on the line
    ('"ed25519"', 'ALGORITHM = os.environ.get("ALG", "ed25519")', False),  # app config value (config_alg fixture)
    ('"ed25519.key"', 'path = os.path.join(d, "ed25519.key")', False),
    ('"peer\'s curve25519 public value has wrong order"', "", False),
    ('"pgp+eddsa-ed25519"', "", False),
])
def test_wire_identifier_classifier(raw, line, wire):
    assert is_wire_identifier(literal_value(raw), line or raw) is wire


# ------------------------------------------------------------ already_hybrid

def test_already_hybrid_flags_the_whole_hybrid_class_and_not_the_classical_sibling(tmp_path):
    inv = _scan(tmp_path, {"paramiko/kex_mlkem.py": KEX_MLKEM, "paramiko/kex_curve25519.py": KEX_CURVE})
    hy = _flags(inv, "paramiko/kex_mlkem.py", "ECDH_X25519")
    assert hy and all("already_hybrid" in f for f in hy.values()), hy  # incl. the X25519-only helper method
    assert not any("already_hybrid" in f for f in _flags(inv, "paramiko/kex_curve25519.py").values())


def test_already_hybrid_findings_are_unplanned_and_protected(tmp_path):
    inv = _scan(tmp_path, {"paramiko/kex_mlkem.py": KEX_MLKEM, "paramiko/kex_curve25519.py": KEX_CURVE})
    items, unplanned = plan(inv)
    _exactly_once(inv, items, unplanned)
    hy = {f["id"] for f in inv["findings"] if "already_hybrid" in f["context_flags"]}
    assert hy and hy <= {u["id"] for u in unplanned}
    assert all(u["reason"].startswith("already hybrid") for u in unplanned if u["id"] in hy)
    (w,) = [w for w in items if w.policy.rule == "ECDH_X25519"]
    assert w.files == ("paramiko/kex_curve25519.py",)
    # a patch for the classical item must leave the hybrid code alone
    code_hy = {f["id"] for f in inv["findings"] if "already_hybrid" in f["context_flags"]
               and "comment" not in f["context_flags"]}
    assert code_hy <= elig.protected_ids(inv, w)
    r = elig.check(w, inv, scopes.load(scopes.QUALIFICATION_SCOPE))
    assert r["preconditions_passed"], r["failures"]


def test_already_hybrid_function_scope(tmp_path):
    inv = _scan(tmp_path, {"hy.py": HYBRID_FN})
    fl = _flags(inv, "hy.py", "ED25519")
    assert "already_hybrid" in fl[1]      # module-level import of a file that uses ML-DSA
    assert "already_hybrid" in fl[6]      # both halves in one function


def test_ml_dsa_alternative_in_the_same_file_is_treated_as_hybrid(tmp_path):
    """Known recall cost of file scope (securesystemslib shape): inventoried with the reason, never patched."""
    inv = _scan(tmp_path, {"signer.py": ALT_SCHEME, "other/plain.py": ED_IMPORT})
    assert all("already_hybrid" in f for f in _flags(inv, "signer.py", "ED25519").values())
    assert not any("already_hybrid" in f for f in _flags(inv, "other/plain.py").values())
    items, unplanned = plan(inv)
    _exactly_once(inv, items, unplanned)
    assert [w.files for w in items] == [("other/plain.py",)]


def test_already_hybrid_for_rsa_in_an_ml_kem_file(tmp_path):
    # RSA_KEYGEN and ECDSA joined HYBRID_RULES (design 2026-12-11-rsa-ecdsa-staged, 7a): an RSA finding in a file
    # that uses ML-KEM/ML-DSA is inventoried as already hybrid, never planned.
    inv = _scan(tmp_path, {"r.py": "from cryptography.hazmat.primitives.asymmetric import rsa\n"
                                   "from cryptography.hazmat.primitives.asymmetric import mlkem\n"
                                   "class RSAMLKEM768X25519:\n    k = rsa.generate_private_key(65537, 2048)\n"})
    assert inv["findings"] and all(f["rule"] == "RSA_KEYGEN" and "already_hybrid" in f["context_flags"]
                                   for f in inv["findings"])


def test_comment_mention_of_ml_kem_does_not_make_code_hybrid(tmp_path):
    src = KEX_CURVE.replace("class KexCurve25519:", "# TODO: mlkem768x25519 hybrid\nclass KexCurve25519:")
    inv = _scan(tmp_path, {"k.py": src})
    assert not any("already_hybrid" in f for f in _flags(inv, "k.py").values())


# ------------------------------------------------------------ wire_identifier

# paramiko/ed25519key.py + transport.py shape
SSH_KEY = ED_IMPORT + '''

class Ed25519Key:
    name = "ssh-ed25519"

    def __init__(self):
        self._signing_key = Ed25519PrivateKey.generate()
        self.cert_type = "ssh-ed25519-cert-v01@openssh.com"
'''

# pyjwt/api_jwk.py + algorithms.py shape
JWK = ED_IMPORT + '''

def from_jwk(jwk):
    crv = jwk["crv"]
    if crv == "Ed25519":
        return Ed25519PublicKey.from_public_bytes(jwk["x"])
'''


@pytest.mark.parametrize("files,path", [({"paramiko/ed25519key.py": SSH_KEY}, "paramiko/ed25519key.py"),
                                        ({"jwt/api_jwk.py": JWK}, "jwt/api_jwk.py")])
def test_wire_identifier_holds_the_item_on_a_precondition(tmp_path, files, path):
    inv = _scan(tmp_path, files)
    fl = _flags(inv, path, "ED25519")
    wire = [ln for ln, f in fl.items() if "wire_identifier" in f]
    assert wire and all("string_literal" in fl[ln] for ln in wire)
    items, unplanned = plan(inv)
    _exactly_once(inv, items, unplanned)
    (w,) = items  # wire identifiers stay in the item (they are not unplanned) ...
    assert {f["id"] for f in inv["findings"] if "wire_identifier" in f["context_flags"]} <= set(w.findings)
    for sc in (scopes.load(), scopes.load(scopes.QUALIFICATION_SCOPE)):
        r = elig.check(w, inv, sc, override=True)  # ... and HOLD it, whatever the scope or override
        assert not r["eligible"] and r["verdict"].startswith("HOLD - precondition failed"), r["verdict"]
        assert "context wire_identifier" in r["verdict"]


def test_non_wire_companion_still_rides_with_an_anchor(tmp_path):
    src = ED_IMPORT + '\n\ndef load(d):\n    k = Ed25519PrivateKey.generate()\n    return d + "/ed25519.key"\n'
    inv = _scan(tmp_path, {"svc.py": src})
    assert not any("wire_identifier" in f["context_flags"] for f in inv["findings"])
    (w,), _ = plan(inv)
    assert elig.check(w, inv, scopes.load(scopes.QUALIFICATION_SCOPE))["eligible"]


def test_go_string_wire_identifier(tmp_path):
    src = ('package k\n\nimport "crypto/ed25519"\n\nconst KeyType = "ssh-ed25519"\n\n'
           'func Sign(k ed25519.PrivateKey, m []byte) []byte {\n\treturn ed25519.Sign(k, m)\n}\n')
    inv = _scan(tmp_path, {"k.go": src})
    fl = _flags(inv, "k.go", "ED25519")
    assert "wire_identifier" in fl[5] and not any("wire_identifier" in fl[ln] for ln in fl if ln != 5)


def test_qualification_fixtures_carry_no_new_flags():
    """The 10 qualification fixtures are unaffected, so their expectations (and the 10/10 reference score) stand."""
    fix = Path(__file__).parent / "fixtures" / "remediation"
    for d in sorted(fix.iterdir()):
        for f in scan_path(str(d / "before"))["findings"]:
            assert not {"already_hybrid", "wire_identifier"} & set(f["context_flags"]), (d.name, f["file"], f["line"])


def _own_hybrid_trees(tmp):
    """Aegis' own migration output: every SHIP fixture's reference tree and the four hybrid templates."""
    import json
    from aegis.go_template import HYBRID_GO
    from aegis.hybrid_template import HYBRID_SIGNER
    from aegis.kex_template import HYBRID_KEX
    from aegis.rs_template import HYBRID_RS
    fix = Path(__file__).parent / "fixtures" / "remediation"
    trees = []
    for e in sorted(fix.glob("*/expected.json")):
        x = json.loads(e.read_text())
        if x["outcome"] == "SHIP":
            trees.append(e.parent / x.get("reference", "after"))
    for name, src in (("s.py", HYBRID_SIGNER), ("k.py", HYBRID_KEX), ("h.go", HYBRID_GO), ("h.rs", HYBRID_RS)):
        d = tmp / name.replace(".", "_"); d.mkdir(); (d / name).write_text(src)
        trees.append(d)
    return trees


def test_aegis_hybrid_output_is_not_planned_again(tmp_path):
    """Re-scanning code Aegis migrated must not produce an eligible Ed25519/X25519 item (no re-migration)."""
    q = scopes.load(scopes.QUALIFICATION_SCOPE)
    trees = _own_hybrid_trees(tmp_path)
    # 12 qualification SHIP fixtures (Python, Go, Rust; 8 staged Python references) + 2 replay-only RSA/ECDSA staged
    # references + 4 templates
    assert len(trees) == 18
    for tree in trees:
        inv = scan_path(str(tree))
        items, unplanned = plan(inv)
        _exactly_once(inv, items, unplanned)
        for w in items:
            if w.policy.rule in ("ED25519", "ECDH_X25519"):
                r = elig.check(w, inv, q)
                assert not r["eligible"], (str(tree), w.files)
