"""Scanner P0: code-first rule selection, import binding, confidence, ranked consumers, explicit AST status."""
import json
import re
from pathlib import Path

import pytest

from aegis import findings as F
from aegis import scanner
from aegis.mapper import map_dependencies
from aegis.scanner import scan_path

ROOT = Path(__file__).parent.parent


def _scan(tmp_path, files):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    inv = scan_path(str(tmp_path))
    return inv, {(f["file"], f["line"]): f for f in inv["findings"]}


# ------------------------------------------------------------ item 5: AST pass status

def test_ast_pass_status_is_reported(tmp_path):
    inv, _ = _scan(tmp_path, {"a.py": "import hashlib\nhashlib.md5(b'')\n"})
    assert inv["ast_pass"]["status"] == "ok" and inv["ast_pass"]["languages"] == ["Python"]


def test_ast_pass_failure_is_visible_not_swallowed(tmp_path, monkeypatch):
    import aegis.ast_scan as ast_scan

    def boom(root, existing):
        raise RuntimeError("parser exploded")
    monkeypatch.setattr(ast_scan, "ast_pass", boom)
    inv, by = _scan(tmp_path, {"a.py": "import hashlib\nh = hashlib.md5(b'')\n"})
    assert inv["ast_pass"]["status"] == "error" and "RuntimeError: parser exploded" in inv["ast_pass"]["error"]
    assert by[("a.py", 2)]["rule"] == "SHA1_MD5"  # the regex pass still ran


# ------------------------------------------------------------ item 1: code-first rule selection

def test_code_wins_over_a_comment_on_the_same_line(tmp_path):
    # RSA_KEYGEN precedes SHA1_MD5 in RULES; on the raw line the comment's "RSA" used to win.
    _, by = _scan(tmp_path, {"a.py": "import hashlib\nh = hashlib.md5(b'x')  # replaces the RSA check\n"})
    f = by[("a.py", 2)]
    assert f["rule"] == "SHA1_MD5" and "code" in f["evidence"] and "comment" not in f["context_flags"]


def test_comment_and_docstring_matches_stay_inventoried_with_zero_confidence(tmp_path):
    inv, by = _scan(tmp_path, {"a.py": '"""RSA signer."""\nimport os\n# TODO: drop ECDSA\n'})
    assert {by[("a.py", 1)]["confidence"], by[("a.py", 3)]["confidence"]} == {0.0}
    assert inv["finding_count"] == 2 and inv["confirmed_count"] == 0 and inv["hndl_exposures"] == 0


def test_algorithm_selector_string_is_a_call_argument(tmp_path):
    java = ('package x;\nimport java.security.KeyFactory;\nimport java.util.logging.Logger;\nclass I {\n'
            '  static Object a() throws Exception { return KeyFactory.getInstance("Ed25519"); }\n'
            '  static void b(Logger LOG) { LOG.info("TLS handshake took 3ms"); }\n}\n')
    _, by = _scan(tmp_path, {"I.java": java})
    sel = by[("I.java", 5)]
    assert sel["rule"] == "ED25519" and "call_argument" in sel["evidence"] and F.is_confirmed(sel)
    log = by[("I.java", 6)]
    assert "call_argument" not in log["evidence"] and not F.is_confirmed(log)


@pytest.mark.parametrize("callee,loggy", [("log.Printf", True), ("LOG.info", True), ("logger.warning", True),
                                          ("print", True), ("ValueError", True), ("console.log", True),
                                          ("jwt.encode", False), ("MessageDigest.getInstance", False),
                                          ("jwt.WithValidMethods", False), ("KeyFactory.getInstance", False)])
def test_log_call_detection(callee, loggy):
    assert F._is_log_call(callee) is loggy


def test_import_path_strings_count(tmp_path):
    ts = 'import jwt from "jsonwebtoken";\nexport const f = () => 1;\n'
    _, by = _scan(tmp_path, {"t.ts": ts})
    f = by[("t.ts", 1)]
    assert f["rule"] == "JWT_CLASSICAL" and "call_argument" in f["evidence"] and F.is_confirmed(f)


# ------------------------------------------------------------ item 2: import / module binding

def test_bare_name_without_crypto_import_is_demoted(tmp_path):
    go = ('package report\n\nimport "log"\n\n'
          'var regions = map[string]string{"RSA": "Republic of South Africa"}\n'
          'func Retry() { var tlsRetryLimit = 3; log.Println(tlsRetryLimit) }\n')
    _, by = _scan(tmp_path, {"report.go": go})
    for ln in (5, 6):
        f = by[("report.go", ln)]
        assert "unresolved_import" in f["context_flags"] and not F.is_confirmed(f), f


def test_same_name_with_crypto_import_is_confirmed(tmp_path):
    go = ('package k\n\nimport (\n\t"crypto/ecdsa"\n\t"crypto/elliptic"\n\t"crypto/rand"\n)\n\n'
          'func New() (*ecdsa.PrivateKey, error) { return ecdsa.GenerateKey(elliptic.P256(), rand.Reader) }\n')
    _, by = _scan(tmp_path, {"k.go": go})
    assert "crypto/ecdsa" in F.import_modules(go, "Go")
    f = by[("k.go", 9)]
    assert "import_resolved" in f["evidence"] and F.is_confirmed(f)


@pytest.mark.parametrize("lang,src,mod", [
    ("Python", "from cryptography.hazmat.primitives.asymmetric import ed25519\n",
     "cryptography.hazmat.primitives.asymmetric.ed25519"),
    ("Go", 'import ("crypto/rsa"; "crypto/tls")\n', "crypto/tls"),
    ("JavaScript", "const jwt = require('jsonwebtoken');\n", "jsonwebtoken"),
    ("Java", "import javax.crypto.Cipher;\n", "javax.crypto.Cipher"),
    ("Rust", "fn f() { let k = ed25519_dalek::SigningKey::generate(&mut r); }\n", "ed25519_dalek"),
    ("C", "#include <openssl/rsa.h>\n", "openssl/rsa.h"),
    ("C#", "using System.Security.Cryptography;\n", "System.Security.Cryptography"),
])
def test_import_modules_per_language(lang, src, mod):
    assert mod in F.import_modules(src, lang, F.classify(src, lang))


def test_commented_import_does_not_resolve(tmp_path):
    _, by = _scan(tmp_path, {"a.py": "# import rsa\nKEY_KIND = 'RSA'\n"})
    assert "unresolved_import" in by[("a.py", 2)]["context_flags"]


# ------------------------------------------------------------ item 4: confidence and ranked consumers

def test_confidence_points_table():
    assert F.confidence(["syntactic_match", "code", "import_resolved"]) == 0.8 >= F.CONFIDENCE_THRESHOLD
    assert F.confidence(["syntactic_match", "code"]) == 0.5
    assert F.confidence(["syntactic_match", "call_argument", "import_resolved"]) == 0.8
    assert F.confidence(["syntactic_match", "import_resolved"]) == 0.4  # string literal, not an argument
    assert F.confidence(["ast_call_resolved", "code", "syntactic_match", "import_resolved"]) == 1.0
    assert F.confidence(["code", "import_resolved", "syntactic_match"], ["comment"]) == 0.0


def test_confidence_doc_matches_the_table():
    doc = (ROOT / "docs" / "SCANNER-EVIDENCE.md").read_text()
    rows = dict(re.findall(r"^\| `(\w+)` \| ([0-9.]+) \|", doc, re.M))
    assert {k: float(v) for k, v in rows.items()} == F.CONFIDENCE_POINTS
    assert f"`CONFIDENCE_THRESHOLD` = {F.CONFIDENCE_THRESHOLD}" in doc
    for name in list(F.EVIDENCE) + list(F.FLAGS):
        assert f"`{name}`" in doc, name


def test_every_finding_has_confidence_and_tests_do_not_rank(tmp_path):
    src = "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(65537, 3072)\n"
    inv, _ = _scan(tmp_path, {"svc/a.py": src, "tests/test_a.py": src})
    assert all(0.0 <= f["confidence"] <= 1.0 for f in inv["findings"])
    rk = F.ranked(inv["findings"])
    assert rk and all(f["file"] == "svc/a.py" for f in rk)
    assert inv["ranked_count"] == len(rk) and inv["confirmed_count"] > inv["ranked_count"]
    assert [m["module"] for m in map_dependencies(inv)["modules"]] == ["svc"]


def test_policy_and_scope_hashes_pinned():
    """Policy hashes change only with a deliberate precondition change (P1 item 6 added anchor_evidence and
    min_confidence; the guard-free Python seeds changed the Python ones; the v2 domain-separated hybrid templates changed all three; the Go standard library template changed the Go one); scope hashes are unchanged."""
    from aegis import scope
    from aegis.remediate.workitems import POLICIES, policy_sha3
    got = {(p.id, lang): policy_sha3(p, lang, "cutover")[:16] for p in POLICIES for lang in p.languages}
    assert got == {("ED25519 -> HYBRID-ED25519-MLDSA65", "Go"): "d15251dc1aec1217",
                   ("X25519 -> HYBRID-X25519-MLKEM768 (Go)", "Go"): "f7daaa5ccaf335e7",
                   ("ED25519 -> HYBRID-ED25519-MLDSA65", "Python"): "664e822cf44a93de",
                   ("ED25519 -> HYBRID-ED25519-MLDSA65", "Rust"): "29bedb6503729088",
                   ("X25519 -> HYBRID-X25519-MLKEM768", "Python"): "27a7358d528d401c",
                   ("RSA -> HYBRID-RSA-MLDSA65", "Python"): "2e6bfce00199bbb7",
                   ("ECDSA -> HYBRID-ECDSA-MLDSA65", "Python"): "fa78228f0589ccde",
                   ("ECDH-SECP256K1 -> HYBRID-SECP256K1-MLKEM768 (Rust)", "Rust"): "de6cf0ebb7a88b3e"}
    staged = {(p.id, "Python"): policy_sha3(p, "Python", "staged")[:16] for p in POLICIES if "Python" in p.languages}
    assert staged == {("ED25519 -> HYBRID-ED25519-MLDSA65", "Python"): "5a884fb98a9251c2",
                      ("X25519 -> HYBRID-X25519-MLKEM768", "Python"): "447ed93e3adafbfd",  # staged (pilot-v3 default)
                      ("RSA -> HYBRID-RSA-MLDSA65", "Python"): "d826ee78492e1e2d",
                      ("ECDSA -> HYBRID-ECDSA-MLDSA65", "Python"): "0efa293be6ecb340"}
    assert scope.load(scope.DEFAULT_SCOPE.replace("pilot-v7", "pilot-v2")).sha3.startswith("704b6be44accb9ae")  # frozen
    assert scope.load(scope.DEFAULT_SCOPE.replace("pilot-v7", "pilot-v6")).sha3.startswith("be3780db85f83eb4")  # frozen
    assert scope.load(scope.DEFAULT_SCOPE.replace("pilot-v7", "pilot-v3")).sha3.startswith("08812d8e652db613")  # frozen
    assert scope.load(scope.PILOT_V4).sha3.startswith("c078c8fa842a01b1")  # frozen: v3 plus Rust RS-ED25519-001
    assert scope.load(scope.PILOT_V5).sha3.startswith("196b516d8c2414db")  # frozen: v4 plus Go Ed25519 and Python X25519
    assert scope.load().sha3.startswith("4d0a4b7bf9f50c37")  # v7 (default): v6 plus Rust secp256k1 key exchange
    assert scope.load(scope.QUALIFICATION_SCOPE_V1).sha3.startswith("9bd27be5e842334a")
    assert scope.load(scope.QUALIFICATION_SCOPE).sha3.startswith("17b74548ade30363")  # v2: staged Ed25519


def test_confirmed_view_on_the_labelled_corpus():
    """Measured on bench/scanner-corpus: the confirmed view keeps the inventory's recall (but for the known
    one-hop-wrapper gap) at much higher precision. Numbers are published in docs/SCANNER-EVIDENCE.md."""
    from aegis.scanner_bench import bench
    corpus = str(ROOT / "bench" / "scanner-corpus")
    full = bench(corpus, "aegis.scanner:scan_path")["overall"]
    conf = bench(corpus, "aegis.scanner:scan_confirmed")["overall"]
    # Manifest dependencies that no code corroborates are needs-review by design (aegis/noncode.py).
    from aegis.scanner import scan_path
    inv = scan_path(str(ROOT / "bench" / "scanner-corpus" / "files"))
    uncorroborated = sum(1 for f in inv["findings"] if f["evidence"] == ["manifest_dependency"])
    assert conf["precision"] >= 0.85 and full["tp"] - conf["tp"] <= 1 + uncorroborated, (full, conf)


# ------------------------------------------------------------ P1 item 6: policy-declared anchor bar

def test_policy_declares_anchor_evidence_and_confidence():
    from aegis.remediate.workitems import POLICIES, policy_definition
    for p in POLICIES:
        d = policy_definition(p, p.languages[0])
        assert d["anchor_evidence"] == ["code", "import_resolved"] and d["min_confidence"] == F.CONFIDENCE_THRESHOLD


def test_pattern_match_below_the_anchor_bar_holds_the_item(tmp_path):
    from aegis import scope as scopes
    from aegis.remediate import eligibility as elig
    from aegis.remediate.workitems import plan
    ok = ("from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\n\n"
          "def make():\n    return Ed25519PrivateKey.generate()\n")
    # Same pattern, but the name arrives through a star re-export the scanner cannot resolve: confidence 0.5.
    weak = "from .keys import *\n\ndef again():\n    return Ed25519PrivateKey.generate()\n"
    inv, by = _scan(tmp_path, {"svc/keys.py": ok, "svc/again.py": weak})
    assert not F.is_confirmed(by[("svc/again.py", 4)]) and F.is_confirmed(by[("svc/keys.py", 4)])
    (w,), _ = plan(inv)
    for sc in (scopes.load(), scopes.load(scopes.QUALIFICATION_SCOPE)):
        r = elig.check(w, inv, sc, override=True)
        assert not r["eligible"] and r["verdict"].startswith("HOLD - precondition failed"), r["verdict"]
        assert "below the policy's anchor bar (import_resolved, confidence 0.5 < 0.8)" in r["verdict"]
    inv2, _ = _scan(tmp_path / "only_ok", {"svc/keys.py": ok})
    (w2,), _ = plan(inv2)
    assert elig.check(w2, inv2, scopes.load())["eligible"]
