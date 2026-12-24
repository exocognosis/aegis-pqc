"""Ranking noise found by the open source benchmark: test-like code and names that only contain `tls` / `x509`."""
import pytest

from aegis import findings as F
from aegis.scanner import scan_path


def _scan(tmp_path, files):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return scan_path(str(tmp_path))


@pytest.mark.parametrize("path", ["examples/a.py", "caddytest/x.go", "script/ghmock/tls.go", "test-d/api.ts", "a/client_fake.go",
                                  "a/tunnels_api_mock.go", "policy/tests.rs", "rustls-provider-test/src/tls13.rs", "benches/b.rs", "ci-bench/src/main.rs",
                                  "docs/conftest.py", "src/msgs/handshake_test.rs"])
def test_test_like_paths_do_not_rank_but_stay_production_for_remediation(path):
    assert F.is_test_like_path(path)
    assert not F.is_test_path(path)  # the patch gate and the re-scan use is_test_path: it must not widen


@pytest.mark.parametrize("path", ["cmd/attest/main.go", "pkg/latest/x.go", "contest/a.go", "e2e/crypto.ts", "tap/tls.go",
                                  "src/mocking_bird.py", "src/fakeroot.go", "src/protest.go", "src/auth.py", "tests/test_a.py"])
def test_ordinary_paths_are_not_test_like(path):
    assert not F.is_test_like_path(path)


GO = 'package a\n\nimport "crypto/tls"\n\n'
RUST = "use rustls::ClientConfig;\n"


@pytest.mark.parametrize("name,head,line", [
    ("a.go", GO, "var x = tlsApp.events"), ("a.go", GO, "\tTLSHandshakeTimeout: 10,"), ("a.go", GO, "\twithoutTLS"),
    ("a.go", GO, "func (l *tlsListener) Close() error {"), ("a.rs", RUST, "    tls_info: bool,"),
    ("a.rs", RUST, '#[cfg(feature = "__rustls")]'), ("a.py", "import ssl\n", "tls_transport.close()"),
])
def test_names_are_inventoried_but_do_not_rank(tmp_path, name, head, line):
    inv = _scan(tmp_path, {name: head + line + "\n"})
    (f,) = [f for f in inv["findings"] if f["line"] == head.count("\n") + 1]
    assert "name_only" in f["context_flags"] and f not in F.ranked(inv["findings"])


@pytest.mark.parametrize("name,head,line", [
    ("a.go", GO, "\ttransport.TLSClientConfig = cfg"), ("a.go", GO, "\treturn tlsCfg"), ("a.go", GO, "func f(c tls.ConnectionState) {"),
    ("a.go", GO, '\treturn srv.ListenAndServeTLS("", "")'), ("a.rs", RUST, "    tls: Option<TlsConfig>,"),
    ("a.rs", RUST, "    CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,"),
    ("a.rs", RUST, "    let c = ParsedCertificate::try_from(e)?; // x509"),
    ("a.ts", 'import tls from "node:tls";\n', "const tlsOptions = {};"),
    ("a.ts", 'import tls from "node:tls";\n', 'const o = f({ minVersion: "TLSv1.2" });'),
])
def test_settings_and_library_references_still_rank(tmp_path, name, head, line):
    inv = _scan(tmp_path, {name: head + line + "\n"})
    assert [f for f in F.ranked(inv["findings"]) if f["line"] == head.count("\n") + 1], inv["findings"]


def test_name_check_leaves_other_rules_alone(tmp_path):
    inv = _scan(tmp_path, {"a.go": 'package a\n\nimport "github.com/golang-jwt/jwt/v5"\n\nvar a = azkeys.SignatureAlgorithmRS256\n'})
    assert [f for f in F.ranked(inv["findings"]) if f["line"] == 5]


def test_pkcs11_and_pkcs12_are_not_rsa(tmp_path):
    inv = _scan(tmp_path, {"a.go": 'package a\n\nimport "crypto/rsa"\n\nvar a = pkcs11Key\nvar b = PKCS12Key\nvar c = PKCS1Key\n'})
    assert [f["line"] for f in inv["findings"] if f["rule"] == "RSA_KEYGEN"] == [3, 7]


@pytest.mark.parametrize("mod", ["tests", "test"])
def test_rust_test_module_does_not_rank_and_the_rest_does(tmp_path, mod):
    inv = _scan(tmp_path, {"src/a.rs": "use ed25519_dalek::SigningKey;\n#[cfg(test)]\nmod " + mod + " {\n    fn t() {\n"
                                       "        let k: ed25519_dalek::SigningKey = x();\n    }\n}\n"})
    assert {f["line"] for f in F.ranked(inv["findings"])} == {1}
