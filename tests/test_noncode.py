"""Manifests, TLS configuration and PEM objects (aegis/noncode.py)."""
import pytest

from aegis.remediate.workitems import plan
from aegis.scanner import scan_path


def _scan(tmp_path, files):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return scan_path(str(tmp_path))


def _hits(inv):
    return {(f["file"], f["line"], f["rule"]) for f in inv["findings"] if "non_code" in f["context_flags"]}


def test_manifests_only_catalogued_dependencies(tmp_path):
    inv = _scan(tmp_path, {
        "rs/Cargo.toml": '[package]\nname = "rsa"\n\n[dependencies]\ned25519-dalek = "2"\nring = "0.17"\n'
                         'serde = "1"\n\n[dependencies.rsa]\nversion = "0.9"\n',
        "go/go.mod": "module x\n\nrequire (\n\tgithub.com/golang-jwt/jwt/v5 v5.2.1\n\tgolang.org/x/crypto v0.30.0\n)\n",
        "js/package.json": '{\n  "name": "jsonwebtoken-demo",\n  "dependencies": {\n    "jose": "^5.9.6",\n'
                           '    "express": "^4"\n  }\n}\n',
        "py/requirements.txt": "ecdsa==0.19.0\ncryptography>=43\n# rsa is a comment\n-e .\n",
        "py/pyproject.toml": '[project]\nname = "PyJWT"\nkeywords = ["rsa", "ecdsa"]\ndependencies = [\n'
                             '  "pynacl>=1.5",\n  "requests",\n]\n[project.urls]\nHomepage = "https://x/pyjwt"\n',
        "java/pom.xml": "<project>\n  <dependency>\n    <artifactId>jjwt-api</artifactId>\n  </dependency>\n</project>\n",
    })
    assert _hits(inv) == {("rs/Cargo.toml", 5, "ED25519"), ("rs/Cargo.toml", 9, "RSA_KEYGEN"),
                          ("go/go.mod", 4, "JWT_CLASSICAL"), ("js/package.json", 4, "JWT_CLASSICAL"),
                          ("py/requirements.txt", 1, "ECDSA"), ("py/pyproject.toml", 5, "ED25519"),
                          ("java/pom.xml", 3, "JWT_CLASSICAL")}
    deps = [f for f in inv["findings"] if "manifest_dependency" in f["evidence"]]
    assert all(f["confidence"] < 0.8 for f in deps)  # no code in this repo corroborates them


def test_manifest_corroborated_by_code(tmp_path):
    inv = _scan(tmp_path, {"requirements.txt": "ecdsa==0.19\n",
                           "app.py": "import ecdsa\nsk = ecdsa.SigningKey.generate(curve=ecdsa.NIST256p)\n"})
    (dep,) = [f for f in inv["findings"] if f["file"] == "requirements.txt"]
    assert "code_corroborated" in dep["evidence"] and dep["confidence"] >= 0.8


CARGO_TLS = """\
[package]
name = "relay"

[dependencies]
tokio-tungstenite = { version = "0.26", features = ["native-tls", "url"] }
sqlx = { version = "0.8", features = [
    "postgres",
    "tls-rustls",  # a comment
] }
reqwest = "0.12"
ureq = { version = "2", default-features = false }
http = { package = "reqwest", version = "0.12" }
tokio = { version = "1", features = ["full"] }
rustls = { version = "0.23", features = ["tls12"] }
tungstenite = { version = "0.26", features = ["no-tls"] }

[dependencies.tonic]
version = "0.12"
features = ["tls"]

[target.'cfg(unix)'.dependencies]
redis = { version = "0.27", features = ["tokio-rustls-comp"] }

[dev-dependencies]
kube = { version = "0.96", features = ["openssl-tls"] }

[features]
default = []
secure = ["reqwest/rustls-tls"]
"""


def test_cargo_tls_enabled_through_features(tmp_path):
    """TLS that a transport crate brings in is TLS too: `tokio-tungstenite` with `native-tls` was not reported."""
    inv = _scan(tmp_path, {"Cargo.toml": CARGO_TLS})
    assert {f["rule"] for f in inv["findings"]} == {"TLS_CLASSICAL"}
    score = {f["line"]: f["confidence"] for f in inv["findings"]}
    lines = {n: text.split(" ")[0] for n, text in enumerate(CARGO_TLS.splitlines(), 1)}
    confirmed = {lines[n] for n, c in score.items() if c >= 0.8}
    review = {lines[n] for n, c in score.items() if c < 0.8}
    assert confirmed == {"tokio-tungstenite", "sqlx", "reqwest", "http", "[dependencies.tonic]", "redis"}
    # a dependency on rustls itself, a dev-dependency, and a feature somebody has to switch on
    assert review == {"rustls", "kube", "secure"}


def test_cargo_tls_workspace_inheritance(tmp_path):
    """The workspace definition is reported once; a member is reported only when it turns TLS on itself."""
    inv = _scan(tmp_path, {
        "Cargo.toml": '[workspace.dependencies]\nreqwest = "0.11"\n',
        "a/Cargo.toml": "[dependencies]\nreqwest.workspace = true\n",
        "b/Cargo.toml": '[dependencies]\nreqwest = { workspace = true, features = ["json"] }\n',
        "c/Cargo.toml": '[dependencies]\nreqwest = { workspace = true, features = ["rustls-tls-native-roots"] }\n',
    })
    assert _hits(inv) == {("Cargo.toml", 2, "TLS_CLASSICAL"), ("c/Cargo.toml", 2, "TLS_CLASSICAL")}


def test_cargo_tls_reaches_the_cbom(tmp_path):
    from aegis.cbom import build_cbom
    inv = _scan(tmp_path, {"Cargo.toml": '[dependencies]\ntokio-tungstenite = { version = "0.26", features = ["native-tls"] }\n'})
    (tls,) = build_cbom(inv)["components"]
    assert [(o["location"], o["line"]) for o in tls["evidence"]["occurrences"]] == [("Cargo.toml", 2)]


def test_tls_config(tmp_path):
    inv = _scan(tmp_path, {
        "nginx.conf": "server {\n  # ssl_ciphers in a comment\n  ssl_protocols TLSv1.2 TLSv1.3;\n"
                      "  ssl_ecdh_curve X25519:prime256v1;\n  listen 443;\n}\n",
        "k8s/ingress.yaml": "apiVersion: networking.k8s.io/v1\nkind: Ingress\nspec:\n  tls:\n  - hosts: [a]\n",
        "k8s/deploy.yaml": "kind: Deployment\nspec:\n  tls:\n",  # not an Ingress
    })
    assert _hits(inv) == {("nginx.conf", 3, "TLS_CLASSICAL"), ("nginx.conf", 4, "ECDH_X25519"),
                          ("k8s/ingress.yaml", 4, "TLS_CLASSICAL")}


@pytest.fixture(scope="module")
def pems():
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519
    from cryptography.x509.oid import NameOID
    k = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "t")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
            .sign(k, hashes.SHA256()))
    pub = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return {"c.crt": cert.public_bytes(serialization.Encoding.PEM).decode(), "e.pub.pem": pub.decode()}


def test_pem_files_and_embedded(tmp_path, pems):
    inv = _scan(tmp_path, {
        "certs/server.crt": pems["c.crt"], "keys/sign.pub.pem": pems["e.pub.pem"],
        "app/pin.py": "PIN = '''\n" + pems["c.crt"] + "'''\n# -----BEGIN CERTIFICATE----- (comment, ignored)\n",
    })
    assert _hits(inv) == {("certs/server.crt", 1, "X509"), ("keys/sign.pub.pem", 1, "ED25519"),
                          ("app/pin.py", 2, "X509")}
    cert = next(f for f in inv["findings"] if f["file"] == "certs/server.crt")
    assert "EC key" in cert["tnfl_reason"] and cert["confidence"] >= 0.8


def test_non_code_never_planned_and_ids_stable(tmp_path):
    files = {"Cargo.toml": '[dependencies]\ned25519-dalek = "2"\n',
             "src/lib.rs": "use ed25519_dalek::SigningKey;\n"}
    inv = _scan(tmp_path, files)
    items, unplanned = plan(inv)
    nc = [u for u in unplanned if u["file"] == "Cargo.toml"]
    assert nc and nc[0]["reason"].startswith("not code")
    assert all("Cargo.toml" not in w.files for w in items)
    again = _scan(tmp_path, files)
    assert sorted(f["id"] for f in inv["findings"]) == sorted(f["id"] for f in again["findings"])


def test_go_testdata_and_js_spec_files_are_test_code():
    from aegis.findings import is_test_path
    assert is_test_path("pkg/testdata/key.pem") and is_test_path("src/__tests__/a.ts") and is_test_path("a.spec.ts")
    assert not is_test_path("src/attest.ts") and not is_test_path("latest/x.go")
