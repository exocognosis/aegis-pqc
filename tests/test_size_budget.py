"""Roadmap 3.3: declared size limits the hybrid artifact cannot fit HOLD for architectural review."""
from aegis import size_budget as sb
from aegis.holds import explain_hold


def _w(tmp_path, rel, text):
    p = tmp_path / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)


def test_sql_and_orm_limits(tmp_path):
    _w(tmp_path, "svc/schema.sql", "CREATE TABLE t (\n  id INT,\n  signature VARCHAR(128),\n  note VARCHAR(10),\n"
                                   "  pubkey VARBINARY(64),\n  sig_ok VARCHAR(8000)\n);\n")
    _w(tmp_path, "svc/models.py", "class T(Base):\n    sig = Column(String(255))\n"
                                  "    public_key: Mapped[bytes] = mapped_column(LargeBinary(32))\n"
                                  "    name = models.CharField(max_length=20)\n"
                                  "    token = models.CharField(max_length=512)\n")
    found = {(v.path, v.name, v.artifact, v.unit) for v in sb.check(str(tmp_path), "svc", "ED25519")}
    assert found == {("svc/schema.sql", "signature", "signature", "chars"),
                     ("svc/schema.sql", "pubkey", "public_key", "bytes"),
                     ("svc/models.py", "sig", "signature", "chars"),
                     ("svc/models.py", "public_key", "public_key", "bytes"),
                     ("svc/models.py", "token", "signature", "chars")}


def test_header_and_datagram(tmp_path):
    _w(tmp_path, "a/net.py", "import socket\nMAX_HEADER_SIZE = 4096\n"
                             "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\ns.sendto(sign(msg), addr)\n")
    kinds = {v.artifact for v in sb.check(str(tmp_path), "a", "ED25519")}
    assert kinds == {"header", "datagram"}
    assert sb.check(str(tmp_path), "a", "ECDH_X25519") == []  # 1,216-byte key: fits 4096 and an MTU


def test_only_the_item_directory_and_known_rules(tmp_path):
    _w(tmp_path, "other/schema.sql", "signature VARCHAR(64)\n")
    assert sb.check(str(tmp_path), "svc", "ED25519") == []
    assert sb.check(str(tmp_path), "", "RSA") == []


def test_hold_reason_classifies_as_architecture_stop(tmp_path):
    _w(tmp_path, "schema.sql", "signature VARCHAR(128)\n")
    v = "HOLD - " + sb.hold_reason(sb.check(str(tmp_path), "", "ED25519"))
    e = explain_hold(v)
    assert e["kind"] == "architecture" and e["action"] == "stop"
    assert "schema.sql:1 signature holds 128 chars, the hybrid signature needs 4500" in v
