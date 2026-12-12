import hashlib
import importlib.util
import json
import struct
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pqcrypto.sign import ml_dsa_65

ROOT = Path(__file__).resolve().parent.parent
HELPER_PATH = ROOT / "aegis" / "data" / "aegis_pqc_rollout.py"


def _load(path=HELPER_PATH):
    spec = importlib.util.spec_from_file_location("aegis_pqc_rollout_under_test", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def r():
    return _load()


@pytest.fixture(scope="module")
def keys():
    ed = Ed25519PrivateKey.generate()
    ml_pub, ml_sec = ml_dsa_65.keygen()
    return ed, ml_pub, ml_sec


PAYLOAD = b"payload to sign"


@pytest.fixture(scope="module")
def ctx(r, keys):
    ed, ml_pub, ml_sec = keys

    def sign_c(p):
        return ed.sign(p)

    def sign_p(p):
        return ml_dsa_65.sign(ml_sec, p)

    def ver_c(sig, p):
        try:
            ed.public_key().verify(sig, p)
            return True
        except (InvalidSignature, ValueError):
            return False

    def ver_p(sig, p):
        try:
            ml_dsa_65.verify(ml_pub, p, sig)  # returns None, raises on failure
            return True
        except Exception:
            return False

    return {
        "sign_c": sign_c, "sign_p": sign_p, "ver_c": ver_c, "ver_p": ver_p,
        "classical": sign_c(PAYLOAD),
        "hybrid": r.sign("sign-hybrid", PAYLOAD, sign_c, sign_p),
    }


def test_mode_default_when_unset(r, monkeypatch):
    monkeypatch.delenv(r.SETTING, raising=False)
    assert r.mode() == "accept-both"


@pytest.mark.parametrize("bad", ["", "accept-both ", "ACCEPT-BOTH", "hybrid", "cutover"])
def test_mode_rejects_bad_values(r, monkeypatch, bad):
    monkeypatch.setenv(r.SETTING, bad)
    with pytest.raises(ValueError):
        r.mode()
    with pytest.raises(ValueError):  # at every call, not just the first
        r.mode()


@pytest.mark.parametrize("m", ["classical", "accept-both", "sign-hybrid", "hybrid-only"])
def test_mode_accepts_each_mode(r, monkeypatch, m):
    monkeypatch.setenv(r.SETTING, m)
    assert r.mode() == m


def test_sign_matrix(r, ctx):
    for m in ("classical", "accept-both"):
        sig = r.sign(m, PAYLOAD, ctx["sign_c"], ctx["sign_p"])
        assert len(sig) == 64 and ctx["ver_c"](sig, PAYLOAD)
    for m in ("sign-hybrid", "hybrid-only"):
        sig = r.sign(m, PAYLOAD, ctx["sign_c"], ctx["sign_p"])
        assert sig.startswith(r.PREFIX)
        assert len(sig) == 14 + 2 + 64 + 3309
        assert struct.unpack(">H", sig[14:16])[0] == 64


def test_sign_bad_mode_raises(r, ctx):
    with pytest.raises(ValueError):
        r.sign("nope", PAYLOAD, ctx["sign_c"], ctx["sign_p"])


EXPECT = {
    "classical": (True, False),
    "accept-both": (True, True),
    "sign-hybrid": (True, True),
    "hybrid-only": (False, True),
}


@pytest.mark.parametrize("m", list(EXPECT))
@pytest.mark.parametrize("which", [0, 1])
def test_verify_matrix(r, ctx, m, which):
    sig = ctx["classical"] if which == 0 else ctx["hybrid"]
    assert r.verify(m, PAYLOAD, sig, ctx["ver_c"], ctx["ver_p"]) is EXPECT[m][which]


@pytest.mark.parametrize("m", list(EXPECT))
def test_verify_wrong_payload_false(r, ctx, m):
    for sig in (ctx["classical"], ctx["hybrid"]):
        assert r.verify(m, b"other", sig, ctx["ver_c"], ctx["ver_p"]) is False


HYBRID_MODES = ["accept-both", "sign-hybrid", "hybrid-only"]


@pytest.mark.parametrize("m", HYBRID_MODES)
def test_hybrid_never_retried_as_classical(r, ctx, m):
    h = ctx["hybrid"]
    ed_sig = h[16:80]
    corrupted = h[:-1] + bytes([h[-1] ^ 1])
    prefix_only = r.PREFIX + ed_sig
    stripped = ed_sig + h[80:]  # hybrid-length blob, PREFIX and length field gone
    for bad in (corrupted, prefix_only, stripped):
        assert r.verify(m, PAYLOAD, bad, ctx["ver_c"], ctx["ver_p"]) is False


@pytest.mark.parametrize("m", list(EXPECT))
def test_classical_never_called_on_prefixed_sig(r, ctx, m):
    calls = []

    def spy(sig, p):
        calls.append(sig)
        return True

    r.verify(m, PAYLOAD, ctx["hybrid"], spy, ctx["ver_p"])
    r.verify(m, PAYLOAD, r.PREFIX + b"\x00\x40" + b"\x00" * 10, spy, ctx["ver_p"])
    if m == "classical":
        assert calls == []
    # hybrid path may call the classical half (64 bytes) but never the whole blob
    assert all(len(c) == 64 for c in calls)


def test_classical_mode_rejects_prefix_without_parsing(r):
    def boom(*a):
        raise AssertionError("must not be called")

    assert r.verify("classical", PAYLOAD, r.PREFIX + b"junk", boom, boom) is False


@pytest.mark.parametrize("m", HYBRID_MODES)
@pytest.mark.parametrize("field", [0, 63, 65, 65535])
def test_length_confused(r, ctx, m, field):
    h = ctx["hybrid"]
    bad = h[:14] + struct.pack(">H", field) + h[16:]
    assert r.verify(m, PAYLOAD, bad, ctx["ver_c"], ctx["ver_p"]) is False


@pytest.mark.parametrize("m", HYBRID_MODES)
@pytest.mark.parametrize("cut", [14, 15, 16, 40, 80])
def test_truncated(r, ctx, m, cut):
    assert r.verify(m, PAYLOAD, ctx["hybrid"][:cut], ctx["ver_c"], ctx["ver_p"]) is False


def test_verify_callable_raise_is_false(r, ctx):
    def boom(sig, p):
        raise RuntimeError("x")

    assert r.verify("classical", PAYLOAD, ctx["classical"], boom, None) is False
    assert r.verify("accept-both", PAYLOAD, ctx["hybrid"], ctx["ver_c"], boom) is False
    assert r.verify("accept-both", PAYLOAD, ctx["hybrid"], boom, ctx["ver_p"]) is False


def test_verify_bad_mode_raises(r, ctx):
    with pytest.raises(ValueError):
        r.verify("", PAYLOAD, ctx["classical"], ctx["ver_c"], ctx["ver_p"])


@pytest.mark.parametrize("m", ["classical", "accept-both"])
def test_missing_pqc_key_lenient(r, ctx, m):
    assert r.verify(m, PAYLOAD, ctx["hybrid"], ctx["ver_c"], None) is False
    assert r.verify(m, PAYLOAD, ctx["classical"], ctx["ver_c"], None) is True


@pytest.mark.parametrize("m", ["sign-hybrid", "hybrid-only"])
@pytest.mark.parametrize("kind", ["classical", "hybrid"])
def test_missing_pqc_key_loud(r, ctx, m, kind):
    with pytest.raises(r.RolloutConfigError):
        r.verify(m, PAYLOAD, ctx[kind], ctx["ver_c"], None)


def test_peer_pqc_key_file(r, tmp_path, monkeypatch):
    ed_pub, ml_pub = b"\x01" * 32, b"\x02" * 10
    f = tmp_path / "peers.json"
    f.write_text(json.dumps({ed_pub.hex(): ml_pub.hex()}))
    monkeypatch.setenv(r.PEER_KEYS_SETTING, str(f))
    assert r.peer_pqc_key(ed_pub) == ml_pub
    assert r.peer_pqc_key(b"\x09" * 32) is None
    # no caching: editing the file takes effect
    f.write_text(json.dumps({}))
    assert r.peer_pqc_key(ed_pub) is None
    monkeypatch.delenv(r.PEER_KEYS_SETTING)
    assert r.peer_pqc_key(ed_pub) is None
    monkeypatch.setenv(r.PEER_KEYS_SETTING, str(tmp_path / "missing.json"))
    assert r.peer_pqc_key(ed_pub) is None
    f.write_text("{not json")
    monkeypatch.setenv(r.PEER_KEYS_SETTING, str(f))
    assert r.peer_pqc_key(ed_pub) is None
    f.write_text("[1, 2]")
    assert r.peer_pqc_key(ed_pub) is None
    f.write_text(json.dumps({ed_pub.hex(): "zz"}))
    assert r.peer_pqc_key(ed_pub) is None


def test_install_and_intact(tmp_path):
    from aegis import rollout_helper as rh

    rel = rh.install(str(tmp_path), "pkg/sub")
    assert rel == "pkg/sub/" + rh.FILENAME
    assert (tmp_path / rel).read_bytes() == rh.source().encode()
    assert rh.intact(str(tmp_path), rel)
    p = tmp_path / rel
    data = bytearray(p.read_bytes())
    data[100] ^= 1
    p.write_bytes(bytes(data))
    assert not rh.intact(str(tmp_path), rel)
    assert not rh.intact(str(tmp_path), "nope/x.py")
    assert rh.SHA3 == hashlib.sha3_256(rh.source().encode()).hexdigest()
    assert rh.source().encode() == HELPER_PATH.read_bytes()


def test_truthy_non_bool_is_invalid(r, ctx):
    assert r.verify("classical", PAYLOAD, ctx["classical"], lambda s, p: 1, None) is False
    assert r.verify("classical", PAYLOAD, ctx["classical"], lambda s, p: "yes", None) is False
    assert r.verify("classical", PAYLOAD, ctx["classical"], lambda s, p: True, None) is True


@pytest.mark.parametrize("m", list(EXPECT))
def test_bytes_like_signature_accepted(r, ctx, m):
    for which, key in enumerate(("classical", "hybrid")):
        for conv in (bytearray, memoryview):
            got = r.verify(m, PAYLOAD, conv(ctx[key]), ctx["ver_c"], ctx["ver_p"])
            assert got is EXPECT[m][which]


@pytest.mark.parametrize("m", list(EXPECT))
@pytest.mark.parametrize("bad", [None, "str", 5, [1, 2]])
def test_non_bytes_signature_false(r, ctx, m, bad):
    assert r.verify(m, PAYLOAD, bad, ctx["ver_c"], ctx["ver_p"]) is False


def test_peer_pqc_key_case_insensitive(r, tmp_path, monkeypatch):
    ed_pub, ml_pub = bytes.fromhex("abcdef" * 5 + "abcd"), b"\x02" * 4
    f = tmp_path / "peers.json"
    f.write_text(json.dumps({ed_pub.hex().upper(): ml_pub.hex().upper()}))
    monkeypatch.setenv(r.PEER_KEYS_SETTING, str(f))
    assert r.peer_pqc_key(ed_pub) == ml_pub


@pytest.mark.parametrize("bad", ["/abs", "../up", "a/../../up", "a/.."])
def test_install_rejects_escape(tmp_path, bad):
    from aegis import rollout_helper as rh

    with pytest.raises(ValueError):
        rh.install(str(tmp_path / "tree"), bad)
    assert not (tmp_path / "up").exists()


def test_install_rejects_symlink_escape(tmp_path):
    from aegis import rollout_helper as rh

    tree = tmp_path / "tree"
    tree.mkdir()
    (tmp_path / "outside").mkdir()
    (tree / "link").symlink_to(tmp_path / "outside")
    with pytest.raises(ValueError):
        rh.install(str(tree), "link")
    assert not list((tmp_path / "outside").iterdir())


# Pinned on purpose: any change to the helper must update this literal and bump HELPER_VERSION consciously
# (deployed copies are identified by version and SHA3 in signed rollout records).
HELPER_SHA3 = "81c4008276c580e962d077a2b967004639457085fc43666795f7893fda9b75d0"


def test_helper_source_and_version_pinned(r):
    from aegis import rollout_helper
    assert hashlib.sha3_256(HELPER_PATH.read_bytes()).hexdigest() == HELPER_SHA3
    assert rollout_helper.SHA3 == HELPER_SHA3
    assert r.HELPER_VERSION == "2"


def _blob(r, classical_part, ml=b"m" * 10):
    return r.PREFIX + struct.pack(">H", len(classical_part)) + classical_part + ml


def _yes(part, payload):
    return True


def test_helper_version_is_2(r):
    assert r.HELPER_VERSION == "2"


def test_classical_len_exact_int(r):
    blob = _blob(r, b"c" * 256)
    assert r.verify("hybrid-only", PAYLOAD, blob, _yes, _yes, classical_len=256) is True
    assert r.verify("hybrid-only", PAYLOAD, blob, _yes, _yes) is False


def test_classical_len_range_p521_bounds(r):
    for n in (8, 139):
        assert r.verify("hybrid-only", PAYLOAD, _blob(r, b"c" * n), _yes, _yes, classical_len=(8, 139)) is True
    for n in (7, 140):
        assert r.verify("hybrid-only", PAYLOAD, _blob(r, b"c" * n), _yes, _yes, classical_len=(8, 139)) is False


@pytest.mark.parametrize("bad", [True, -1, 0, 1.5, "64", (9, 8), (1,), (True, 5), (-1, 5), None])
def test_classical_len_malformed_raises(r, bad):
    with pytest.raises(ValueError):
        r.verify("hybrid-only", PAYLOAD, _blob(r, b"c" * 64), _yes, _yes, classical_len=bad)


def test_peer_key_by_spki_sha256(r, tmp_path, monkeypatch):
    f = tmp_path / "peers.json"
    f.write_text(json.dumps({hashlib.sha256(b"spki-der").hexdigest(): "aa"}))
    monkeypatch.setenv(r.PEER_KEYS_SETTING, str(f))
    assert r.peer_pqc_key(b"spki-der") == b"\xaa"


def test_peer_key_raw_hex_still_wins(r, tmp_path, monkeypatch):
    f = tmp_path / "peers.json"
    f.write_text(json.dumps({hashlib.sha256(b"k").hexdigest(): "bb", b"k".hex(): "aa"}))
    monkeypatch.setenv(r.PEER_KEYS_SETTING, str(f))
    assert r.peer_pqc_key(b"k") == b"\xaa"


def test_sign_is_described_in_scheme_neutral_terms(r):
    """Helper v2 signs Ed25519, RSA and ECDSA: sign() speaks of the classical signature (review M2)."""
    import ast
    import inspect
    doc = inspect.getdoc(r.sign)
    assert "classical" in doc and "Ed25519" not in doc
    names = {n.id for n in ast.walk(ast.parse(inspect.getsource(r.sign))) if isinstance(n, ast.Name)}
    assert "ed_sig" not in names and "classical_sig" in names
