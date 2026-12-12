"""Classical size assumptions in code are surfaced to the model (not a HOLD)."""
from aegis import size_budget
from aegis.inference.port import PatchRequest


def _tree(tmp_path, files):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return str(tmp_path)


def test_python_go_rust_size_assumptions(tmp_path):
    root = _tree(tmp_path, {
        "svc/tokens.py": "def check(sig):\n    if len(sig) != 64:\n        raise ValueError\n"
                         "    head = struct.unpack('>64s', sig)\n    return key.verify(sig, m)\n",
        "svc/frame.go": "package svc\ntype Frame struct {\n\tSig [64]byte\n}\nvar n = ed25519.SignatureSize\n",
        "svc/lib.rs": "pub struct Token { signature: [u8; 64] }\n",
        "svc/web.py": "def login(resp, tok):\n    resp.set_cookie('session', tok)\n    return signer.sign(tok)\n",
        "svc/ok.py": "digest = hashlib.sha256(b'x').digest()[:32]\nn = len(items) == 64\n",
    })
    sites = size_budget.assumption_sites(root, "svc", "ED25519")
    text = "\n".join(sites)
    assert "svc/tokens.py:2:" in text and "svc/tokens.py:4:" in text
    assert "svc/frame.go:3:" in text and "svc/frame.go:5:" in text
    assert "svc/lib.rs:1:" in text
    assert "svc/web.py:2:" in text and "per-cookie limit" in text
    assert "svc/ok.py" not in text  # no artifact name, no library constant
    assert all(" -- " in s for s in sites)


def test_x25519_public_key_size(tmp_path):
    root = _tree(tmp_path, {"k/x.py": "assert len(peer_public_key) == 32\n"})
    assert size_budget.assumption_sites(root, "k", "ECDH_X25519")
    assert size_budget.assumption_sites(root, "k", "RSA") == []


def test_limit_caps_output(tmp_path):
    root = _tree(tmp_path, {"a.py": "".join(f"assert len(signature_{i}) == 64\n" for i in range(50))})
    assert len(size_budget.assumption_sites(root, "", "ED25519", limit=5)) == 5


def test_prompt_mentions_sites_only_when_present():
    from aegis.inference import port
    base = dict(work_item="wi-1", task="t", policy="p", files=(), allowed_paths=("",), allowed_dependencies=())
    render = port.render_user
    plain, _ = render("propose_patch", PatchRequest(**base))
    withs, _ = render("propose_patch", PatchRequest(**base, size_assumptions=("a.py:1: x  -- y",)))
    assert "size assumptions" not in plain and "size assumptions" in withs and "a.py:1: x  -- y" in withs
