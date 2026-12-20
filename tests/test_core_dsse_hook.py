"""ADR 0001 Phase 4 signing hook: aegis-core emits PAE bytes and assembles the envelope; the signature comes from
outside the Core (here the software-key fallback; in production an HSM through the operator's tooling, not
exercised here)."""
import base64
import json
import os
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORE = os.environ.get("AEGIS_CORE_BIN", os.path.join(ROOT, "core", "target", "release", "aegis-core"))
needs_core = pytest.mark.skipif(not os.access(CORE, os.X_OK) and "AEGIS_CORE_BIN" not in os.environ,
                                reason="aegis-core not built")
PT = "application/vnd.cyclonedx+json"


def core(*args):
    return subprocess.run([CORE, *args], capture_output=True)


@needs_core
def test_core_pae_matches_python_pae_and_round_trips(tmp_path, aegis_home):
    from aegis.dsse import SOFTWARE_KEYID_PREFIX, pae, sign_pae_software, verify_detached
    from aegis.signing import load_keypair
    from aegis.attest import fingerprint
    bom = tmp_path / "bom.json"
    r = core("cbom", os.path.join(ROOT, "core", "tests", "fixtures", "violating"))
    assert r.returncode == 0
    bom.write_bytes(r.stdout)

    r = core("dsse-pae", PT, str(bom))
    assert r.returncode == 0
    assert r.stdout == pae(PT, bom.read_bytes()), "Core and Python PAE agree byte for byte"

    kid, sig = sign_pae_software(r.stdout)
    assert kid.startswith(SOFTWARE_KEYID_PREFIX)
    (tmp_path / "sig").write_bytes(sig)
    r = core("dsse-envelope", PT, str(bom), "--keyid", kid, "--sig", str(tmp_path / "sig"))
    assert r.returncode == 0 and b"not verified by aegis-core" in r.stderr
    env = json.loads(r.stdout)

    pk, _ = load_keypair()
    ok, checks = verify_detached(env, pk, [fingerprint(pk)])
    assert ok and checks["key_label"] == "software-key", checks
    assert not verify_detached(env, pk, ["00" * 32])[0], "unpinned key"

    tampered = dict(env, payload=base64.b64encode(bom.read_bytes().replace(b"CycloneDX", b"CycloneDY")).decode())
    assert not verify_detached(tampered, pk, [fingerprint(pk)])[0]
    retyped = dict(env, payloadType="application/json")
    assert not verify_detached(retyped, pk, [fingerprint(pk)])[0], "the payload type is signed (PAE)"


@needs_core
def test_core_hook_refuses_bad_inputs(tmp_path):
    p = tmp_path / "p"
    p.write_bytes(b"{}")
    (tmp_path / "empty").write_bytes(b"")
    assert core("dsse-pae", "bad type", str(p)).returncode == 2
    assert core("dsse-pae", PT, str(tmp_path / "missing")).returncode == 2
    assert core("dsse-envelope", PT, str(p), "--keyid", "k", "--sig", str(tmp_path / "empty")).returncode == 2
    assert core("dsse-envelope", PT, str(p), "--keyid", "a b", "--sig", str(p)).returncode == 2


def test_software_signer_refuses_non_pae(aegis_home):
    from aegis.dsse import sign_pae_software
    with pytest.raises(ValueError):
        sign_pae_software(b"{}")
