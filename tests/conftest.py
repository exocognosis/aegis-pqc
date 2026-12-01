import os, sys, tempfile
import pytest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))


@pytest.fixture(scope="session", autouse=True)
def aegis_home():
    """Isolated key store: tests never read or write ~/.aegis."""
    with tempfile.TemporaryDirectory() as d:
        old = os.environ.get("AEGIS_HOME")
        os.environ["AEGIS_HOME"] = d
        os.environ.pop("AEGIS_SIGNER", None)
        from aegis.signing import keygen
        from aegis.reanchor import keygen as anchor_keygen
        bundle_fp = keygen()
        ml_fp, slh_fp = anchor_keygen()
        yield {"bundle": bundle_fp, "anchor_ml": ml_fp, "anchor_slh": slh_fp}
        if old is None: os.environ.pop("AEGIS_HOME", None)
        else: os.environ["AEGIS_HOME"] = old
