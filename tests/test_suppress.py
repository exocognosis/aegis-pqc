"""Suppressions (versioned, with reason and expiry) and baselines (P1 item 7)."""
import datetime
import json
import subprocess
import sys
from pathlib import Path

import pytest

from aegis import suppress as S
from aegis.findings import ranked
from aegis.remediate.workitems import plan
from aegis.scanner import scan_path

SRC = ("from cryptography.hazmat.primitives.asymmetric import rsa\n"
       "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\n\n"
       "def make():\n    return rsa.generate_private_key(65537, 3072), Ed25519PrivateKey.generate()\n")
FUTURE = (datetime.date.today() + datetime.timedelta(days=90)).isoformat()
PAST = (datetime.date.today() - datetime.timedelta(days=1)).isoformat()


def _repo(tmp_path, suppressions=None):
    (tmp_path / "svc").mkdir(parents=True, exist_ok=True)
    (tmp_path / "svc" / "a.py").write_text(SRC)
    if suppressions is not None:
        (tmp_path / ".aegis").mkdir(exist_ok=True)
        (tmp_path / ".aegis" / "suppressions.json").write_text(json.dumps({"version": 1, "suppressions": suppressions}))
    return tmp_path


def _entry(**kw):
    return dict({"reason": "accepted until the HSM migration", "expires": FUTURE, "author": "security@example"}, **kw)


def test_no_file_means_nothing_suppressed(tmp_path):
    inv = scan_path(str(_repo(tmp_path)))
    assert inv["suppressions"] == {"file": None, "sha3": None, "applied": [], "expired": [], "unused": []}
    assert inv["baseline"]["known"] == 0


def test_suppression_by_path_and_rule_leaves_ranking_and_planning_but_stays_inventoried(tmp_path):
    before = scan_path(str(_repo(tmp_path)))
    root = _repo(tmp_path, [_entry(path="svc/*.py", rule="RSA_KEYGEN")])
    inv = scan_path(str(root))
    rsa = [f for f in inv["findings"] if f["rule"] == "RSA_KEYGEN"]
    assert rsa and all(f["suppression"]["match"] == "path+rule" for f in rsa)
    assert inv["finding_count"] == before["finding_count"]                  # never dropped
    assert not any(f["rule"] == "RSA_KEYGEN" for f in ranked(inv["findings"]))
    assert inv["suppressions"]["file"] == ".aegis/suppressions.json" and len(inv["suppressions"]["sha3"]) == 64
    assert inv["suppressions"]["applied"] == sorted(f["id"] for f in rsa)
    items, unplanned = plan(inv)
    assert {u["reason"] for u in unplanned if u["rule"] == "RSA_KEYGEN"} == {"suppressed: accepted until the HSM migration"}
    assert [w.policy.rule for w in items] == ["ED25519"]  # unaffected


def test_suppression_by_id_and_unused_and_expired(tmp_path):
    inv = scan_path(str(_repo(tmp_path)))
    ed = next(f for f in inv["findings"] if f["rule"] == "ED25519" and f["line"] == 5)
    root = _repo(tmp_path, [_entry(id=ed["id"]), _entry(id="F1-" + "0" * 32),
                            _entry(path="svc/*", rule="RSA_KEYGEN", expires=PAST)])
    inv = scan_path(str(root))
    assert inv["suppressions"]["applied"] == [ed["id"]]
    assert [e["id"] for e in inv["suppressions"]["unused"]] == ["F1-" + "0" * 32]
    assert [e["expires"] for e in inv["suppressions"]["expired"]] == [PAST]
    assert not any(f.get("suppression") for f in inv["findings"] if f["rule"] == "RSA_KEYGEN")  # expired: not applied


def test_suppression_file_changes_change_the_signed_inventory_hash(tmp_path):
    """The bundle signs inventory_hash = SHA3-256(canonical inventory); the inventory carries the suppression
    file's hash and the applied ids, so no unsigned edit can hide a finding."""
    import hashlib
    from aegis.attest import canonical_json
    a = scan_path(str(_repo(tmp_path, [_entry(path="svc/*.py", rule="RSA_KEYGEN")])))
    b = scan_path(str(_repo(tmp_path, [_entry(path="svc/*.py", rule="RSA_KEYGEN", reason="other reason")])))
    assert a["suppressions"]["sha3"] != b["suppressions"]["sha3"]
    h = lambda inv: hashlib.sha3_256(canonical_json(inv)).hexdigest()
    assert h(a) != h(b)


@pytest.mark.parametrize("doc,msg", [
    ({"version": 2, "suppressions": []}, "unsupported"),
    ({"version": 1, "suppressions": [], "x": 1}, "keys must be"),
    ({"version": 1, "suppressions": [{"id": "F1-ab", "reason": "r", "author": "a"}]}, "missing ['expires']"),
    ({"version": 1, "suppressions": [{"id": "F1-ab", "reason": "r", "author": "a", "expires": "soon"}]}, "ISO date"),
    ({"version": 1, "suppressions": [{"id": "F1-ab", "path": "*", "rule": "ED25519", "reason": "r", "author": "a",
                                      "expires": "2030-01-01"}]}, "not both"),
    ({"version": 1, "suppressions": [{"path": "*", "rule": "NOPE", "reason": "r", "author": "a",
                                      "expires": "2030-01-01"}]}, "unknown rule"),
    ({"version": 1, "suppressions": [{"id": "F1-ab", "reason": " ", "author": "a", "expires": "2030-01-01"}]},
     "reason must be"),
    ({"version": 1, "suppressions": [{"id": "x", "reason": "r", "author": "a", "expires": "2030-01-01"}]},
     "stable finding id"),
])
def test_suppression_file_fails_closed(doc, msg):
    with pytest.raises(S.SuppressionError, match=msg.replace("[", r"\[").replace("]", r"\]")):
        S.validate(doc)


def test_malformed_suppression_file_stops_the_scan(tmp_path):
    root = _repo(tmp_path)
    (root / ".aegis").mkdir()
    (root / ".aegis" / "suppressions.json").write_text("{not json")
    with pytest.raises(S.SuppressionError):
        scan_path(str(root))


def test_baseline_marks_known_findings_and_reports_resolved(tmp_path):
    root = _repo(tmp_path)
    inv = scan_path(str(root))
    base = tmp_path / "baseline.json"
    doc = S.baseline_document(inv)
    doc["ids"].append("F1-" + "f" * 32)  # a finding that has since been fixed
    base.write_text(json.dumps(doc))
    (root / "svc" / "a.py").write_text(SRC + "\ndef more():\n    return Ed25519PrivateKey.generate()\n")
    inv2 = scan_path(str(root), baseline=str(base))
    new = [f for f in inv2["findings"] if not f.get("baseline")]
    assert [f["line"] for f in new] == [8]
    assert inv2["baseline"]["known"] == inv["finding_count"] and inv2["baseline"]["new"] == 1
    assert inv2["baseline"]["resolved"] == ["F1-" + "f" * 32]
    assert ranked(inv2["findings"]) == [f for f in new if f["confidence"] >= 0.8]
    _, unplanned = plan(inv2)
    assert sum(u["reason"].startswith("in baseline") for u in unplanned) == inv["finding_count"]
    # a whole inventory works as a baseline too
    (tmp_path / "inv.json").write_text(json.dumps(inv))
    assert scan_path(str(root), baseline=str(tmp_path / "inv.json"))["baseline"]["known"] == inv["finding_count"]


def test_cli_write_baseline_then_use_it(tmp_path):
    root = _repo(tmp_path / "repo")
    out, base = tmp_path / "out", tmp_path / "b.json"
    r = subprocess.run([sys.executable, "-m", "aegis", "scan", str(root), "--out", str(out), "--write-baseline", str(base)],
                       capture_output=True, text=True, cwd=Path(__file__).parent.parent)
    assert r.returncode == 0, r.stderr
    assert json.loads(base.read_text())["version"] == 1
    r = subprocess.run([sys.executable, "-m", "aegis", "scan", str(root), "--out", str(out), "--baseline", str(base)],
                       capture_output=True, text=True, cwd=Path(__file__).parent.parent)
    inv = json.loads((out / "inventory.json").read_text())
    assert inv["baseline"]["new"] == 0 and inv["hndl_exposures"] == 0
