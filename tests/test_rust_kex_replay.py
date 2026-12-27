"""Zero-spend replay of the Rust secp256k1 key exchange policy on a four-crate workspace (tests/fixtures/rust_kex):
custody computes the exchange, wire holds the messages and their pinned digests, service runs both ends, client exports
an exchange whose other side is outside the repository. Builds with the host's cargo, like the other Rust replays."""
import json
import re
import shutil
from pathlib import Path

import pytest

from aegis.inference.adapters import RecordedPort
from aegis.remediate import workitems
from aegis.remediate.orchestrator import Budgets, Orchestrator
from aegis.sandbox import SandboxLimits, SandboxRunner
from aegis.scanner import scan_path
from test_remediate import make_diff

FIX = Path(__file__).parent / "fixtures" / "rust_kex"
KEX = "ECDH-SECP256K1 -> HYBRID-SECP256K1-MLKEM768 (Rust)"
needs_cargo = pytest.mark.skipif(shutil.which("cargo") is None, reason="cargo toolchain not installed")


def _items(repo):
    return {w.directory: w for w in workitems.plan(scan_path(str(repo)))[0]}


def _after(tmp_path, edit=None):
    out = tmp_path / "after"
    shutil.copytree(FIX / "before", out)
    shutil.copytree(FIX / "after", out, dirs_exist_ok=True)
    if edit:
        rel, old, new = edit
        text = (out / rel).read_text()
        assert old in text
        (out / rel).write_text(text.replace(old, new))
    return out


def _run(tmp_path, edit=None, drop_test=None, **options):
    before = FIX / "before"
    w = _items(before)["custody/src"]
    diff, touches = make_diff(str(before), str(_after(tmp_path, edit)))
    patch = {"work_item": w.id, "diff": diff, "touches": touches, "new_dependencies": [],
             "key_material_changes": [{"kind": "new-keypair", "algorithm": "ML-KEM-768", "persisted_via": "ephemeral"}],
             "api_preserved": True, "rationale": "hybrid"}
    root = FIX / "reference_tests"
    tests = {"work_item": w.id, "covers": {"equivalence": True, "tamper_rejection": True, "classical_rejection": True},
             "rationale": "covers both sides",
             "files": [{"path": str(p.relative_to(root)), "content": p.read_text()} for p in sorted(root.rglob("*.rs"))
                       if p.name != drop_test]}
    pr = {"title": "Hybrid key exchange", "summary": "s", "risk_notes": ["Both sides must be upgraded together."],
          "touched_files": touches, "new_dependencies": []}
    port = RecordedPort([json.dumps(x) for x in (patch, tests, pr)])
    o = Orchestrator(port, SandboxRunner(backend="none", limits=SandboxLimits(timeout_s=600)),
                     Budgets(patch_attempts=1, test_attempts=1), allow_unsandboxed=True, **options)
    record = o.run(str(before), str(tmp_path / "out"))
    return {i["directory"]: i for i in record["items"]}, tmp_path / "out"


def test_the_exchange_is_one_item_and_the_exported_helper_another():
    items = _items(FIX / "before")
    assert {d: w.policy.id for d, w in items.items()} == {"custody/src": KEX, "client/src": KEX}


@needs_cargo
def test_a_complete_patch_across_three_crates_ships(tmp_path, aegis_home):
    items, out = _run(tmp_path)
    it = items["custody/src"]
    assert it["verdict"].startswith("SHIP"), (it["verdict"], it["transitions"][-3:])
    assert it["survivors"] == [] and any(t["state"] == "ATTESTED" for t in it["transitions"])
    assert "external_peer" in items["client/src"]["verdict"] and items["client/src"]["state"] == "HOLD"


@needs_cargo
@pytest.mark.parametrize("edit,why", [
    (("wire/src/lib.rs", "    h.update(ml_kem_pk);\n", ""), "hybrid_hello_binding"),
    (("service/src/lib.rs", "&hello.ml_kem_pk);", "&[]);"), r"passes `&\[\]` to `hybrid_hello_binding`"),
    (("custody/src/lib.rs", "    h.update(ml_kem_ss);\n", ""), "derived from both|ml_kem_ss"),
    (("custody/src/lib.rs", "assert_eq!(opened, None);", "assert!(opened.is_none() || true);"), "another_binding_is_refused"),
])
def test_an_unsafe_patch_never_ships(tmp_path, edit, why):
    it = _run(tmp_path, edit)[0]["custody/src"]
    assert it["verdict"].startswith("HOLD"), it["verdict"]
    assert re.search(why, " ".join(t.get("note", "") for t in it["transitions"]))


@needs_cargo
def test_tests_that_ignore_the_binding_do_not_pass_the_mutation_gate(tmp_path):
    it = _run(tmp_path, drop_test="hybrid_binding.rs")[0]["custody/src"]
    assert it["verdict"].startswith("HOLD - mutation"), it["verdict"]
    assert {"ml_kem_pk", "ml_kem_ct"} <= set(re.findall(r"drop `(\w+)` from `h.update", json.dumps(it["survivors"])))


@needs_cargo
def test_a_crate_the_patch_changes_cannot_be_left_out_of_the_tests(tmp_path):
    it = _run(tmp_path, test_exclude=["service"])[0]["custody/src"]
    assert it["verdict"].startswith("HOLD") and "--test-exclude names service, which the patch changes" in it["verdict"]


@needs_cargo
def test_a_skipped_test_in_a_crate_the_patch_changes_is_named_in_the_record(tmp_path):
    it = _run(tmp_path, test_skip=["the_root_key_arrives"])[0]["custody/src"]
    assert it["verdict"].startswith("SHIP"), it["verdict"]
    notes = [t["note"] for t in it["transitions"] if t["state"] == "CHANGED_CRATE_TESTS_SKIPPED"]
    assert notes == ["left out by --test-skip in crates the patch changes: the_root_key_arrives"]
