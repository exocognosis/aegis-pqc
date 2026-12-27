"""The TLS step of `aegis remediate` and `aegis preflight`, and optional cargo features (no Docker, no network)."""
import json
import tomllib
from pathlib import Path

import pytest

from aegis import cli, runrecord
from aegis.remediate import tls_run, tls_rust, tls_step
from aegis.remediate.orchestrator import Orchestrator
from aegis.sandbox import SandboxRunner
from test_tls_hybrid import CLASSICAL, CLIENT, HYBRID, PREFER, PREFER_LIB, WS_DEPS, WS_DRIVER, Cargo, _feature_groups, _repo

OPTIONAL = WS_DEPS.replace('["native-tls"] }', '["native-tls"], optional = true }') + """
[features]
default = []
ws = [
    "dep:tokio-tungstenite",
    "tokio/macros",
]
rtds = ["dep:tokio-tungstenite"]
"""
GATED = CLIENT.replace("pub async fn open", '#[cfg(any(feature = "ws", feature = "rtds"))]\npub async fn open')


def _step(cargo, **kw):
    return tls_step.TlsStep(lambda repo, project: (cargo, None), log=lambda s: None, **kw)


def _orch(step, **kw):
    return Orchestrator(None, SandboxRunner(backend="none"), allow_unsandboxed=True, tls=step, **kw)


def _ws(tree):
    return HYBRID if (tree / "src/hybrid_tls.rs").exists() and "mod hybrid_tls" in (tree / "src/lib.rs").read_text() \
        and "hybrid_tls::connect_async" in (tree / "src/lib.rs").read_text() \
        and (tree / "src/hybrid_tls.rs").read_text() == tls_rust.tpl.HELPER else CLASSICAL


# ------------------------------------------------------------------ finding the crates

def test_plan_lists_each_rust_tls_crate_and_what_it_still_needs(tmp_path):
    repo = _repo(tmp_path / "r")
    (row,) = _step(None).plan(repo)
    assert (row["package"], row["project"], row["pattern"]) == ("ws", "", tls_rust.WEBSOCKET)
    assert "a driver is needed" in row["verdict"] and "--tls-driver ws=FILE" in row["verdict"]
    (row,) = _step(None, drivers={"ws": WS_DRIVER}).plan(repo)
    assert row["verdict"] == "READY"


def test_plan_is_empty_without_rust_tls(tmp_path):
    assert _step(None).plan(_repo(tmp_path / "r", deps="", lib="")) == []
    (tmp_path / "py").mkdir()
    assert _step(None).plan(str(tmp_path / "py")) == []


def test_plan_reports_a_workspace_it_cannot_read_and_a_missing_lockfile(tmp_path):
    repo = Path(_repo(tmp_path / "a"))
    (repo / "Cargo.lock").unlink()
    (row,) = _step(None).plan(str(repo))
    assert "Cargo.lock" in row["verdict"] and row["verdict"].startswith("HOLD - ")
    bad = Path(_repo(tmp_path / "b"))
    (bad / "Cargo.toml").write_text("[package\n")
    (row,) = _step(None).plan(str(bad))
    assert row["verdict"].startswith("HOLD - ") and "Cargo.toml" in row["verdict"]


def test_an_option_for_an_unknown_crate_is_reported(tmp_path):
    from aegis.holds import explain_hold
    rows = _step(None, drivers={"typo": WS_DRIVER}).plan(_repo(tmp_path / "r"))
    row = next(x for x in rows if x["package"] == "typo")
    assert "no Rust package typo" in row["verdict"] and explain_hold(row["verdict"])["kind"] == "precondition"


def test_members_sharing_one_workspace_entry_are_run_once(tmp_path):
    root = tmp_path / "r"
    root.mkdir()
    (root / "Cargo.toml").write_text('[workspace]\nmembers = ["a", "b"]\n[workspace.dependencies]\n'
                                     'rustls = { version = "0.23", features = ["std"] }\n')
    (root / "Cargo.lock").write_text("version = 4\n")
    for n, lib in (("a", "use rustls::ClientConfig;\n"), ("b", PREFER_LIB)):
        (root / n / "src").mkdir(parents=True)
        (root / n / "Cargo.toml").write_text(f'[package]\nname = "{n}"\nversion = "0.1.0"\nedition = "2021"\n'
                                             '[dependencies]\nrustls = { workspace = true }\n')
        (root / n / "src/lib.rs").write_text(lib)
    rows = _step(None).plan(str(root))
    assert [(r["package"], r["verdict"]) for r in rows] == [("b", "READY")]  # the one Aegis can drive itself
    assert rows[0]["also_covers"] == ["a"]


def test_a_feature_that_is_off_is_named_before_any_build(tmp_path):
    repo = _repo(tmp_path / "r", deps=OPTIONAL, lib=GATED)
    (row,) = _step(None, drivers={"ws": WS_DRIVER}).plan(repo)
    assert "rtds, ws" in row["verdict"] and "--tls-features ws=" in row["verdict"]
    (row,) = _step(None, drivers={"ws": WS_DRIVER}, features={"ws": ("ws",)}).plan(repo)
    assert row["verdict"] == "READY" and row["features"] == ["ws"]
    (row,) = _step(None, drivers={"ws": WS_DRIVER}, features={"ws": ("nope",)}).plan(repo)
    assert "no feature nope" in row["verdict"]


# ------------------------------------------------------------------ one run record

def test_the_run_record_carries_and_signs_the_tls_result(tmp_path, aegis_home):
    repo = _repo(tmp_path / "r", deps=PREFER, lib=PREFER_LIB)
    out = tmp_path / "out"
    rec = _orch(_step(Cargo(_feature_groups))).run(repo, str(out), held={})
    (row,) = rec["tls"]
    assert row["verdict"] == "SHIP" and row["key_share"] == {"original": CLASSICAL, "patched": HYBRID}
    sub = json.loads((out / row["record"]).read_text())
    assert runrecord.record_sha3(sub) == row["record_sha3"] and (out / row["patch"]).is_file()
    fp = [runrecord.verify(json.loads((out / "remediation-run.json").read_text()), [t])[0]
          for t in [_fingerprint()]]
    assert fp == [True]
    tampered = json.loads((out / "remediation-run.json").read_text())
    tampered["tls"][0]["verdict"] = "HOLD - x"
    assert not runrecord.verify(tampered, [_fingerprint()])[0]


def _fingerprint():
    from aegis import keystore
    return keystore.fp(keystore.unb64(keystore.load("aegis.key.json")["public_key"]))


def test_no_tls_key_without_a_step_or_a_crate(tmp_path, aegis_home):
    repo = _repo(tmp_path / "r", deps="", lib="")
    assert "tls" not in _orch(None).run(repo, str(tmp_path / "a"), held={})
    assert "tls" not in _orch(_step(None)).run(repo, str(tmp_path / "b"), held={})


def test_held_items_keep_their_preflight_reason_and_skip_the_baseline(tmp_path, aegis_home, monkeypatch):
    o = _orch(None)
    monkeypatch.setattr(o, "_run_tests", lambda *a: pytest.fail("no test run is needed"))
    import test_hold_loop_preflight as hp
    ids = [i["id"] for i in _orch(None).preflight(hp.lo.BEFORE, str(tmp_path / "p"))["items"]]
    rec = o.run(hp.lo.BEFORE, str(tmp_path / "out"), held={i: "HOLD - the tests fail" for i in ids})
    assert ids and [i["verdict"] for i in rec["items"]] == ["HOLD - the tests fail"] * len(ids)


@pytest.mark.parametrize("kw, msg", [({"policy": "cnsa-2.0"}, "cnsa-2.0"), ({}, "exploded")])
def test_a_step_that_cannot_run_is_a_hold_and_the_record_is_still_written(tmp_path, aegis_home, monkeypatch, kw, msg):
    monkeypatch.setattr(tls_run.TlsRun, "run", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("exploded")))
    repo = _repo(tmp_path / "r", deps=PREFER, lib=PREFER_LIB)
    row = _step(Cargo(_feature_groups), **kw).run(repo, str(tmp_path / "out"))[0]
    assert row["verdict"].startswith("HOLD - ") and msg in row["verdict"]


def test_missing_image_is_a_hold_with_the_build_command(tmp_path):
    step = tls_step.TlsStep(lambda repo, project: (None, "sandbox image x is not built. Build it with: y"), log=lambda s: None)
    row = step.run(_repo(tmp_path / "r", deps=PREFER, lib=PREFER_LIB), str(tmp_path / "out"))[0]
    assert row["verdict"] == "HOLD - sandbox image x is not built. Build it with: y"


def test_preflight_lists_the_tls_crates(tmp_path, aegis_home):
    rep = _orch(_step(None)).preflight(_repo(tmp_path / "r", deps=PREFER, lib=PREFER_LIB), str(tmp_path / "p"))
    assert [r["verdict"] for r in rep["tls"]] == ["READY"]


# ------------------------------------------------------------------ the command line

def test_remediate_runs_tls_when_no_signature_item_is_ready(tmp_path, aegis_home, monkeypatch, capsys):
    monkeypatch.setattr(cli, "_make_port", lambda a: None)
    monkeypatch.setattr(tls_step, "docker_runner", lambda sandbox: lambda repo, project: (Cargo(_feature_groups), None))
    repo = _repo(tmp_path / "r", deps=PREFER, lib=PREFER_LIB)
    argv = ["remediate", repo, "--sandbox", "none", "--allow-unsandboxed"]
    assert cli.main([*argv, "--out", str(tmp_path / "o")]) == 0
    text = capsys.readouterr().out
    assert "no model was called" in text and "TLS  ws" in text and "SHIP" in text
    assert cli.main([*argv, "--no-tls", "--out", str(tmp_path / "n")]) == 1
    assert not (tmp_path / "n/remediation-run.json").exists()


def test_a_missing_model_sdk_does_not_stop_a_tls_only_run(tmp_path, aegis_home, monkeypatch):
    def no_sdk(a):
        raise cli._MissingSDK("needs the Anthropic SDK")
    monkeypatch.setattr(cli, "_make_port", no_sdk)
    monkeypatch.setattr(tls_step, "docker_runner", lambda sandbox: lambda repo, project: (Cargo(_feature_groups), None))
    repo = _repo(tmp_path / "r", deps=PREFER, lib=PREFER_LIB)
    argv = ["remediate", repo, "--sandbox", "none", "--allow-unsandboxed", "--out", str(tmp_path / "o")]
    assert cli.main(argv) == 0
    with pytest.raises(SystemExit, match="Anthropic SDK"):
        cli.main([*argv, "--no-tls"])


@pytest.mark.parametrize("flag, value", [("--tls-driver", "ws"), ("--tls-driver", "ws=/no/such/file"), ("--tls-features", "ws"),
                                         ("--tls-test-skip", "ws"), ("--tls-test-skip", "ws=--ignored")])
def test_bad_tls_options_are_usage_errors(tmp_path, flag, value, monkeypatch):
    monkeypatch.setattr(cli, "_make_port", lambda a: None)
    with pytest.raises(SystemExit) as e:
        cli.main(["remediate", str(tmp_path), "--out", str(tmp_path / "o"), flag, value])
    assert e.value.code == 2


# ------------------------------------------------------------------ optional features

def test_an_optional_websocket_stays_optional(tmp_path):
    repo = _repo(tmp_path / "r", deps=OPTIONAL, lib=GATED)
    edit = tls_rust.websocket(repo, tls_rust.find_crate(repo, "", "ws"), "0.24.0")
    doc = tomllib.loads(edit.files["Cargo.toml"])
    assert all(doc["dependencies"][d]["optional"] is True for d in ("tokio-tungstenite", "rustls", "rustls-native-certs"))
    for f in ("ws", "rtds"):
        assert {"dep:rustls", "dep:rustls-native-certs", "dep:tokio-tungstenite"} <= set(doc["features"][f])
    assert doc["features"]["default"] == [] and "tokio/macros" in doc["features"]["ws"]
    assert '#[cfg(any(feature = "rtds", feature = "ws"))]\nmod hybrid_tls;' in edit.files["src/lib.rs"]


def test_features_reach_every_cargo_command_and_the_signed_bundle(tmp_path, aegis_home):
    repo = _repo(tmp_path / "r", deps=OPTIONAL, lib=GATED)
    cargo = Cargo(_ws)
    it = tls_run.TlsRun(cargo).run(repo, str(tmp_path / "out"), "ws", driver=WS_DRIVER, features=("ws",))["items"][0]
    tests = [c for c, _ in cargo.calls if c[0] == "cargo" and "--no-default-features" not in c]
    assert tests and all(c[c.index("--features") + 1] == "ws" for c in tests)
    assert all("--features" not in c for c, _ in cargo.calls if "--no-default-features" in c)
    assert it["verdict"] == "SHIP" and it["bundle"]["mutation_gate"]["handshake"]["cargo_features"] == ["ws"]


def test_skipped_tests_leave_only_the_crates_own_runs_and_are_signed(tmp_path, aegis_home):
    cargo = Cargo(_feature_groups)
    step = _step(cargo, skip_tests={"ws": ("needs_tpm", "a::live")})
    row = step.run(_repo(tmp_path / "r", deps=PREFER, lib=PREFER_LIB), str(tmp_path / "out"))[0]
    assert row["verdict"] == "SHIP" and row["tests_skipped"] == ["a::live", "needs_tpm"]
    skip = ["--", "--skip", "a::live", "--skip", "needs_tpm", "--exact"]
    skipped = [c for c, _ in cargo.calls if "--skip" in c]
    assert len(skipped) == 2 and all(c[-6:] == skip and "--test" not in c for c in skipped)
    assert any("--test" in c for c, _ in cargo.calls)  # the TLS connection test always runs
    rec = json.loads((tmp_path / "out" / row["record"]).read_text())
    assert rec["items"][0]["bundle"]["mutation_gate"]["handshake"]["tests_skipped"] == ["a::live", "needs_tpm"]


def test_without_features_the_record_is_unchanged(tmp_path, aegis_home):
    cargo = Cargo(_feature_groups)
    it = tls_run.TlsRun(cargo).run(_repo(tmp_path / "r", deps=PREFER, lib=PREFER_LIB), str(tmp_path / "out"), "ws")["items"][0]
    assert "cargo_features" not in it["gate"]["handshake"] and not any("--features" in c for c, _ in cargo.calls)
