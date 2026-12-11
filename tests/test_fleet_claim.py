"""aegis/fleet/claim.py: holder lock, claim selection and result recording (fleet claim design)."""
import hashlib
import os
import shutil
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))
from _fleet_helpers import ACTOR, make_env  # noqa: E402
from aegis.fleet import claim as C  # noqa: E402
from aegis.fleet.manifest import Service  # noqa: E402
from aegis.fleet.state import epoch, state_from_ledger  # noqa: E402
from test_remediate import FIX  # noqa: E402

NOW = 1_800_000_000.0
TTL = 3600


def _git_repo(path):
    shutil.copytree(os.path.join(FIX, "token", "before"), path)
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}
    for args in (["init", "-q", "-b", "main"], ["add", "-A"], ["commit", "-qm", "base"]):
        subprocess.run(["git", "-C", str(path), *args], check=True, env=env)
    return str(path)


def _svc(sid, repo):
    return Service(id=sid, repo=repo, path=".", language="Python", roles=frozenset({"verifier"}),
                   signer_ed25519_public_keys=(), max_signature_lifetime_s=0, external_verifiers="none",
                   self_verifies=False, mode_config=None, peer_keys_config=None)


@pytest.fixture
def env(tmp_path, monkeypatch):
    services = {"tok": _svc("tok", _git_repo(tmp_path / "src" / "tok")),
                "tok2": _svc("tok2", _git_repo(tmp_path / "src" / "tok2"))}
    fleet, led = make_env(tmp_path, monkeypatch, services=services)
    return fleet, led, str(tmp_path / "fleet")


def ready(*ids, held=()):
    def pf(src, out_dir):
        rows = [{"id": i, "policy": "ED25519", "directory": ".", "files": ["a.py"], "verdict": "READY"} for i in ids]
        rows += [{"id": i, "policy": "ED25519", "directory": ".", "files": ["b.py"], "verdict": r} for i, r in held]
        return {"items": rows, "ready": list(ids)}
    return pf


def _claim(env, holder, pf=None, now=NOW):
    fleet, led, fdir = env
    return C.claim_next(fleet, led, holder=holder, fleet_dir=fdir, now=now, ttl_s=TTL,
                        preflight=pf or ready("wi-a"), actor=ACTOR)


def _kinds(led):
    return [e["kind"] for e in led.entries()]


def test_claim_next_picks_first_service_and_writes_claim(env, tmp_path):
    h = C.Holder(str(tmp_path / "out1"))
    h.acquire()
    r = _claim(env, h)
    assert r["service"] == "tok" and r["items"][0]["id"] == "wi-a"
    assert os.path.isdir(r["path"]) and r["path"].startswith(os.path.join(env[2], "claims", "tok"))
    [c] = [e["data"] for e in env[1].entries() if e["kind"] == "claim"]
    assert c["holder_id"] == h.holder_id and epoch(c["expires_utc"]) == NOW + TTL
    assert h.claim_id == r["claim_id"]


def test_claim_next_idempotent(env, tmp_path):
    h = C.Holder(str(tmp_path / "out1"))
    h.acquire()
    a, b = _claim(env, h), _claim(env, h)
    assert a["claim_id"] == b["claim_id"] and _kinds(env[1]).count("claim") == 1


def test_second_holder_refused(tmp_path):
    a = C.Holder(str(tmp_path / "out"))
    a.acquire()
    with pytest.raises(C.ClaimError):
        C.Holder(str(tmp_path / "out")).acquire()


def test_race_writes_one_claim_per_service(env, tmp_path):
    h1, h2 = C.Holder(str(tmp_path / "o1")), C.Holder(str(tmp_path / "o2"))
    h1.acquire(), h2.acquire()
    assert _claim(env, h1)["service"] == "tok"
    assert _claim(env, h2)["service"] == "tok2"
    assert _kinds(env[1]).count("claim") == 2


def test_env_preflight_skips_without_entry(env, tmp_path):
    h = C.Holder(str(tmp_path / "o"))
    h.acquire()
    before = len(env[1].entries())
    r = _claim(env, h, pf=ready(held=[("wi-a", "HOLD - sandbox: image python 3.12 does not match")]))
    assert r["claim"] is None and {s["service"] for s in r["skipped"]} == {"tok", "tok2"}
    assert len(env[1].entries()) == before


def test_not_ready_items_listed(env, tmp_path):
    h = C.Holder(str(tmp_path / "o"))
    h.acquire()
    r = _claim(env, h, pf=ready("wi-a", held=[("wi-b", "HOLD - out of scope")]))
    assert [i["id"] for i in r["items"]] == ["wi-a"]
    assert r["not_ready"] == [{"id": "wi-b", "reason": "HOLD - out of scope"}]


@pytest.mark.parametrize("res,want", [
    ({"verdict": "SHIP", "attempt": 1, "attempts_max": 4}, True),
    ({"verdict": "HOLD - mutation gate", "attempt": 1, "attempts_max": 4, "escalation": {"action": "retry"}}, False),
    ({"verdict": "HOLD - refusal", "attempt": 1, "attempts_max": 4, "escalation": {"action": "stop"}}, True),
    ({"verdict": "HOLD - budget", "escalation": {"action": "stop"}}, True),
    ({"verdict": "HOLD - mutation gate", "attempt": 4, "attempts_max": 4, "escalation": {"action": "retry"}}, True),
    ({"verdict": "HOLD - dirty worktree", "attempt": None, "escalation": {"action": "stop"}}, False),
    ({"verdict": "HOLD - sandbox: docker unavailable", "attempt": 0, "attempts_max": 4, "attempt_used": False,
      "escalation": {"action": "stop"}}, False),
])
def test_is_terminal_table(res, want):
    assert C.is_terminal(res) is want


def _result(tmp_path, ws, item, verdict="SHIP"):
    run = tmp_path / ws / "runs" / item
    run.mkdir(parents=True)
    (run / "remediation-run.json").write_text("{}")
    res = {"work_item": item, "verdict": verdict, "attempt": 1, "attempts_max": 4,
           "run_record": os.path.relpath(run / "remediation-run.json", tmp_path / ws)}
    if verdict == "SHIP":
        (run / "att.json").write_text('{"bundle": "%s"}' % item)
        res.update(attestation=os.path.relpath(run / "att.json", tmp_path / ws), signer="f" * 64)
    else:
        res["escalation"] = {"action": "stop"}
    return res


def test_record_ship_copies_bundle_and_ends_claim(env, tmp_path):
    fleet, led, fdir = env
    h = C.Holder(str(tmp_path / "o"))
    h.acquire()
    claim = _claim(env, h)
    out = C.record(led, fleet, claim, _result(tmp_path, "ws", "wi-a"), diff="--- a\n+++ b\n",
                   fleet_dir=fdir, workspace_root=str(tmp_path / "ws"), actor=ACTOR, now=NOW)
    assert out == {"recorded": True, "claim_id": claim["claim_id"], "remaining_items": [], "claim_ended": True}
    bdir = os.path.join(fdir, "bundles", "tok", claim["head"][:12])
    att = open(os.path.join(bdir, "wi-a.json"), "rb").read()
    assert open(os.path.join(bdir, "wi-a.diff")).read() == "--- a\n+++ b\n"
    [ir] = [e["data"] for e in led.entries() if e["kind"] == "item_result"]
    assert ir["bundle_sha3"] == hashlib.sha3_256(att).hexdigest() and ir["verdict"] == "SHIP"
    assert _kinds(led)[-1] == "code_shipped"


def test_record_mixed_writes_hold_and_next_claim_moves_on(env, tmp_path):
    fleet, led, fdir = env
    h = C.Holder(str(tmp_path / "o"))
    h.acquire()
    claim = _claim(env, h, pf=ready("wi-a", "wi-b"))
    first = C.record(led, fleet, claim, _result(tmp_path, "ws", "wi-a"), diff="d", fleet_dir=fdir,
                     workspace_root=str(tmp_path / "ws"), actor=ACTOR, now=NOW)
    assert first["claim_ended"] is False and first["remaining_items"] == ["wi-b"]
    C.record(led, fleet, claim, _result(tmp_path, "ws", "wi-b", "HOLD - refusal"), diff="d", fleet_dir=fdir,
             workspace_root=str(tmp_path / "ws"), actor=ACTOR, now=NOW)
    [hold] = [e["data"] for e in led.entries() if e["kind"] == "hold"]
    assert hold["claim_id"] == claim["claim_id"] and hold["reasons"] == ["wi-b: HOLD - refusal"]
    assert _claim(env, h)["service"] == "tok2"  # the holder's ended claim is dropped, not returned


def test_find_claim_by_path(env, tmp_path):
    fleet, led, fdir = env
    h = C.Holder(str(tmp_path / "o"))
    h.acquire()
    claim = _claim(env, h)
    st = state_from_ledger(led.entries(), fleet)
    assert C.find_claim(st, fleet, claim["path"], fdir, NOW)["claim_id"] == claim["claim_id"]
    assert C.find_claim(st, fleet, str(tmp_path), fdir, NOW) is None
    assert C.find_claim(st, fleet, claim["path"], fdir, NOW + TTL + 1) is None


def test_record_refused_after_expiry(env, tmp_path):
    fleet, led, fdir = env
    h = C.Holder(str(tmp_path / "o"))
    h.acquire()
    claim = _claim(env, h)
    before = len(led.entries())
    out = C.record(led, fleet, claim, _result(tmp_path, "ws", "wi-a"), diff="d", fleet_dir=fdir,
                   workspace_root=str(tmp_path / "ws"), actor=ACTOR, now=NOW + TTL + 1)
    assert out["recorded"] is False and "expired" in out["reason"]
    assert len(led.entries()) == before


def test_bad_repo_is_skipped_not_fatal(env, tmp_path):
    fleet, led, fdir = env
    os.makedirs(os.path.join(fdir, "claims", "tok"))
    open(os.path.join(fdir, "claims", "tok", "junk"), "w").close()  # exists and is not a git checkout
    h = C.Holder(str(tmp_path / "o"))
    h.acquire()
    r = _claim(env, h)
    assert r["service"] == "tok2" and r["skipped"][0]["service"] == "tok"


def test_claim_refolds_before_reset(env, tmp_path):
    fleet, led, fdir = env
    other = {"service": "tok2", "claim_id": "cl-other", "holder_id": "h-other", "head": "0" * 40,
             "items": ["wi-x"], "not_ready": [], "expires_utc": C._iso(NOW + TTL)}
    marker = os.path.join(fdir, "claims", "tok2", "work-in-progress")

    def pf(src, out_dir):
        if src.endswith(os.path.join("claims", "tok")):  # while tok is checked, another holder claims tok2
            os.makedirs(os.path.dirname(marker), exist_ok=True)
            open(marker, "w").close()
            led.append("claim", other, ACTOR)
            return {"items": []}
        return ready("wi-a")(src, out_dir)
    h = C.Holder(str(tmp_path / "o"))
    h.acquire()
    r = _claim(env, h, pf=pf)
    assert r["claim"] is None and os.path.exists(marker)


# ------------------------------------------------------------------ follow-ups to the claim review (minors)
def test_close_repairs_a_crash_and_is_idempotent(env, tmp_path):
    fleet, led, fdir = env
    h = C.Holder(str(tmp_path / "o"))
    h.acquire()
    claim = _claim(env, h)
    # a crash after item_result and before code_shipped: the claim never ended
    led.append("item_result", {"service": "tok", "claim_id": claim["claim_id"], "item": "wi-a", "head": claim["head"],
                               "verdict": "SHIP", "attempt": 1, "run_record_sha3": None, "bundle_sha3": "0" * 64}, ACTOR)
    C.close_if_done(led, fleet, claim["claim_id"], ACTOR)
    C.close_if_done(led, fleet, claim["claim_id"], ACTOR)
    assert _kinds(led).count("code_shipped") == 1


def test_resume_repairs_an_unclosed_claim(env, tmp_path):
    fleet, led, fdir = env
    h = C.Holder(str(tmp_path / "o"))
    h.acquire()
    claim = _claim(env, h)
    led.append("item_result", {"service": "tok", "claim_id": claim["claim_id"], "item": "wi-a", "head": claim["head"],
                               "verdict": "SHIP", "attempt": 1, "run_record_sha3": None, "bundle_sha3": "0" * 64}, ACTOR)
    assert _claim(env, h)["service"] == "tok2"
    assert _kinds(led).count("code_shipped") == 1


def test_claim_refused_when_service_shipped_meanwhile(env, tmp_path):
    fleet, led, fdir = env

    def pf(src, out_dir):
        if src.endswith(os.path.join("claims", "tok")):  # another holder ships tok while it is checked
            led.append("code_shipped", {"service": "tok", "claim_id": "cl-x", "head": "0" * 40, "items": []}, ACTOR)
        return ready("wi-a")(src, out_dir)
    h = C.Holder(str(tmp_path / "o"))
    h.acquire()
    assert _claim(env, h, pf=pf)["service"] == "tok2"
    assert [e["data"]["service"] for e in led.entries() if e["kind"] == "claim"] == ["tok2"]


def test_resumed_view_lists_only_remaining_items(env, tmp_path):
    fleet, led, fdir = env
    h = C.Holder(str(tmp_path / "o"))
    h.acquire()
    claim = _claim(env, h, pf=ready("wi-a", "wi-b"))
    C.record(led, fleet, claim, _result(tmp_path, "ws", "wi-a"), diff="d", fleet_dir=fdir,
             workspace_root=str(tmp_path / "ws"), actor=ACTOR, now=NOW)
    again = _claim(env, h)
    assert again["claim_id"] == claim["claim_id"]
    assert [i["id"] for i in again["items"]] == ["wi-b"] and again["done"] == {"wi-a": "SHIP"}
    assert again["skipped"] == []


def test_status_marks_expired_claims(env, tmp_path):
    from aegis.fleet import planner, report
    fleet, led, fdir = env
    h = C.Holder(str(tmp_path / "o"))
    h.acquire()
    _claim(env, h)
    st = state_from_ledger(led.entries(), fleet)
    live = report.status_doc(fleet, st, planner.plan(fleet, st, NOW), [], now=NOW)
    dead = report.status_doc(fleet, st, planner.plan(fleet, st, NOW), [], now=NOW + TTL + 1)
    assert live["claims"][0]["expired"] is False and dead["claims"][0]["expired"] is True
