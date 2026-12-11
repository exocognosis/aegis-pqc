"""Roadmap 1.1: the escalation supervisor reruns retry/change HOLDs, bounded, and never touches stop."""
import json
import os

from aegis import escalation, supervisor
from aegis.holds import explain_hold

PY_HOLD = ("HOLD - dependency manifest not resolvable: the project requires Python >=3.13 and the sandbox has "
           "Python 3.12.8")


def _entry(item, verdict, sha="r1"):
    e = explain_hold(verdict)
    return {"kind": "aegis-escalation", "repo": "r", "work_item": item, "verdict": verdict, "hold_kind": e["kind"],
            "explanation": e["explanation"], "action": e["action"], "next_step": e["next_step"],
            "run_record_sha3": sha, "dedupe_key": escalation.dedupe_key("r", item, e["kind"])}


def _write(d, entries):
    os.makedirs(d, exist_ok=True)
    escalation.write(str(d), entries)


class Calls(list):
    def __call__(self, argv):
        self.append(argv)
        return 1


def test_retry_reruns_only_that_item_into_a_fresh_dir(tmp_path):
    out = tmp_path / "out"
    _write(out, [_entry("wi-1", "HOLD - mutation gate: 2 surviving mutant(s)"),
                 _entry("wi-2", "HOLD - out of pilot scope x")])
    calls = Calls()
    recs = supervisor.tick("repo", str(out), ["--provider", "anthropic"], calls)
    assert [r["result"] for r in recs] == ["dispatched", "skipped"]
    (argv,) = calls
    assert argv[:3] == ["repo", "--out", str(out / "supervisor" / "wi-1-1")]
    assert argv[-2:] == ["--only", "wi-1"] and "--provider" in argv
    # same run record again: nothing new
    assert supervisor.tick("repo", str(out), [], calls) == [] and len(calls) == 1


def test_reruns_are_bounded_across_rerun_dirs(tmp_path):
    out = tmp_path / "out"
    v = "HOLD - rollout shape: 1 problem"
    _write(out, [_entry("wi-1", v, "r1")])
    calls = Calls()
    supervisor.tick("repo", str(out), [], calls, max_attempts=2)
    _write(out / "supervisor" / "wi-1-1", [_entry("wi-1", v, "r2")])
    supervisor.tick("repo", str(out), [], calls, max_attempts=2)
    _write(out / "supervisor" / "wi-1-2", [_entry("wi-1", v, "r3")])
    recs = supervisor.tick("repo", str(out), [], calls, max_attempts=2)
    assert len(calls) == 2 and recs[0]["result"] == "exhausted"
    state = json.loads(open(supervisor.state_path(str(out))).read())
    assert state["keys"][_entry("wi-1", v)["dedupe_key"]]["attempts"] == 2


def test_sandbox_change_provisions_then_reruns_with_image(tmp_path, monkeypatch):
    monkeypatch.delenv("AEGIS_SANDBOX_IMAGE", raising=False)
    repo = tmp_path / "repo"; repo.mkdir()
    (repo / "pyproject.toml").write_text('[project]\nname="x"\nrequires-python=">=3.13"\n')
    out = tmp_path / "out"
    _write(out, [_entry("wi-1", PY_HOLD)])
    calls, built = Calls(), []
    recs = supervisor.tick(str(repo), str(out), [], calls,
                           ensure_image=lambda d: (built.append(d.tag) or d.tag, "built"))
    assert built == ["aegis-sandbox-python3.13:local"] and recs[0]["result"] == "dispatched"
    assert calls[0][calls[0].index("--image") + 1] == "aegis-sandbox-python3.13:local"


def test_sandbox_change_respects_pinned_image(tmp_path):
    repo = tmp_path / "repo"; repo.mkdir()
    (repo / "pyproject.toml").write_text('[project]\nname="x"\nrequires-python=">=3.13"\n')
    out = tmp_path / "out"
    _write(out, [_entry("wi-1", PY_HOLD)])
    calls = Calls()
    recs = supervisor.tick(str(repo), str(out), ["--image", "mine"], calls, ensure_image=lambda d: 1 / 0)
    assert calls == [] and recs[0]["result"] == "skipped" and "pinned" in recs[0]["note"]


def test_invalid_output_switches_tool_mode_only_for_agent_loop(tmp_path):
    out = tmp_path / "out"
    _write(out, [_entry("wi-1", "HOLD - invalid_output: bad json")])
    calls = Calls()
    supervisor.tick("repo", str(out), ["--agent-loop", "--tool-mode", "native"], calls)
    assert calls[0][calls[0].index("--tool-mode") + 1] == "json" and calls[0].count("--tool-mode") == 1
    out2 = tmp_path / "out2"
    _write(out2, [_entry("wi-1", "HOLD - invalid_output: bad json")])
    assert supervisor.tick("repo", str(out2), [], calls)[0]["result"] == "skipped"


def test_change_without_recipe_and_stop_are_left_for_a_human(tmp_path):
    out = tmp_path / "out"
    _write(out, [_entry("wi-1", "HOLD - context too large: 9 files"), _entry("wi-2", "HOLD - refusal: no"),
                 _entry("wi-3", "HOLD - awaiting_answer: 01-patch.json")])
    calls = Calls()
    recs = supervisor.tick("repo", str(out), [], calls)
    assert calls == [] and {r["result"] for r in recs} == {"skipped"}


def test_dry_run_dispatches_and_builds_nothing(tmp_path):
    out = tmp_path / "out"
    _write(out, [_entry("wi-1", "HOLD - mutation gate: 1 surviving")])
    calls = Calls()
    recs = supervisor.tick("repo", str(out), [], calls, dry_run=True)
    assert calls == [] and recs[0]["result"] == "dry-run" and not os.path.exists(supervisor.state_path(str(out)))


def test_cli_once_and_usage(tmp_path, capsys, monkeypatch):
    from aegis import cli
    out = tmp_path / "out"
    _write(out, [_entry("wi-1", "HOLD - mutation gate: 1 surviving")])
    assert cli.main(["supervisor", "repo", "--out", str(out), "--once", "--dry-run"]) == 0
    assert "wi-1  gate  retry -> dry-run" in capsys.readouterr().out
    assert cli.main(["supervisor", "repo", "--out", str(out), "--once", "--", "--out", "x"]) == 2


def test_sandbox_change_respects_env_pinned_image(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_SANDBOX_IMAGE", "registry.example/mirror@sha256:" + "0" * 64)
    repo = tmp_path / "repo"; repo.mkdir()
    (repo / "pyproject.toml").write_text('[project]\nname="x"\nrequires-python=">=3.13"\n')
    out = tmp_path / "out"
    _write(out, [_entry("wi-1", PY_HOLD)])
    calls = Calls()
    recs = supervisor.tick(str(repo), str(out), [], calls, ensure_image=lambda d: 1 / 0)
    assert calls == [] and "AEGIS_SANDBOX_IMAGE" in recs[0]["note"]
