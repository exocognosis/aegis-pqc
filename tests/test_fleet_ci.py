"""Roadmap 1.4: fleet next feeds failing CI on its own code pull requests back into remediation, bounded."""
import time

from _fleet_helpers import ACTOR, make_env
from test_fleet_executor import _code, _git, _origin, _prs, _Ports, _run, _svc, gitenv  # noqa: F401 (fixture)

from aegis.fleet import executor as ex
from aegis.fleet.forge import FakeForge, checks_summary
from aegis.sandbox import SandboxRunner

OPTS = {"sandbox": SandboxRunner(backend="none"), "orchestrator_options": {"allow_unsandboxed": True}}
BR = "aegis/svc/pqc-staged"


class _Recording(_Ports):
    def __init__(self):
        from _qualify_helpers import reference_script
        super().__init__(lambda: reference_script("staged_services"))
        self.ports = []

    def __call__(self, service):
        p = super().__call__(service)
        self.ports.append(p)
        return p


def _ci(fleet, ledger, forge, tmp_path, port, **kw):
    return ex.ci(fleet, ledger, forge, port=port, workdir=str(tmp_path / "work"), actor=ACTOR, **OPTS, **kw)


def _opened(tmp_path, monkeypatch):
    repo = _origin(tmp_path, "svc")
    fleet, ledger = make_env(tmp_path, monkeypatch, {"svc": _svc("svc", repo)})
    forge = FakeForge(str(tmp_path / "forge"))
    (res,) = _run(fleet, ledger, forge, [_code("svc")], tmp_path, _Recording())
    return repo, fleet, ledger, forge, res["pr"], res["head_sha"]


def _never(_sid):
    raise AssertionError("no model port may be built")


def test_checks_summary_folds_buckets():
    assert checks_summary([], "h")["state"] == "none"
    assert checks_summary([{"name": "a", "bucket": "pass"}, {"name": "b", "bucket": "pending"}], "h")["state"] == "pending"
    s = checks_summary([{"name": "a", "bucket": "pass"}, {"name": "b", "bucket": "fail", "link": "L"}], "h")
    assert s == {"state": "failure", "head_sha": "h", "failed": [{"name": "b", "link": "L"}]}


def test_green_or_pending_ci_does_nothing(tmp_path, monkeypatch):
    repo, fleet, ledger, forge, url, head = _opened(tmp_path, monkeypatch)
    forge.set_checks(url, [{"name": "tests", "bucket": "pass"}], head_sha=head)
    before = ledger.entries()
    assert _ci(fleet, ledger, forge, tmp_path, _never, dry_run=False) == [{"service": "svc", "pr": url, "ci": "success"}]
    assert ledger.entries() == before


def test_failing_ci_is_fed_back_and_updates_the_same_pr(tmp_path, monkeypatch):
    repo, fleet, ledger, forge, url, head = _opened(tmp_path, monkeypatch)
    forge.set_checks(url, [{"name": "tests", "bucket": "fail"}], logs={"tests": "E   AssertionError: hybrid sig rejected"},
                     head_sha=head)
    (dry,) = _ci(fleet, ledger, forge, tmp_path, _never)  # dry run by default: no model, nothing recorded
    assert dry["dry_run"] and dry["failed_checks"] == ["tests"] and "would" in dry and dry["estimated_model_calls"] > 0
    ports = _Recording()
    (res,) = _ci(fleet, ledger, forge, tmp_path, ports, dry_run=False)
    assert "error" not in res and "conflict" not in res, res
    first = ports.ports[0].calls[0]["user"]
    assert "failed CI" in first and "hybrid sig rejected" in first
    assert res["pr"] == url and len(_prs(forge)) == 1  # the same pull request, updated
    new_head = _git("rev-parse", BR, cwd=repo).strip()
    last = ledger.entries()[-1]
    assert last["kind"] == "pr_opened" and last["data"]["url"] == url and last["data"]["head_sha"] == new_head
    # the old head's failure is not fed back twice; CI on a head the ledger did not record is never acted on
    (again,) = _ci(fleet, ledger, forge, tmp_path, _never, dry_run=False)
    assert "did not record" in again["skipped"]


def test_ci_fixes_are_bounded_per_pr(tmp_path, monkeypatch):
    repo, fleet, ledger, forge, url, head = _opened(tmp_path, monkeypatch)
    for _ in range(2):
        h = ledger.entries()[-1]["data"]["head_sha"]
        forge.set_checks(url, [{"name": "tests", "bucket": "fail"}], logs={"tests": "boom"}, head_sha=h)
        (r,) = _ci(fleet, ledger, forge, tmp_path, _Recording(), dry_run=False, max_attempts=1)
    assert "exhausted" in r and "1/1" in r["exhausted"]


def test_ci_fixes_count_against_the_model_run_cap(tmp_path, monkeypatch):
    repo, fleet, ledger, forge, url, head = _opened(tmp_path, monkeypatch)
    forge.set_checks(url, [{"name": "tests", "bucket": "fail"}], logs={"tests": "boom"}, head_sha=head)
    (r,) = _ci(fleet, ledger, forge, tmp_path, _never, dry_run=False, max_repos=0)
    assert "max_repos cap (0)" in r["deferred"] and "model_run" not in r
