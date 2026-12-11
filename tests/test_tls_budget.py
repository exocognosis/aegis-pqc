"""TLS 1.3 first-flight byte budget (aegis/tls_budget.py): model accuracy, window arithmetic, planner and CLI."""
import json
import os

import pytest

from aegis import tls_budget as tb
from aegis.cli import main as cli_main
from aegis.planner import plan
from aegis.scanner import scan_path

HERE = os.path.dirname(__file__)
SAMPLE = os.path.join(HERE, "..", "examples", "vuln-sample")
CHAIN = os.path.join(HERE, "fixtures", "tls_budget", "mldsa44-chain.pem")

# Server first flight in bytes, measured on the socket for full TLS 1.3 handshakes with OpenSSL 3.5.10 +
# oqs-provider 0.12.0 (github.com/aMorteza/pqc-tls-bench, results/handshakes.csv): leaf + intermediate sent,
# both with the same algorithm, no SCTs.
MEASURED = {
    ("ECDSA-P256", "X25519"): 1288, ("ECDSA-P256", "X25519MLKEM768"): 2390,
    ("ML-DSA-44", "X25519"): 10819, ("ML-DSA-44", "X25519MLKEM768"): 11921,
    ("ML-DSA-65", "X25519"): 14766, ("ML-DSA-65", "X25519MLKEM768"): 15868,
    ("ML-DSA-87", "X25519"): 20000, ("ML-DSA-87", "X25519MLKEM768"): 21102,
}


@pytest.mark.parametrize("alg,kex", sorted(MEASURED))
def test_model_matches_measured_handshakes(alg, kex):
    est = tb.first_flight(alg, alg, alg, kex, scts=0)
    assert abs(est["first_flight_bytes"] - MEASURED[(alg, kex)]) <= 8, est


def test_window_boundary_and_slow_start():
    assert tb.extra_round_trips(14600) == 0
    assert tb.extra_round_trips(14601) == 1
    assert tb.extra_round_trips(30 * 1460) == 1          # 10 + 20 segments
    assert tb.extra_round_trips(30 * 1460 + 1) == 2
    assert tb.extra_round_trips(14480, mss=1448) == 0
    assert tb.extra_round_trips(14481, mss=1448) == 1


def test_measured_verdicts_ml_dsa_65_over_ml_dsa_44_fits():
    assert not tb.first_flight("ML-DSA-65", "ML-DSA-65", "ML-DSA-65", "X25519", scts=0)["fits"]
    assert tb.first_flight("ML-DSA-44", "ML-DSA-44", "ML-DSA-44", "X25519MLKEM768", scts=0)["fits"]


def test_scts_are_counted_in_the_leaf():
    base = tb.first_flight("ML-DSA-44", "ML-DSA-44", "ML-DSA-44", scts=0)
    two = tb.first_flight("ML-DSA-44", "ML-DSA-44", "ML-DSA-44", scts=2)
    assert two["first_flight_bytes"] - base["first_flight_bytes"] == tb.SCT_LIST_BYTES + 2 * (tb.SCT_BYTES + 72)
    pq_logs = tb.first_flight("ML-DSA-44", "ML-DSA-44", "ML-DSA-44", scts=2, sct_signature="ML-DSA-44")
    assert not pq_logs["fits"]                          # two ML-DSA-44 SCTs push ML-DSA-44 + ML-KEM over


def test_recommended_chain_is_flagged_and_a_fitting_alternative_named():
    adv = tb.advise()
    est = adv["estimate"]
    assert (est["leaf"], est["intermediate"], est["root"]) == tb.RECOMMENDED_CHAIN
    assert not est["fits"] and est["extra_round_trips"] >= 1
    # The SLH-DSA-SHA2-128f root signature (17,088 B) travels inside the intermediate certificate.
    assert est["certificates_sent_bytes"][1] > tb.SIGNATURES["SLH-DSA-SHA2-128f"]["signature"]
    alt = adv["fits_alternative"]["estimate"]
    assert alt["fits"] and (alt["leaf"], alt["intermediate"], alt["root"]) == ("ML-DSA-44", "ML-DSA-44", "ML-DSA-65")


def test_knife_edge_fit_is_tight_and_not_suggested():
    # ML-DSA-44 leaf under an ML-DSA-65 issuing CA fits by about one byte: reported as tight, never as the fix.
    est = tb.first_flight("ML-DSA-44", "ML-DSA-65", "ML-DSA-65")
    assert est["fits"] and est["tight"] and est["headroom_bytes"] < tb.SAFETY_MARGIN
    assert "by only" in tb.describe(est)
    alt = tb.advise()["fits_alternative"]["estimate"]
    assert alt["headroom_bytes"] >= tb.SAFETY_MARGIN


def test_unknown_algorithms_are_rejected():
    with pytest.raises(ValueError):
        tb.first_flight("ML-DSA-99", "ML-DSA-65", "ML-DSA-65")
    with pytest.raises(ValueError):
        tb.first_flight("ML-DSA-65", "ML-DSA-65", "ML-DSA-65", kex="X448")


def test_planner_attaches_budget_to_x509_and_tls_steps_only():
    inv = scan_path(SAMPLE)
    pl = plan(inv)
    rules = {s["algorithm"]: {f["rule"] for f in inv["findings"] if f["algorithm"] == s["algorithm"]}
             for s in pl["steps"]}
    for s in pl["steps"]:
        expected = bool(rules[s["algorithm"]] & set(("X509", "TLS_CLASSICAL")))
        assert ("tls_first_flight" in s) == expected, s["algorithm"]
    tagged = [s for s in pl["steps"] if "tls_first_flight" in s]
    assert tagged and all("initial window" in s["tls_first_flight"]["note"] for s in tagged)


def test_scan_report_shows_tls_budget(tmp_path, capsys):
    assert cli_main(["scan", SAMPLE, "--out", str(tmp_path)]) == 0
    report = (tmp_path / "REPORT.md").read_text()
    assert "  - TLS budget: For TLS servers moving to post-quantum certificates" in report
    plan_json = json.loads((tmp_path / "migration-plan.json").read_text())
    assert any("tls_first_flight" in s for s in plan_json["steps"])


def test_cli_model_exit_codes_and_json(capsys):
    assert cli_main(["tls-budget"]) == 1                                       # recommended chain: over
    assert "Smallest change that fits" in capsys.readouterr().out
    assert cli_main(["tls-budget", "--leaf", "ML-DSA-44", "--intermediate", "ML-DSA-44",
                     "--root", "ML-DSA-65"]) == 0
    capsys.readouterr()
    assert cli_main(["tls-budget", "--leaf", "ML-DSA-44", "--intermediate", "ML-DSA-44",
                     "--root", "ML-DSA-44", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["estimate"]["fits"] and out["estimate"]["source"] == "model"
    assert cli_main(["tls-budget", "--leaf", "nope"]) == 2


def test_cli_real_chain_file(capsys):
    ders = tb.pem_certificates(open(CHAIN, "rb").read())
    assert len(ders) == 2 and tb.leaf_algorithm(ders[0]) == "ML-DSA-44"
    assert cli_main(["tls-budget", "--chain", CHAIN, "--kex", "X25519MLKEM768", "--json"]) == 0
    est = json.loads(capsys.readouterr().out)["estimate"]
    assert est["source"] == "file" and est["leaf"] == "ML-DSA-44"
    assert est["certificates_sent_bytes"] == [len(d) for d in ders]
    assert abs(est["first_flight_bytes"] - MEASURED[("ML-DSA-44", "X25519MLKEM768")]) <= 8


def test_invalid_window_and_counts_are_rejected():
    for kw in ({"mss": 0}, {"initcwnd": 0}, {"mss": -1460}, {"scts": -1}):
        with pytest.raises(ValueError):
            tb.first_flight("ML-DSA-44", "ML-DSA-44", "ML-DSA-44", **kw)


@pytest.mark.parametrize("args", [["--scts", "abc"], ["--initcwnd", "0"], ["--mss", "x"],
                                  ["--chain", "/nonexistent/fullchain.pem"], ["--kex", "X448"]])
def test_cli_bad_input_exits_2_without_traceback(args, capsys):
    assert cli_main(["tls-budget", *args]) == 2
    assert capsys.readouterr().out.startswith("tls-budget: ")


def test_cli_chain_without_certificates(tmp_path, capsys):
    empty = tmp_path / "empty.pem"
    empty.write_text("no certificates here\n")
    assert cli_main(["tls-budget", "--chain", str(empty)]) == 2
