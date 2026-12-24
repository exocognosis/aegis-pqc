"""ADR 0001 Phase 4: CBOM / SARIF outputs validated against the schemas vendored in core/schemas (no network).

Every `$ref` resolves from the local registry; a reference that would need a fetch fails the test instead.
Both planes are checked: the Core's golden files (byte-compared to the binary's output by the Rust tests) and the
Python plane's `aegis.cbom` / `aegis.sarif` on the same fixture."""
import hashlib
import json
import os
import re

import pytest
from jsonschema import Draft4Validator, Draft7Validator
from referencing import Registry, Resource
from referencing.exceptions import NoSuchResource

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCHEMAS = os.path.join(ROOT, "core", "schemas")
GOLDEN = os.path.join(ROOT, "core", "tests", "fixtures", "export")


def _load(name):
    with open(os.path.join(SCHEMAS, name)) as f:
        return json.load(f)


def _registry():
    res = {}
    for name in ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"):
        s = _load(name)
        r = Resource.from_contents(s)
        res[s["$id"]] = r
        res[name] = r  # the CycloneDX schema refers to its siblings by relative name

    def offline(uri):
        raise NoSuchResource(ref=uri)  # never fetch
    return Registry(retrieve=offline).with_resources(res.items())


def cdx_errors(doc):
    v = Draft7Validator(_load("bom-1.6.schema.json"), registry=_registry(), format_checker=Draft7Validator.FORMAT_CHECKER)
    return sorted(f"{'/'.join(map(str, e.absolute_path))}: {e.message}" for e in v.iter_errors(doc))


def sarif_errors(doc):
    v = Draft4Validator(_load("sarif-schema-2.1.0.json"))
    return sorted(f"{'/'.join(map(str, e.absolute_path))}: {e.message}" for e in v.iter_errors(doc))


def test_vendored_schemas_are_pinned():
    with open(os.path.join(SCHEMAS, "README.md")) as f:
        readme = f.read()
    for name in sorted(os.listdir(SCHEMAS)):
        if name.endswith(".json"):
            with open(os.path.join(SCHEMAS, name), "rb") as f:
                digest = hashlib.sha256(f.read()).hexdigest()
            assert re.search(rf"`{re.escape(name)}`.*{digest}", readme), f"{name}: sha256 {digest} not pinned in README"


def test_core_cbom_golden_is_valid_cyclonedx_1_6():
    with open(os.path.join(GOLDEN, "violating.cdx.json")) as f:
        doc = json.load(f)
    assert cdx_errors(doc) == []
    assert doc["components"], "fixture has findings"


def test_core_sarif_golden_is_valid_sarif_2_1_0():
    with open(os.path.join(GOLDEN, "violating.sarif.json")) as f:
        doc = json.load(f)
    assert sarif_errors(doc) == []
    assert doc["runs"][0]["results"]


def test_validator_is_not_vacuous():
    assert cdx_errors({"bomFormat": "CycloneDX", "specVersion": "1.6",
                       "components": [{"type": "cryptographic-asset", "name": "x",
                                       "cryptoProperties": {"assetType": "algorithm",
                                                            "algorithmProperties": {"primitive": "key-agreement"}}}]})
    assert sarif_errors({"version": "2.1.0", "runs": [{"tool": {}}]})


def _python_inventory():
    from aegis.scanner import scan_path
    return scan_path(os.path.join(ROOT, "core", "tests", "fixtures", "violating"))


def test_python_sarif_is_valid():
    from aegis.sarif import to_sarif
    assert sarif_errors(to_sarif(_python_inventory())) == []


def test_python_cbom_is_valid():
    from aegis.cbom import build_cbom
    assert cdx_errors(build_cbom(_python_inventory())) == []
    assert build_cbom(_python_inventory())["components"], "fixture has findings"


def test_python_cbom_follows_the_policy_profile():
    from aegis.cbom import build_cbom, properties, summary
    from aegis.scanner import scan_path
    inv = scan_path(os.path.join(ROOT, "core", "tests", "fixtures", "violating"), policy="cnsa-2.0")
    cb = build_cbom(inv)
    assert cdx_errors(cb) == []
    assert {"name": "aegis:policy-profile", "value": "cnsa-2.0"} in cb["metadata"]["properties"]
    stds = {properties(c)["aegis:standard"] for c in cb["components"]}
    assert "ML-KEM-1024 (FIPS 203)" in stds and not any("768" in x or "-65" in x for x in stds)
    assert summary(cb)["assets"] == len(cb["components"]) and "summary" not in cb


def test_cbom_command_writes_a_valid_document(tmp_path, capsys):
    from aegis.cli import main
    out = tmp_path / "cbom.json"
    assert main(["cbom", os.path.join(ROOT, "examples", "vuln-sample"), "--out", str(out), "--name", "demo"]) == 0
    doc = json.loads(out.read_text())
    assert cdx_errors(doc) == [] and doc["metadata"]["component"]["name"] == "demo" and "CycloneDX 1.6" in capsys.readouterr().out
    assert main(["cbom"]) == 2


def test_dependency_track_projection_is_valid_and_loses_no_asset():
    from aegis.cbom import DT_GROUP, build_cbom, for_dependency_track, summary
    cb = build_cbom(_python_inventory())
    dt = for_dependency_track(cb)
    assert cdx_errors(dt) == []
    assert [c["name"] for c in dt["components"]] == [c["name"] for c in cb["components"]]
    # Dependency-Track 4.x fails the whole BOM on a component type it does not know.
    assert {(c["type"], c["group"]) for c in dt["components"]} == {("data", DT_GROUP)}
    n = sum(int(p["value"]) for c in dt["components"] for p in c["properties"] if p["name"] == "aegis:locations")
    assert n == summary(cb)["locations"] and cb["components"][0]["type"] == "cryptographic-asset"
