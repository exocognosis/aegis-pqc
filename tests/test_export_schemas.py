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


@pytest.mark.xfail(strict=True, reason="pre-existing: aegis/cbom.py emits a top-level 'summary', primitive = the rule "
                   "category, executionEnvironment 'software' and evidence.locations, none of which CycloneDX 1.6 "
                   "allows (ADR 0001 §12); strict, so a fix turns this into a failure to remove the marker")
def test_python_cbom_is_valid():
    from aegis.cbom import build_cbom
    assert cdx_errors(build_cbom(_python_inventory())) == []
