import pytest

from aegis.findings import is_test_like_path, is_test_path, ranked
from aegis.rules import LANGUAGES
from aegis.scanner import scan_path
from aegis.ts_detect import LANG_OF_EXT

JS = "import crypto from 'node:crypto';\nconst k = crypto.generateKeyPairSync('rsa', {modulusLength: 2048});\n"
CPP = "#include <openssl/rsa.h>\nvoid f() { RSA_generate_key_ex(r, 2048, e, 0); }\n"


@pytest.mark.parametrize("ext,text", [(e, JS) for e in (".tsx", ".jsx", ".mjs", ".cjs", ".mts", ".cts")]
                                   + [(e, CPP) for e in (".cxx", ".hpp", ".hh", ".hxx")])
def test_extension_is_scanned_and_ranked(tmp_path, ext, text):
    (tmp_path / f"a{ext}").write_text(text)
    inv = scan_path(str(tmp_path))
    assert inv["files_scanned"] == 1 and inv["by_algorithm"].get("RSA", 0) >= 1


def test_tables_agree():
    assert all(LANG_OF_EXT[e] == lang for e, lang in LANGUAGES.items() if e != ".rb")


@pytest.mark.parametrize("ext", [".jsx", ".tsx"])
def test_jsx_apostrophe_does_not_hide_code(tmp_path, ext):
    (tmp_path / f"a{ext}").write_text("import crypto from 'node:crypto';\nconst P = () => <p>Don't</p>;\n"
                                      "const k = crypto.generateKeyPairSync('rsa', {modulusLength: 2048});\n")
    assert [f["line"] for f in ranked(scan_path(str(tmp_path))["findings"]) if f["rule"] == "RSA_KEYGEN"] == [3]


def test_call_resolves_through_hpp(tmp_path):
    (tmp_path / "w.hpp").write_text("#include <openssl/rsa.h>\n")
    (tmp_path / "a.cpp").write_text('#include "w.hpp"\nvoid f() { RSA_generate_key_ex(r, 2048, e, 0); }\n')
    assert any(f["file"] == "a.cpp" for f in ranked(scan_path(str(tmp_path))["findings"]))


@pytest.mark.parametrize("path", ["src/a.test.mts", "src/a.spec.cts"])
def test_module_typescript_test_paths(path):
    assert is_test_path(path)


@pytest.mark.parametrize("path", ["src/rsa_test.cxx", "src/a.test-d.mts", "src/a.test-d.cts"])
def test_new_extensions_are_test_like(path):
    assert is_test_like_path(path)


@pytest.mark.parametrize("path", ["src/latest.mts", "src/attest.cxx"])
def test_names_ending_in_test_are_production(path):
    assert not is_test_path(path) and not is_test_like_path(path)
