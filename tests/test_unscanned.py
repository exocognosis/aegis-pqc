"""Source files Aegis cannot read are counted and reported (aegis/unscanned.py)."""
import errno
import os
import subprocess
import sys
import time

import pytest

from aegis import unscanned
from aegis.cli import main
from aegis.scanner import scan_path

LINE = ("**Not scanned: 1 file(s) or folder(s)** Aegis could not read or fully examine (.kt 1). No findings there does "
        "not mean no cryptography.")


def test_counts_by_extension(tmp_path):
    for n in ("a.kt", "b.kt", "c.pli", "logo.png", "LICENSE", "Makefile"):
        (tmp_path / n).write_text("x\n")
    (tmp_path / "PAYROLL").write_text("000100 IDENTIFICATION DIVISION.\n")
    (tmp_path / "tool").write_text("#!/usr/bin/env perl\n")
    (tmp_path / "blob").write_bytes(b"\x00\x01#!")
    assert scan_path(str(tmp_path))["files_not_scanned"] == {
        "total": 5, "by_extension": {"(none)": 2, ".kt": 2, ".pli": 1}}


def test_ebcdic_program_is_counted_and_lookalikes_are_not(tmp_path):
    (tmp_path / "PAYROLL").write_bytes("000100 ID DIVISION.".encode("cp037"))
    (tmp_path / "NOTES").write_text("an invalid division of labour\n")
    assert scan_path(str(tmp_path))["files_not_scanned"] == {"total": 1, "by_extension": {"(none)": 1}}


def test_clean_repo_reports_zero(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n")
    assert scan_path(str(tmp_path))["files_not_scanned"] == {"total": 0, "by_extension": {}}


def test_files_that_are_read_are_not_counted_and_keys_are_sorted(tmp_path):
    for n in ("z.zig", "A.KT", "build.gradle.kts", "nginx.conf", "Pipfile"):
        (tmp_path / n).write_text("x\n")
    block = scan_path(str(tmp_path))["files_not_scanned"]
    assert list(block["by_extension"].items()) == [(".kt", 1), (".zig", 1)]


def test_oversized_config_is_counted(tmp_path):
    (tmp_path / "big.yaml").write_text("x: 1\n" * 200_001)
    assert scan_path(str(tmp_path))["files_not_scanned"] == {"total": 1, "by_extension": {".yaml": 1}}


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads everything")
def test_unreadable_file_is_counted(tmp_path):
    p = tmp_path / "a.py"
    p.write_text("x = 1\n")
    p.chmod(0)
    assert scan_path(str(tmp_path))["files_not_scanned"]["by_extension"] == {".py": 1}


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no named pipes")
def test_named_pipe_does_not_block_the_scan(tmp_path):
    os.mkfifo(tmp_path / "pipe")
    assert scan_path(str(tmp_path))["files_not_scanned"]["total"] == 0


def test_cli_and_report_say_so(tmp_path, capsys):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.kt").write_text("x\n")
    main(["scan", str(tmp_path / "src"), "--out", str(tmp_path / "out")])
    assert LINE in (tmp_path / "out" / "REPORT.md").read_text() and LINE in capsys.readouterr().out


def test_report_lists_eight_extensions_largest_first(tmp_path, capsys):
    (tmp_path / "src").mkdir()
    for n in ("a.zig", "b.zig", "c.kt", "d.pl", "e.pm", "f.r", "g.jl", "h.ex", "i.hs", "j.lua"):
        (tmp_path / "src" / n).write_text("x\n")
    main(["scan", str(tmp_path / "src"), "--out", str(tmp_path / "out")])
    assert "(.zig 2, .ex 1, .hs 1, .jl 1, .kt 1, .lua 1, .pl 1, .pm 1 ...)" in capsys.readouterr().out


def test_report_is_silent_when_everything_was_read(tmp_path, capsys):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.py").write_text("x = 1\n")
    main(["scan", str(tmp_path / "src"), "--out", str(tmp_path / "out")])
    assert "Not scanned" not in capsys.readouterr().out


MAINFRAME = {
    "jcl": "//PAYJOB   JOB (ACCT),'RUN'\n",
    "jcl_step": "//STEP1    EXEC PGM=IEBGENER\n",
    "jcl_dd": "//SYSUT1   DD DSN=A.B,DISP=SHR\n",
    "jcl_proc": "//MYPROC   PROC\n",
    "rexx": "/* REXX */\nsay 'hi'\n",
    "rexx_long_comment": "/*\n  Nightly run.  Language: rexx\n*/\n",
    "copybook": "000100 01  PAY-REC.\n000200     05  PAY-ID      PIC X(8).\n",
    "pli": "000100 PAY: PROC OPTIONS(MAIN);\n",
    "pli_parms": "PAY: PROCEDURE (PARMS) OPTIONS (MAIN);\n",
    "asm_csect": "PAYASM   CSECT\n",
    "asm_dsect": "000100         DSECT\n",
}


@pytest.mark.parametrize("kind", sorted(MAINFRAME))
def test_extensionless_mainframe_source_is_counted(tmp_path, kind):
    (tmp_path / "MEMBER").write_text(MAINFRAME[kind])
    assert scan_path(str(tmp_path))["files_not_scanned"] == {"total": 1, "by_extension": {"(none)": 1}}


def test_ebcdic_fixed_records_without_newlines(tmp_path):
    records = ("//* NIGHTLY", "//PAYJOB   JOB (ACCT)")
    (tmp_path / "MEMBER").write_bytes("".join(r.ljust(80) for r in records).encode("cp037"))
    assert scan_path(str(tmp_path))["files_not_scanned"]["total"] == 1


def test_cobol_header_after_long_comment_block(tmp_path):
    (tmp_path / "PAYROLL").write_text(("000100* " + "-" * 64 + "\n") * 60 + "000200 IDENTIFICATION DIVISION.\n")
    assert scan_path(str(tmp_path))["files_not_scanned"]["total"] == 1


def test_sql_cobol_suffixes_are_known(tmp_path):
    for n in ("a.pco", "b.sqb"):
        (tmp_path / n).write_text("x\n")
    assert scan_path(str(tmp_path))["files_not_scanned"]["by_extension"] == {".pco": 1, ".sqb": 1}


def test_extensionless_data_is_still_not_counted(tmp_path):
    data = {
        "LICENSE": "Copyright (c) 2026\n\nTHE SOFTWARE IS PROVIDED \"AS IS\". See the job, the DD and the PROC.\n",
        "Makefile": "all:\n\t$(CC) -o app main.c  # EXEC the build\n",
        "Dockerfile": "FROM alpine\nRUN apk add make\nENTRYPOINT [\"/app\"]\n",
        "SNIPPET": "#include <stdio.h>\n// EXEC prose: run it\n//EXEC the query\nint main() { return 0; }\n",
    }
    for name, text in data.items():
        (tmp_path / name).write_text(text)
    (tmp_path / "app").write_bytes(bytes(range(256)) * 64)
    assert scan_path(str(tmp_path))["files_not_scanned"] == {"total": 0, "by_extension": {}}


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads everything")
def test_unreadable_extensionless_file_is_counted(tmp_path):
    p = tmp_path / "MEMBER"
    p.write_text("x\n")
    p.chmod(0)
    assert scan_path(str(tmp_path))["files_not_scanned"] == {"total": 1, "by_extension": {"(none)": 1}}


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads everything")
@pytest.mark.parametrize("mode,key", [(0, "(folder)"), (0o400, "(none)")])
def test_folder_that_cannot_be_entered_is_counted(tmp_path, mode, key):
    for name in ("locked", "node_modules"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "MEMBER").write_text("x\n")
        (tmp_path / name).chmod(mode)
    try:
        block = scan_path(str(tmp_path))["files_not_scanned"]
    finally:
        for name in ("locked", "node_modules"):
            (tmp_path / name).chmod(0o755)
    assert block == {"total": 1, "by_extension": {key: 1}}


def test_file_that_fails_to_open_for_any_reason_is_counted(tmp_path, monkeypatch):
    def fail(*_args, **_kwargs):
        raise OSError(errno.EIO, "Input/output error")

    (tmp_path / "MEMBER").write_text("x\n")
    monkeypatch.setattr(unscanned, "open", fail, raising=False)
    assert unscanned.looks_like_source(str(tmp_path / "MEMBER")) is True


def test_dangling_and_looping_links_are_not_counted(tmp_path):
    os.symlink(tmp_path / "gone", tmp_path / "DANGLING")
    os.symlink(tmp_path / "LOOP", tmp_path / "LOOP")
    assert unscanned.looks_like_source(str(tmp_path / "DANGLING")) is False
    assert unscanned.looks_like_source(str(tmp_path / "LOOP")) is False


@pytest.mark.parametrize("options", ["REENTRANT,MAIN", "FETCHABLE(X), MAIN", "MAIN, REENTRANT"])
def test_pli_main_anywhere_in_options(tmp_path, options):
    (tmp_path / "MEMBER").write_text(f"PAY: PROC OPTIONS({options});\n")
    assert scan_path(str(tmp_path))["files_not_scanned"]["total"] == 1


ZERO = ("**No source file was read.** No findings here does not mean no cryptography. Folders the line pass never "
        "enters (the Python AST pass still reads .py files in them): .aegis, .git, .venv, __pycache__, build, dist, "
        "node_modules, target, vendor.")


@pytest.mark.parametrize("ext", (".ipynb .pyw .pyx .jsp .ksh .zsh .psm1 .bat .cmd .sql .cshtml .phtml .erb .vbs .fsx "
                                 ".tcl .f95 .for .inl .ipp .c++ .cu .sqc .pc .clist .bms").split() + [".gradle"])
def test_extra_source_extensions_are_counted(tmp_path, ext):
    (tmp_path / f"a{ext}").write_text("x\n")
    assert scan_path(str(tmp_path))["files_not_scanned"] == {"total": 1, "by_extension": {ext: 1}}


@pytest.mark.parametrize("rel", ["a.ipynb", "build/a.py", "notes.txt"])
def test_a_scan_that_read_no_file_says_so(tmp_path, capsys, rel):
    src = tmp_path / "src"
    (src / rel).parent.mkdir(parents=True, exist_ok=True)
    (src / rel).write_text("x = 1\n")
    main(["scan", str(src), "--out", str(tmp_path / "out")])
    assert f"\n\n{ZERO}\n\n" in (tmp_path / "out" / "REPORT.md").read_text() and ZERO in capsys.readouterr().out


def test_warning_is_its_own_paragraph(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.kt").write_text("x\n")
    (tmp_path / "src" / "a.py").write_text("x = 1\n")
    main(["scan", str(tmp_path / "src"), "--out", str(tmp_path / "out")])
    report = (tmp_path / "out" / "REPORT.md").read_text()
    assert f"\n\n{LINE}\n\n" in report and "No source file was read" not in report


def _client_outputs(inv, root):
    from aegis.cbom import build_cbom
    from aegis.dashboard import build_dashboard
    from aegis.sarif import to_sarif
    cbom = build_cbom(inv, "d")
    props = {p["name"]: p["value"] for p in cbom["metadata"]["properties"]}
    return build_dashboard(inv, [], cbom, str(root), "d"), props, to_sarif(inv)["runs"][0]


def test_dashboard_cbom_and_sarif_carry_the_count(tmp_path):
    for n in ("a.kt", "b.kt", "c.zig", "d.py"):
        (tmp_path / n).write_text("x = 1\n")
    page, props, run = _client_outputs(scan_path(str(tmp_path)), tmp_path)
    assert "<b>Not scanned: 3 file(s) or folder(s)</b>" in page and "(.kt 2, .zig 1)" in page
    assert props["aegis:files-not-scanned"] == "3"
    assert props["aegis:files-not-scanned-extensions"] == ".kt=2,.zig=1"
    assert run["properties"]["files_not_scanned"] == {"total": 3, "by_extension": {".kt": 2, ".zig": 1}}


def test_dashboard_says_when_no_file_was_read(tmp_path):
    page, props, _ = _client_outputs(scan_path(str(tmp_path)), tmp_path)
    assert "No source file was read." in page and props["aegis:files-not-scanned"] == "0"
    assert "Not scanned" not in page


def test_outputs_say_nothing_for_an_inventory_without_the_count(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n")
    inv = scan_path(str(tmp_path))
    del inv["files_not_scanned"]
    page, props, run = _client_outputs(inv, tmp_path)
    assert "Not scanned" not in page and not any("not-scanned" in k for k in props)
    assert "properties" not in run


UTF16 = "import hashlib\nhashlib.md5(b'')\n".encode("utf-16")


@pytest.mark.parametrize("name,data", [("a.py", UTF16), ("a.c", b"int x;\x00\n"), ("requirements.txt", UTF16),
                                       ("a.yaml", UTF16.decode("utf-16").encode("utf-16-be")),
                                       ("b.yaml", b"\xfe\xff\x00a")])
def test_file_read_but_not_examined_is_in_both_counts(tmp_path, name, data):
    (tmp_path / name).write_bytes(data)
    inv = scan_path(str(tmp_path))
    assert inv["files_scanned"] == 1
    assert inv["files_not_scanned"]["total"] == 1


@pytest.mark.parametrize("name,expected", [("a.js", 1), ("a.rb", 0)])
def test_large_file_with_a_skipped_long_line_is_counted(tmp_path, name, expected):
    (tmp_path / name).write_text("x" * 2001 + "\n" + "y = 1\n" * 170_000)
    inv = scan_path(str(tmp_path))
    assert (inv["files_scanned"], inv["files_not_scanned"]["total"]) == (1, expected)


@pytest.mark.parametrize("text", ["y = 1\n" * 170_000, "x" * 2001 + "\n"])
def test_large_or_long_lined_alone_is_not_counted(tmp_path, text):
    (tmp_path / "a.js").write_text(text)
    assert scan_path(str(tmp_path))["files_not_scanned"]["total"] == 0


def test_line_endings_are_still_translated(tmp_path):
    (tmp_path / "a.py").write_bytes(b"x = 1\r\ny = 2\rimport hashlib\r\nhashlib.md5(b'')\r\n")
    (tmp_path / "a.yaml").write_bytes(b"a: 1\r\nb: 2\r")
    inv = scan_path(str(tmp_path))
    assert inv["lines_scanned"] == 4 + 3 and {f["line"] for f in inv["findings"]} == {4}


def test_pli_pattern_is_not_quadratic(tmp_path):
    (tmp_path / "MEMBER").write_text("x\n" + "PROC(" * 13_107 + "\ny\n")
    start = time.perf_counter()
    assert unscanned.looks_like_source(str(tmp_path / "MEMBER")) is False
    assert time.perf_counter() - start < 0.5


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no named pipes")
@pytest.mark.parametrize("name", ["a.mjs", "x.yaml", "a.py", "a.kt"])
def test_named_pipe_with_a_known_suffix_is_skipped(tmp_path, name):
    os.mkfifo(tmp_path / name)
    code = ("import sys; from aegis.scanner import scan_path; i = scan_path(sys.argv[1]); "
            "print(i['files_scanned'], i['files_not_scanned']['total'])")
    top = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    run = subprocess.run([sys.executable, "-c", code, str(tmp_path)], cwd=top, capture_output=True, text=True, timeout=30)
    assert run.stdout.split() == ["0", "0"], run.stderr


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads everything")
def test_code_file_in_a_folder_without_search_permission_is_counted(tmp_path):
    (tmp_path / "locked").mkdir()
    (tmp_path / "locked" / "a.js").write_text("x\n")
    (tmp_path / "locked").chmod(0o400)
    try:
        block = scan_path(str(tmp_path))["files_not_scanned"]
    finally:
        (tmp_path / "locked").chmod(0o755)
    assert block == {"total": 1, "by_extension": {".js": 1}}


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no named pipes")
@pytest.mark.parametrize("name", ["a.mjs", "a.py", "x.yaml"])
def test_named_pipe_does_not_block_the_mode_equivalence_check(tmp_path, name):
    os.mkfifo(tmp_path / name)
    top = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    code = "import sys; from aegis import mode_equivalence as me; me.evaluate(sys.argv[1])"
    run = subprocess.run([sys.executable, "-c", code, str(tmp_path)], cwd=top, capture_output=True, text=True, timeout=30)
    assert run.returncode == 0, run.stderr
