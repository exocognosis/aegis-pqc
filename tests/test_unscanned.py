"""Source files Aegis cannot read are counted and reported (aegis/unscanned.py)."""
import errno
import os

import pytest

from aegis import unscanned
from aegis.cli import main
from aegis.scanner import scan_path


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
    line = "**Not scanned: 1 source file(s)** Aegis cannot read (.kt 1). No findings there does not mean no cryptography."
    assert line in (tmp_path / "out" / "REPORT.md").read_text() and line in capsys.readouterr().out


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
