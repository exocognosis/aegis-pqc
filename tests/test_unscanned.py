"""Source files Aegis cannot read are counted and reported (aegis/unscanned.py)."""
import os

import pytest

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
