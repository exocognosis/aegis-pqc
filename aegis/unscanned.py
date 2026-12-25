"""Source files the scan passed over, so that "no findings" is not read as "nothing there".

Counted: a source file in a language Aegis cannot read; an extensionless file that looks like source (a script, or
mainframe source: COBOL, copybook, JCL, REXX, PL/I, assembler) or that cannot be opened; a file Aegis would read
but could not (permission error, or over the non-code size limit); and a folder that cannot be listed. Also counted
is a file that was read but not examined: one with a UTF-16 byte order mark or NUL bytes, and one over the parser's
size limit that has a line the pattern pass skips. It is still scanned as before, so it appears in files_scanned and
here. A file with an unknown suffix (a dataset-style name such as PROD.PAY.ACME) and anything that is not a regular
file (a named pipe) is not counted. The inventory holds counts only, never names: it is hashed into the signed
bundle. Folders in SKIP_DIRS are not walked, so their files are not counted."""
from __future__ import annotations

import errno
import os
import re
import stat
from collections import Counter

from .rules import SKIP_DIRS

KNOWN_SOURCE_EXT = frozenset(
    ".kt .kts .scala .swift .php .m .mm .pl .pm .ps1 .vb .fs .dart .lua .r .jl .ex .exs .erl .hs .clj .groovy .sol "
    ".zig .nim .vue .svelte .sh .bash .f .f90 .ada .adb .pas .cbl .cob .cobol .cpy .pli .pl1 .asm .s .hlasm .jcl "
    ".rexx .rex .pco .sqb .ipynb .pyw .pyx .jsp .ksh .zsh .psm1 .bat .cmd .sql .cshtml .phtml .erb .gradle .vbs .fsx "
    ".tcl .f95 .for .inl .ipp .c++ .cu .sqc .pc .clist .bms".split())

_SNIFF_BYTES = 65_536
# Columns 1-6 of a mainframe line may hold a sequence number or tag; the patterns that anchor on a line allow one.
_SEQ = r"(?:[0-9]{6}|[A-Z0-9]{6}(?=[ \t]))?"
_MAINFRAME = [re.compile(p, flags) for p, flags in (
    (r"\bID(?:ENTIFICATION)?\s+DIVISION\b", re.IGNORECASE),  # COBOL program
    # JCL: `//NAME JOB|EXEC|DD|PROC`. The name is required, so a C++ `// EXEC` comment is not one.
    (r"^//[A-Z$#@][A-Z0-9$#@.]{0,17}[ \t]+(?:JOB|EXEC|DD|PROC)(?![^ \t\n])", re.MULTILINE),
    (r"\A\s*/\*(?:(?!\*/).)*?\bREXX\b", re.IGNORECASE | re.DOTALL),  # REXX: named in the first comment
    # Copybook data line: level number, name, PIC and a picture string.
    ("^" + _SEQ + r"[ \t]*(?:0?[1-9]|[1-4][0-9]|66|77|88)[ \t]+[A-Z0-9][A-Z0-9-]*[ \t]+(?:REDEFINES[ \t]+[A-Z0-9-]+"
     r"[ \t]+)?PIC(?:TURE)?[ \t]+(?:IS[ \t]+)?[SXAVZ9$+*(][SXAVZBP0-9()$+*,./-]*(?![^ \t.\n])",
     re.MULTILINE | re.IGNORECASE),
    (r"\bPROC(?:EDURE)?[ \t]*(?:\([^()\n]*\)[ \t]*)?OPTIONS[ \t]*\((?:[^()\n]|\([^()\n]*\))*?\bMAIN\b", re.IGNORECASE),  # PL/I
    ("^" + _SEQ + r"(?:[A-Z$#@_][A-Z0-9$#@_]*)?[ \t]+[CD]SECT(?![^ \t\n])", re.MULTILINE),  # assembler
)]


def _lines(text: str) -> str:
    """The text with `\n` line ends. Fixed-record mainframe data may have none: cut it into 80-column records."""
    rows = text.splitlines()
    if len(rows) == 1:
        rows = [rows[0][i:i + 80].rstrip() for i in range(0, len(rows[0]), 80)]
    return "\n".join(rows)


def looks_like_source(path: str) -> bool:
    """True when the first 65,536 bytes start a script (`#!`) or hold mainframe source, as UTF-8 or EBCDIC cp037,
    and when the file cannot be opened: it was not looked at. False for anything that is not a regular file
    (opening a named pipe would block)."""
    try:
        if not stat.S_ISREG(os.stat(path).st_mode):
            return False
        with open(path, "rb") as fh:
            head = fh.read(_SNIFF_BYTES)
    except OSError as e:
        # A dangling or looping link has no file behind it. Anything else (permission, I/O, timeout) is a file missed.
        return not (isinstance(e, FileNotFoundError) or e.errno == errno.ELOOP)
    if head.startswith(b"#!"):
        return True
    return any(pattern.search(text)
               for text in (_lines(head.decode(enc, errors="replace")) for enc in ("utf-8-sig", "cp037"))
               for pattern in _MAINFRAME)


class Unscanned:
    """Tally of the files a scan passed over."""

    def __init__(self) -> None:
        self._by_ext: Counter[str] = Counter()

    def note(self, filename: str) -> None:
        self._by_ext[os.path.splitext(filename)[1].lower() or "(none)"] += 1

    def note_folder(self, _error: OSError | None = None) -> None:
        """os.walk's onerror: a folder that could not be listed, so nothing in it was looked at."""
        self._by_ext["(folder)"] += 1

    def block(self) -> dict:
        """The inventory's `files_not_scanned` block."""
        return {"total": sum(self._by_ext.values()), "by_extension": dict(sorted(self._by_ext.items()))}


def warnings(inventory: dict) -> list[tuple[str, str]]:
    """What a person must be told about source that was not looked at, as (headline, rest). Nothing is said about
    the count of an inventory written before there was one."""
    out = []
    if inventory.get("files_scanned") == 0:
        out.append(("No source file was read.", "No findings here does not mean no cryptography. Folders the line pass "
                    "never enters (the Python AST pass still reads .py files in them): "
                    + ", ".join(sorted(SKIP_DIRS)) + "."))
    skipped = inventory.get("files_not_scanned")
    if skipped and skipped["total"]:
        top = sorted(skipped["by_extension"].items(), key=lambda kv: (-kv[1], kv[0]))
        shown = ", ".join(f"{ext} {n}" for ext, n in top[:8]) + (" ..." if len(top) > 8 else "")
        out.append((f"Not scanned: {skipped['total']} file(s) or folder(s)",
                    f"Aegis could not read or fully examine ({shown}). No findings there does not mean no cryptography."))
    return out
