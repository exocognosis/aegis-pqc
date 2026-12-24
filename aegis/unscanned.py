"""Source files the scan passed over, so that "no findings" is not read as "nothing there".

Counted: a source file in a language Aegis cannot read, an extensionless file that looks like source (a script or a
COBOL program), and a file Aegis would read but could not (permission error, or over the non-code size limit).
The inventory holds counts per extension only, never names: it is hashed into the signed bundle. Folders in
SKIP_DIRS are not walked, so their files are not counted."""
from __future__ import annotations

import os
import re
from collections import Counter

KNOWN_SOURCE_EXT = frozenset(
    ".kt .kts .scala .swift .php .m .mm .pl .pm .ps1 .vb .fs .dart .lua .r .jl .ex .exs .erl .hs .clj .groovy .sol "
    ".zig .nim .vue .svelte .sh .bash .f .f90 .ada .adb .pas .cbl .cob .cobol .cpy .pli .pl1 .asm .s .hlasm .jcl "
    ".rexx .rex".split())

_COBOL_HEADER = re.compile(r"\bID(?:ENTIFICATION)?\s+DIVISION\b", re.IGNORECASE)


def looks_like_source(path: str) -> bool:
    """True when the first 4096 bytes start a script (`#!`) or hold a COBOL identification division (UTF-8 or
    EBCDIC cp037). False for anything that is not a regular file (opening a named pipe would block) or cannot be
    read: nothing then says it is source."""
    if not os.path.isfile(path):
        return False
    try:
        with open(path, "rb") as fh:
            head = fh.read(4096)
    except OSError:
        return False
    return head.startswith(b"#!") or any(_COBOL_HEADER.search(head.decode(enc, errors="replace"))
                                         for enc in ("utf-8", "cp037"))


class Unscanned:
    """Tally of the files a scan passed over."""

    def __init__(self) -> None:
        self._by_ext: Counter[str] = Counter()

    def note(self, filename: str) -> None:
        self._by_ext[os.path.splitext(filename)[1].lower() or "(none)"] += 1

    def block(self) -> dict:
        """The inventory's `files_not_scanned` block."""
        return {"total": sum(self._by_ext.values()), "by_extension": dict(sorted(self._by_ext.items()))}
