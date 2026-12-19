"""Extract printable ASCII and Unicode strings from binaries."""

from __future__ import annotations
import re
from pathlib import Path
from typing import List, Optional

PRINTABLE_RE = re.compile(rb"[\x20-\x7e]{4,}")
UNICODE_LE_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")


def extract_strings(path: str | Path, min_len: int = 4,
                    include_unicode: bool = True,
                    limit: Optional[int] = None) -> List[str]:
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(str(path))

    data = p.read_bytes()
    out: List[str] = []

    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, data):
        out.append(m.group().decode("ascii", errors="replace"))
        if limit and len(out) >= limit:
            return out

    if include_unicode:
        for m in UNICODE_LE_RE.finditer(data):
            chunk = m.group().decode("utf-16-le", errors="replace")
            chunk = chunk.strip("\x00")
            if len(chunk) >= min_len:
                out.append(chunk)
            if limit and len(out) >= limit:
                break

    return out
