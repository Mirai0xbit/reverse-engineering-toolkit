"""Hex viewer + binary comparison."""

from __future__ import annotations
from pathlib import Path
from typing import List, Tuple


def _format_line(offset: int, chunk: bytes) -> str:
    hex_part = " ".join(f"{b:02x}" for b in chunk)
    hex_part = hex_part.ljust(16 * 3 - 1)
    ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
    return f"{offset:08x}  {hex_part}  |{ascii_part}|"


def hex_view(path: str | Path, offset: int = 0, length: int = 256) -> List[str]:
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(str(path))
    if offset < 0 or length <= 0:
        raise ValueError("offset must be >=0 and length >0")

    with p.open("rb") as fh:
        fh.seek(offset)
        data = fh.read(length)

    lines, base = [], offset
    for i in range(0, len(data), 16):
        lines.append(_format_line(base + i, data[i:i + 16]))
    return lines


def hex_to_ascii(hexstr: str) -> str:
    cleaned = hexstr.strip().replace(" ", "").replace("\n", "")
    if len(cleaned) % 2:
        cleaned = "0" + cleaned
    try:
        raw = bytes.fromhex(cleaned)
    except ValueError as e:
        raise ValueError(f"Invalid hex string: {e}") from e
    return "".join(chr(b) if 32 <= b < 127 else "." for b in raw)


def compare_binaries(a: str | Path, b: str | Path, max_diffs: int = 32) -> List[Tuple[int, int, int]]:
    """Return list of (offset, byteA, byteB) for first N differing bytes."""
    pa, pb = Path(a), Path(b)
    if not pa.is_file() or not pb.is_file():
        raise FileNotFoundError("Both files must exist")

    da = pa.read_bytes()
    db = pb.read_bytes()
    diffs: List[Tuple[int, int, int]] = []
    limit = min(len(da), len(db))
    for i in range(limit):
        if da[i] != db[i]:
            diffs.append((i, da[i], db[i]))
            if len(diffs) >= max_diffs:
                break
    return diffs
