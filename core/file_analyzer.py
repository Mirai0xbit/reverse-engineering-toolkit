"""Generic file inspection: type, metadata, magic bytes, permissions."""

from __future__ import annotations
import os
import stat
import datetime as dt
import mimetypes
from pathlib import Path
from dataclasses import dataclass, asdict, field
from typing import Dict, Any

from core.hash_calculator import calculate_hashes

# Minimal magic-signature database
MAGIC_TABLE = [
    (b"\x7fELF",            "ELF binary"),
    (b"MZ",                  "PE / DOS executable"),
    (b"PK\x03\x04",         "ZIP archive (APK / JAR / generic)"),
    (b"\xca\xfe\xba\xbe",   "Java .class file"),
    (b"dex\n",               "Android DEX"),
    (b"\x89PNG\r\n\x1a\n", "PNG image"),
    (b"\xff\xd8\xff",       "JPEG image"),
    (b"%PDF-",               "PDF document"),
    (b"GIF8",               "GIF image"),
    (b"Rar!\x1a\x07",       "RAR archive"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    (b"\xd0\xcf\x11\xe0",   "OLE (MS Office) container"),
]


@dataclass
class FileReport:
    path: str
    name: str
    size: int
    size_human: str
    permissions: str
    is_executable: bool
    is_readable: bool
    is_writable: bool
    mtime: str
    ctime: str
    magic_hex: str
    magic_type: str
    mime_guess: str
    hashes: Dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


def human_size(num: int) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if num < 1024.0:
            return f"{num:3.1f}{unit}"
        num /= 1024.0
    return f"{num:.1f}PB"


def detect_magic(head: bytes) -> str:
    for sig, label in MAGIC_TABLE:
        if head.startswith(sig):
            return label
    return "Unknown"


def analyze_file(path: str | Path) -> FileReport:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"File not found: {path}")
    if not p.is_file():
        raise IsADirectoryError(f"Not a regular file: {path}")

    st = p.stat()
    with p.open("rb") as fh:
        head = fh.read(8)

    magic_hex = " ".join(f"{b:02x}" for b in head)
    magic_type = detect_magic(head)
    mime, _ = mimetypes.guess_type(p.name)
    if not mime:
        mime = "application/octet-stream"

    hashes = calculate_hashes(p)

    return FileReport(
        path=str(p.resolve()),
        name=p.name,
        size=st.st_size,
        size_human=human_size(st.st_size),
        permissions=stat.filemode(st.st_mode),
        is_executable=bool(st.st_mode & stat.S_IXUSR),
        is_readable=os.access(p, os.R_OK),
        is_writable=os.access(p, os.W_OK),
        mtime=dt.datetime.fromtimestamp(st.st_mtime).isoformat(timespec="seconds"),
        ctime=dt.datetime.fromtimestamp(st.st_ctime).isoformat(timespec="seconds"),
        magic_hex=magic_hex,
        magic_type=magic_type,
        mime_guess=mime,
        hashes=hashes,
    )
