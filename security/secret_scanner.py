"""Regex-based hardcoded secret scanner."""

from __future__ import annotations
import re
from pathlib import Path
from typing import List, Dict, Any

from config import SECRET_PATTERNS
from core.string_extractor import extract_strings


def scan_text(text: str) -> List[Dict[str, str]]:
    hits: List[Dict[str, str]] = []
    for label, pattern in SECRET_PATTERNS.items():
        for m in re.finditer(pattern, text):
            hits.append({
                "type": label,
                "match": m.group()[:200],
                "position": str(m.start()),
            })
    return hits


def scan_file(path: str | Path) -> Dict[str, Any]:
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(str(path))

    hits: List[Dict[str, str]] = []
    try:
        text = p.read_text(errors="ignore")
        hits.extend(scan_text(text))
    except Exception:
        pass

    if not hits:
        for s in extract_strings(p, min_len=6, limit=20000):
            hits.extend(scan_text(s))

    # de-dup
    seen = set()
    unique = []
    for h in hits:
        key = (h["type"], h["match"])
        if key not in seen:
            seen.add(key)
            unique.append(h)

    return {"path": str(p), "count": len(unique), "hits": unique}
