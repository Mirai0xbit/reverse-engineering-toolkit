"""Smali disassembly text dump from DEX files inside an APK."""

from __future__ import annotations
from pathlib import Path
from typing import List, Dict, Any
from androguard.core.dex import DEX


def dump_smali(dex_bytes: bytes, max_classes: int = 20) -> List[str]:
    """Return list of smali lines (capped)."""
    d = DEX(dex_bytes)
    lines: List[str] = []
    for c in d.get_classes()[:max_classes]:
        lines.append(f"\n# {c.get_name()}")
        for m in c.get_methods():
            lines.append(f".method {m.get_name()}{m.get_descriptor()}")
            for ins in m.get_instructions():
                lines.append(f"    {ins.get_name()} {ins.get_output()}")
            lines.append(".end method")
    return lines


def dump_smali_from_apk(apk_path: str, max_classes_per_dex: int = 10) -> Dict[str, Any]:
    from androguard.core.apk import APK
    apk = APK(apk_path)
    out: Dict[str, Any] = {"dex": []}
    for name in apk.get_files():
        if name.endswith(".dex"):
            data = apk.get_file(name)
            out["dex"].append({
                "name": name,
                "smali_preview": dump_smali(data, max_classes_per_dex),
            })
    return out
