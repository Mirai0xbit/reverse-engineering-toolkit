"""DEX analysis: classes, methods, strings, smali dump."""

from __future__ import annotations
from typing import Dict, Any, List
from androguard.core.dex import DEX


def analyze_dex_bytes(data: bytes) -> Dict[str, Any]:
    d = DEX(data)
    strings = list(d.get_strings())
    classes = [c.get_name() for c in d.get_classes()]
    methods: List[str] = []
    for c in d.get_classes():
        for m in c.get_methods():
            methods.append(f"{m.get_class_name()}->{m.get_name()}{m.get_descriptor()}")
    return {
        "sha1": d.get_sha1(),
        "count_strings": len(strings),
        "count_classes": len(classes),
        "count_methods": len(methods),
        "classes": classes[:200],
        "strings_sample": strings[:200],
        "methods_sample": methods[:200],
    }


def analyze_dex_from_apk(apk_path: str) -> Dict[str, Any]:
    from androguard.core.apk import APK
    apk = APK(apk_path)
    result = {"dex_files": []}
    for name in apk.get_files():
        if name.endswith(".dex"):
            data = apk.get_file(name)
            info = analyze_dex_bytes(data)
            info["name"] = name
            result["dex_files"].append(info)
    return result
