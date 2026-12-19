"""High-level APK analyzer combining manifest + dex + smali + zip listing."""

from __future__ import annotations
import zipfile
from pathlib import Path
from typing import Dict, Any, List
from dataclasses import dataclass, asdict

from android.manifest_parser import parse_apk_manifest, ManifestInfo
from android.dex_analyzer import analyze_dex_from_apk
from android.smali_analyzer import dump_smali_from_apk


@dataclass
class APKReport:
    path: str
    size: int
    manifest: Dict[str, Any]
    dex_summary: Dict[str, Any]
    smali_preview: Dict[str, Any]
    zip_entries: List[Dict[str, Any]]
    interesting_files: List[str]

    def to_dict(self) -> dict:
        return asdict(self)


INTERESTING = (".so", "assets/", "res/raw/", ".properties",
               "google-services.json", "strings.xml", "lib/")


def analyze_apk(apk_path: str) -> APKReport:
    p = Path(apk_path)
    if not p.is_file():
        raise FileNotFoundError(apk_path)

    manifest: ManifestInfo = parse_apk_manifest(str(p))
    dex_summary = analyze_dex_from_apk(str(p))
    smali_preview = dump_smali_from_apk(str(p), max_classes_per_dex=5)

    entries: List[Dict[str, Any]] = []
    interesting: List[str] = []
    with zipfile.ZipFile(p) as zf:
        for info in zf.infolist():
            entries.append({
                "name": info.filename,
                "size": info.file_size,
                "compressed": info.compress_size,
            })
            low = info.filename.lower()
            if any(tag in low for tag in INTERESTING):
                interesting.append(info.filename)

    return APKReport(
        path=str(p.resolve()),
        size=p.stat().st_size,
        manifest=manifest.to_dict(),
        dex_summary=dex_summary,
        smali_preview=smali_preview,
        zip_entries=entries,
        interesting_files=sorted(set(interesting))[:200],
    )
