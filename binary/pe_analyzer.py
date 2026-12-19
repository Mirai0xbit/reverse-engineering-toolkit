"""PE (Windows executable) analysis using pefile."""

from __future__ import annotations
from pathlib import Path
from typing import Dict, Any, List
import pefile


def analyze_pe(path: str | Path) -> Dict[str, Any]:
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(str(path))

    pe = pefile.PE(str(p))
    try:
        header = {
            "machine": hex(pe.FILE_HEADER.Machine),
            "timestamp": pe.FILE_HEADER.TimeDateStamp,
            "characteristics": hex(pe.FILE_HEADER.Characteristics),
            "entry_point": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
            "image_base": hex(pe.OPTIONAL_HEADER.ImageBase),
            "subsystem": pe.OPTIONAL_HEADER.Subsystem,
        }

        sections = [{
            "name": s.Name.rstrip(b"\x00").decode(errors="replace"),
            "vaddr": hex(s.VirtualAddress),
            "vsize": s.Misc_VirtualSize,
            "raw_size": s.SizeOfRawData,
            "entropy": round(s.get_entropy(), 3),
        } for s in pe.sections]

        imports: List[Dict[str, Any]] = []
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll = entry.dll.decode(errors="replace")
                names = [imp.name.decode(errors="replace")
                         if imp.name else f"ord_{imp.ordinal}"
                         for imp in entry.imports]
                imports.append({"dll": dll, "symbols": names})

        exports: List[str] = []
        if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
            for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                if exp.name:
                    exports.append(exp.name.decode(errors="replace"))

        return {"path": str(p), "header": header, "sections": sections,
                "imports": imports, "exports": exports}
    finally:
        pe.close()
