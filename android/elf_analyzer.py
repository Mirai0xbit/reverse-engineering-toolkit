"""ELF analysis using pyelftools."""

from __future__ import annotations
from pathlib import Path
from typing import Dict, Any, List
from elftools.elf.elffile import ELFFile


def analyze_elf(path: str | Path) -> Dict[str, Any]:
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(str(path))

    with p.open("rb") as fh:
        elf = ELFFile(fh)

        header = {
            "class": elf.elfclass,
            "endian": elf.little_endian and "little" or "big",
            "machine": elf["e_machine"],
            "entry": hex(elf["e_entry"]),
            "type": elf["e_type"],
        }

        sections = []
        for sec in elf.iter_sections():
            sections.append({
                "name": sec.name,
                "type": sec["sh_type"],
                "addr": hex(sec["sh_addr"]),
                "size": sec["sh_size"],
            })

        segments = []
        for seg in elf.iter_segments():
            segments.append({
                "type": seg["p_type"],
                "vaddr": hex(seg["p_vaddr"]),
                "memsz": seg["p_memsz"],
                "filesz": seg["p_filesz"],
            })

        imports: List[str] = []
        exports: List[str] = []
        for sec in elf.iter_sections():
            try:
                if sec.name == ".dynsym":
                    for sym in sec.iter_symbols():
                        if sym.name:
                            if sym["st_info"]["type"] == "STT_FUNC":
                                exports.append(sym.name)
                if sec.name == ".symtab":
                    for sym in sec.iter_symbols():
                        if sym.name:
                            imports.append(sym.name)
            except Exception:
                continue

    return {
        "path": str(p),
        "header": header,
        "sections": sections,
        "segments": segments,
        "imports_sample": imports[:200],
        "exports_sample": exports[:200],
    }
