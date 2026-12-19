"""Capstone disassembly - architecture-aware function/opcode analysis."""

from __future__ import annotations
from pathlib import Path
from typing import Dict, Any, List, Tuple
import capstone

from config import DISASM_MAX_BYTES


ARCH_TABLE = {
    "ELF64": (capstone.CS_ARCH_X86, capstone.CS_MODE_64),
    "ELF32": (capstone.CS_ARCH_X86, capstone.CS_MODE_32),
}


def _guess_capstone(machine: str) -> Tuple[int, int]:
    table = {
        "x86_64": (capstone.CS_ARCH_X86, capstone.CS_MODE_64),
        "i386": (capstone.CS_ARCH_X86, capstone.CS_MODE_32),
        "arm": (capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM),
        "aarch64": (capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM),
        "mips": (capstone.CS_ARCH_MIPS, capstone.CS_MODE_MIPS32),
    }
    return table.get(machine, (capstone.CS_ARCH_X86, capstone.CS_MODE_64))


def disassemble_bytes(data: bytes, machine: str = "x86_64") -> Dict[str, Any]:
    arch, mode = _guess_capstone(machine)
    md = capstone.Cs(arch, mode)
    md.detail = True

    instructions = []
    opcodes = {}
    for ins in md.disasm(data, 0):
        instructions.append({
            "addr": hex(ins.address),
            "mnemonic": ins.mnemonic,
            "op_str": ins.op_str,
            "bytes": ins.bytes.hex(),
        })
        opcodes[ins.mnemonic] = opcodes.get(ins.mnemonic, 0) + 1

    return {
        "machine": machine,
        "count": len(instructions),
        "instructions": instructions[:500],
        "opcode_histogram": dict(sorted(opcodes.items(), key=lambda kv: -kv[1])[:30]),
    }


def disassemble_file(path: str | Path, machine: str = "x86_64",
                     offset: int = 0, length: int = DISASM_MAX_BYTES) -> Dict[str, Any]:
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(str(path))
    with p.open("rb") as fh:
        fh.seek(offset)
        data = fh.read(length)
    return disassemble_bytes(data, machine)
