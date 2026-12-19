"""Hash calculation utilities."""

from __future__ import annotations
import hashlib
from pathlib import Path
from typing import Dict, Iterable

from config import HASH_ALGORITHMS

CHUNK = 1024 * 1024


def calculate_hashes(path: str | Path, algorithms: Iterable[str] = HASH_ALGORITHMS) -> Dict[str, str]:
    """Return dict of algorithm -> hex digest. Streams file in chunks."""
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"Not a file: {path}")

    hashers = {}
    for alg in algorithms:
        try:
            hashers[alg] = hashlib.new(alg)
        except ValueError as e:
            raise ValueError(f"Unsupported algorithm: {alg}") from e

    with p.open("rb") as fh:
        while True:
            chunk = fh.read(CHUNK)
            if not chunk:
                break
            for h in hashers.values():
                h.update(chunk)

    return {alg: h.hexdigest() for alg, h in hashers.items()}
