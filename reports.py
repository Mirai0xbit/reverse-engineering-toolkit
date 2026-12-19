"""Report export (JSON + TXT)."""

from __future__ import annotations
import json
import datetime as dt
from pathlib import Path
from typing import Any

from config import ensure_output_dir


def _timestamp() -> str:
    return dt.datetime.now().strftime("%Y%m%d_%H%M%S")


def export_json(report: Any, name_hint: str = "report") -> Path:
    out_dir = ensure_output_dir()
    fname = f"{name_hint}_{_timestamp()}.json"
    path = out_dir / fname
    data = report.to_dict() if hasattr(report, "to_dict") else report
    path.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
    return path


def export_txt(report: Any, name_hint: str = "report") -> Path:
    out_dir = ensure_output_dir()
    fname = f"{name_hint}_{_timestamp()}.txt"
    path = out_dir / fname
    data = report.to_dict() if hasattr(report, "to_dict") else report

    lines = [f"=== {name_hint} ===", f"Generated: {dt.datetime.now().isoformat()}", ""]
    _flatten(data, 0, lines)
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def _flatten(obj: Any, indent: int, out: list) -> None:
    pad = "  " * indent
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (dict, list)):
                out.append(f"{pad}{k}:")
                _flatten(v, indent + 1, out)
            else:
                out.append(f"{pad}{k}: {v}")
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            if isinstance(item, (dict, list)):
                out.append(f"{pad}[{i}]")
                _flatten(item, indent + 1, out)
            else:
                out.append(f"{pad}- {item}")
    else:
        out.append(f"{pad}{obj}")
