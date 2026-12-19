<div align="center">
  <img src="https://reverseengineeringproject2.weebly.com/uploads/4/3/0/2/43024949/header_images/1417491912.jpg" width="300" height="200">
</div>

# PART — Professional Advanced Reverse Engineering Toolkit

**Version:** 1.0.0  
**Type:** Static + Safe Dynamic Analysis Toolkit  
**Platforms:** Desktop (Linux / macOS / Windows) · Android (Termux)

A modular Python toolkit for analyzing **APK**, **DEX**, **ELF**, **PE**, and arbitrary binary artifacts. Built for reverse engineers, senior developers, cybersecurity analysts, software architects, and curious tinkerers.

---

## Table of Contents

1. [Features](#features)
2. [Project Architecture](#project-architecture)
3. [Requirements](#requirements)
4. [Installation](#installation)
5. [Usage](#usage)
6. [Feature Deep Dive](#feature-deep-dive)
7. [Example Output](#example-output)
8. [Testing](#testing)
9. [Troubleshooting](#troubleshooting)
10. [Extending the Toolkit](#extending-the-toolkit)
11. [Safety & Legal](#safety--legal)
12. [License](#license)

---

## Features

### Core Analysis
- Automatic **magic-byte and file-type detection**
- Metadata, permission, and size inspection
- **MD5 / SHA-1 / SHA-256** cryptographic hashing (streamed for large files)
- Printable-ASCII and UTF-16LE **string extraction**

### Android
- **APK structure inspection** (ZIP entry listing, interesting files)
- `AndroidManifest.xml` parsing — package, version, SDK levels
- **Permission analysis** with dangerous-permission flagging
- Activities, Services, Receivers, Providers enumeration
- **DEX attribution** — class / method / string counts per `classes*.dex`
- **Smali preview** for quick code inspection

### Binary
- **ELF analyzer** — header, sections, segments, symbols (via `pyelftools`)
- **PE analyzer** — headers, sections, imports, exports, entropy (via `pefile`)
- **Capstone disassembler** — architecture-aware (x86, x86_64, ARM, AArch64, MIPS)
- **Opcode histogram** output for structural hints

### Hex Tools
- Hex viewer with ASCII fallback
- Hex to ASCII conversion
- Binary comparison (first-N differing bytes with offsets)

### Security
- **Secret scanner** — AWS keys, Google API keys, Slack tokens, JWTs, private keys, hardcoded passwords, Firebase URLs, and more
- **APK security analyzer** — dangerous permissions, debuggable mode, cleartext traffic, old `targetSdk`, dangerous APIs, secret findings
- **Severity scoring** with `LOW` / `MEDIUM` / `HIGH` / `CRITICAL` rating

### UX
- **Rich** terminal UI with dark theme and colored output
- ASCII branding
- Interactive menu with validated input
- Progress indicators for long-running jobs
- **Report export** (JSON / TXT) to `output/`

---

## Project Architecture

```
reverse_toolkit/
├── main.py                     # Entry point — interactive + CLI dispatcher
├── config.py                   # Global settings & pattern tables
├── requirements.txt
├── README.md
├── output/                     # Generated reports (auto-created)
│
├── core/
│   ├── __init__.py
│   ├── file_analyzer.py        # File metadata, magic bytes, permission checks
│   ├── hash_calculator.py      # MD5 / SHA-1 / SHA-256 streaming hashing
│   ├── string_extractor.py     # ASCII + UTF-16LE string extraction
│   └── hex_viewer.py           # Hex viewer, ASCII conversion, binary diff
│
├── android/
│   ├── __init__.py
│   ├── apk_analyzer.py         # High-level APK aggregation
│   ├── manifest_parser.py      # AndroidManifest.xml parser
│   ├── dex_analyzer.py         # DEX class/method/string stats
│   └── smali_analyzer.py       # Smali pseudo-disassembly preview
│
├── binary/
│   ├── __init__.py
│   ├── elf_analyzer.py         # ELF header/sections/segments/symbols
│   ├── pe_analyzer.py          # PE header/sections/imports/exports
│   └── disassembler.py         # Capstone-based disassembly
│
├── security/
│   ├── __init__.py
│   ├── secret_scanner.py       # Regex-based hardcoded secret detection
│   └── security_analyzer.py    # Aggregated APK security check
│
└── reports/
    ├── __init__.py
    └── report_generator.py     # JSON + TXT export
```

Each `__init__.py` can be empty. Reports are saved to `output/` with timestamped names.

---

## Requirements

**Python:** 3.9+ (3.11 recommended)

| Library | Purpose |
|---|---|
| `rich` | Terminal UI, tables, panels |
| `capstone` | Multi-architecture disassembly |
| `pyelftools` | ELF parsing |
| `pefile` | PE parsing |
| `androguard` | APK / DEX / Manifest parsing |
| `lief` | Optional binary inspection |
| `cryptography` | Crypto helpers |
| `pytest` | (dev) testing |

All pinned in `requirements.txt`.

```text
rich>=13.7.0
capstone>=5.0.1
pyelftools>=0.31
pefile>=2023.2.7
androguard>=4.1.2
lief>=0.14.1
cryptography>=42.0.0
```

---

## Installation

### Desktop installation

Linux / macOS:

```bash
git clone https://example.com/reverse_toolkit.git
cd reverse_toolkit
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

Windows:

```powershell
git clone https://example.com/reverse_toolkit.git
cd reverse_toolkit
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install --upgrade pip
pip install -r requirements.txt
```

Verify:

```bash
python main.py
```

You should see the ASCII banner and menu.

### Termux installation (Android)

```bash
pkg update && pkg upgrade -y
pkg install python clang libffi openssl binutils file -y
pip install --upgrade pip wheel setuptools
pip install -r requirements.txt
```

If `androguard` fails to build on Termux:

```bash
pkg install rust binutils -y
pip install androguard --no-cache-dir
```

Optional — UTF-8 safe terminal:

```bash
export LANG=en_US.UTF-8
pkg install ncurses-utils
```

Run:

```bash
python main.py
```

> **Note:** Termux does not expose `/bin/ls` in a standard ELF format in all cases. For ELF testing on Termux, use `$PREFIX/bin/python` or any `.so` file in `$PREFIX/lib`.

---

## Usage

### Interactive Mode

Launch the terminal UI:

```bash
python main.py
```

You will see the banner and menu:

```

    PROFESSIONAL ADVANCED REVERSE ENGINEERING TOOLKIT
    Version 1.0.0

      Main Menu
 ----------------
  1   File Analysis
  2   String Extraction
  3   Hex Viewer
  4   Hex to ASCII
  5   Binary Comparison
  6   APK Analyzer
  7   ELF Analyzer
  8   PE Analyzer
  9   Disassembler
  10  Secret Scanner
  11  APK Security Check
  0   Exit
```

Choose a number, provide a path when prompted, and let the toolkit work.

- `0` exits cleanly.
- Ctrl-C interrupts safely.

### CLI Mode

Skip the menu entirely — perfect for scripting:

```bash
python main.py file     /path/to/sample.bin
python main.py strings  /path/to/sample.bin
python main.py hex      /path/to/sample.bin
python main.py apk      /path/to/target.apk
python main.py elf      /path/to/libfoo.so
python main.py pe       /path/to/app.exe
python main.py disasm   /path/to/sample.bin
python main.py secrets  /path/to/target.apk
python main.py security /path/to/target.apk
```

Example:

```bash
python main.py apk ~/Downloads/F-Droid.apk
```

Output:

```
APK report: output/apk_20240601_143252.json
```

---

## Feature Deep Dive

### File Analysis
Enumerates oversized-binary-safe metadata: size, permissions, magics, `mtime` / `ctime`, cryptographic digests. Magic bytes support ELF, PE, ZIP, DEX, PNG, JPEG, PDF, GIF, RAR, 7z, OLE, and Java `.class`.

### Hashing
Streams files in 1 MB chunks — supports arbitrarily large binaries without memory pressure — MD5, SHA-1, and SHA-256.

### String Extractor
Combines regex scan over printable ASCII (`[\x20-\x7e]{4,}`) and UTF-16LE sequences for **wide-string** detection. Useful for sniffing URLs, filenames, class names, and error messages.

### APK Analyzer
Uses `androguard` to read binary `AndroidManifest.xml`, DEX files inside the APK ZIP container, and lists entries containing `.so`, `assets/`, `res/raw/`, `.properties`, `google-services.json`, and `lib/`.

### DEX & Smali
On each `*.dex` file:
- Class count, method count, string count
- Sample of up to 200 classes and strings
- Smali pseudo-disassembly (first 5–10 classes) — helpful for quick perusal

### ELF / PE
- **ELF**: entry point, machine, sections table, program segments, dynamic/symbol tables
- **PE**: machine, timestamp, subsystem, per-section entropy, imports by DLL, exports

### Capstone Disassembly
Auto-selects architecture from user input or default. Produces per-instruction `(addr, mnemonic, op_str, bytes)` plus an opcode histogram ranking top mnemonics.

### Hex Tools
- `hex_view(path, offset, length)` — classic `offset / hex / ASCII` layout
- `hex_to_ascii("48656c6c6f")` returns `"Hello"`
- `compare_binaries(a, b, max_diffs=32)` — first N differing byte offsets

### Secret Scanner
13 built-in patterns (in `config.SECRET_PATTERNS`) run against both plaintext and extracted strings. Matches are de-duplicated and tagged with a position.

Example regex coverage:
- `AKIA[0-9A-Z]{16}` — AWS Access Key
- `AIza[0-9A-Za-z\-_]{35}` — Google API Key
- `-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----`
- Hardcoded passwords and tokens

### Security Analyzer
Aggregates:

| Check | Severity |
|---|---|
| Dangerous permission | MEDIUM |
| `debuggable=true` | HIGH |
| `allowBackup=true` | LOW |
| `usesCleartextTraffic=true` | MEDIUM |
| `targetSdk < 29` | MEDIUM |
| Hardcoded secrets present | HIGH |
| Dangerous API in DEX | from rule (LOW–HIGH) |

Total score mapped to `LOW` / `MEDIUM` / `HIGH` / `CRITICAL` rating.

---

## Example Output

### File Analysis

```json
{
  "path": "/home/user/samples/hello.elf",
  "name": "hello.elf",
  "size": 16712,
  "size_human": "16.3KB",
  "permissions": "-rwxr-xr-x",
  "is_executable": true,
  "magic_type": "ELF binary",
  "mime_guess": "application/x-executable",
  "hashes": {
    "md5": "098f6bcd4621d373cade4e832627b4f6",
    "sha1": "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3",
    "sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
  }
}
```

### APK Manifest Summary

```
 Manifest Summary
 Package: com.example.app
 Version: 1.4.2 (42)
 SDK: min=21 target=33
 Main Activity: com.example.app.MainActivity
 Debuggable: False  Backup: True  Cleartext: False

Permissions: 3
  - android.permission.INTERNET
  - android.permission.CAMERA
  - android.permission.ACCESS_FINE_LOCATION

DEX files: 2
  - classes.dex: 1240 classes, 18732 methods, 9541 strings
  - classes2.dex: 562 classes, 8211 methods, 4120 strings

Interesting files: 14
  - lib/arm64-v8a/libnative.so
  - res/raw/config.json
  - assets/keys.properties
```

### Security Analysis

```
 Security Analysis
 Package: com.example.app
 Score: 24  Rating: MEDIUM

Severity | Rule                     | Detail
---------+--------------------------+-------------------------------------------
MEDIUM   | Dangerous permission     | android.permission.CAMERA
MEDIUM   | Dangerous permission     | android.permission.ACCESS_FINE_LOCATION
LOW      | Allow backup enabled     | allowBackup=true
MEDIUM   | Cleartext traffic        | usesCleartextTraffic=true
HIGH     | Hardcoded secrets        | 3 potential secrets (see secret_scanner)
```

### Disassembly Preview

```
512 instructions
00000000  push     rbp
00000001  mov      rbp, rsp
00000004  mov      dword ptr [rbp - 4], edi
00000007  mov      eax, dword ptr [rbp - 4]
0000000a  add      eax, 1
0000000d  pop      rbp
0000000e  ret
...
Top opcodes: {'mov': 84, 'push': 32, 'pop': 28, ...}
```

### Reports

Every JSON/TXT export lands in `output/`:

```
output/
├── apk_20240601_143252.json
├── security_20240601_143401.json
└── apk_20240601_143252.txt
```

---

## Testing

### Smoke Tests (fastest)

Use any ELF on your machine:

```bash
python main.py file    /bin/ls
python main.py hex     /bin/ls
python main.py strings /bin/ls
python main.py disasm  /bin/ls
```

Each should emit real (non-null) output.

### Unit Tests

Create `tests/test_core.py`:

```python
from pathlib import Path
from core.hash_calculator import calculate_hashes
from core.file_analyzer import detect_magic
from core.string_extractor import extract_strings
from core.hex_viewer import hex_view, hex_to_ascii


def test_hash_empty(tmp_path: Path):
    f = tmp_path / "empty"
    f.write_bytes(b"")
    assert calculate_hashes(f)["sha256"] == (
        "e3b0c44298fc1c149afbf4c8996fb924"
        "27ae41e4649b934ca495991b7852b855"
    )


def test_magic_elf():
    assert detect_magic(b"\x7fELF\x02\x01\x01\x00") == "ELF binary"


def test_strings(tmp_path: Path):
    f = tmp_path / "bin"
    f.write_bytes(b"\x00\x00hello\x00world\x00\x00")
    s = extract_strings(f)
    assert "hello" in s and "world" in s


def test_hex_to_ascii():
    assert hex_to_ascii("68656c6c6f") == "hello"


def test_hex_view(tmp_path: Path):
    f = tmp_path / "bin"
    f.write_bytes(b"ABCDEFGH")
    lines = hex_view(f, 0, 8)
    assert len(lines) == 1
    assert "41 42 43 44" in lines[0]
```

Run:

```bash
pip install pytest
pytest -q
```

---

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `ModuleNotFoundError: androguard` | Not installed | `pip install androguard` |
| `pip install androguard` fails on Termux | Missing build deps | `pkg install clang libffi openssl python` |
| `pip install capstone` fails on Termux | Missing libs | `pkg install binutils clang` |
| `IsADirectoryError` | Passed a directory | Pass a specific file path |
| APK report empty | `.xapk` / `.apks` bundle instead of APK | Extract `base.apk` first |
| `pefile.PEFormatError` | File is not a PE | Verify with `file <target>` |
| Capstone shows 0 instructions | Wrong `machine` or offset past EOF | Try `machine=x86_64` / `arm` / `aarch64` |
| Secret scan finds nothing | APK content compressed | Optionally extract DEX/strings and scan individually |
| Rich output garbled on Termux | Terminal lacks UTF-8 | `export LANG=en_US.UTF-8` |
| `MemoryError` on low-RAM device | Giant binary | Reduce `--length` in disasm; use `hex` for peeking |
| `PermissionError` writing report | `output/` unwritable | `chmod 755 output/` |
| Startup is slow | `androguard` importing everything | Expected once; subsequent ops are cached |

### Debug helper

Add to `~/.bashrc` or export per shell:

```bash
export PART_VERBOSE=1
```

(Verbose output is prepared in `config.env_verbose()`; add `if env_verbose():` blocks as needed when extending.)

---

## Extending the Toolkit

### Add a new analysis module

1. Create `core/my_module.py` with `def analyze_my(path) -> dict`.
2. Import in `main.py`.
3. Register into `MENU`:

```python
MENU["12"] = ("My Custom Module", menu_my_custom)
```

### Add a new secret pattern

Edit `config.py` — no code change required:

```python
SECRET_PATTERNS["Stripe Key"] = r"sk_live_[0-9a-zA-Z]{24,}"
```

### Add a new architecture

Edit `binary/disassembler.py`:

```python
def _guess_capstone(machine: str):
    table = {
        # ...
        "ppc64": (capstone.CS_ARCH_PPC, capstone.CS_MODE_64),
    }
```

### Add a report format

In `reports/report_generator.py`:

```python
def export_markdown(report, name_hint="report") -> Path:
    ...
```

### Dynamic analysis hooks

`androguard.misc.AnalyzeAPK` and `frida` are natural extensions. Wire them after `analyze_apk()` in `android/apk_analyzer.py`.

---

## Safety & Legal

- Analyze **only files you own** or are **explicitly authorized** to inspect.
- **No binary execution** — all analysis is static, byte-level, in-process.
- Large APKs are decompressed in memory — cap with `max_classes_per_dex` if RAM-constrained.
- For dynamic analysis, always use a **throw-away VM or emulator**.
- Secret-scan output may contain live credentials — **redact before publishing**.
- Author is not responsible for misuse. You are responsible for the legal status of every target you analyze.

---

## License

**MIT License**

Copyright © 2024–2025 — PART Toolkit Contributors

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files, to deal in the Software without restriction — including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software — subject to the standard MIT conditions. See full license text in `LICENSE`.

---

**PART — Professional Advanced Reverse Engineering Toolkit v1.0.0**

*Built with Python · Powered by androguard, Capstone, LIEF, pyelftools, pefile, Rich*
