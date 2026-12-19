"""Global configuration for the Reverse Engineering Toolkit."""

from __future__ import annotations
import os
from pathlib import Path

APP_NAME = "PART"
APP_VERSION = "1.0.0"
APP_FULL_NAME = "Professional Advanced Reverse Engineering Toolkit"

BASE_DIR = Path(__file__).resolve().parent
OUTPUT_DIR = BASE_DIR / "output"
OUTPUT_DIR.mkdir(exist_ok=True)

HASH_ALGORITHMS = ("md5", "sha1", "sha256")
MAX_PRINT_FILE_SIZE = 64 * 1024 * 1024  # 64MB safe default for full read

# APK / Android
ANDROID_MANIFEST_NS = "{http://schemas.android.com/apk/res/android}"
DANGEROUS_PERMISSIONS = {
    "android.permission.READ_SMS",
    "android.permission.SEND_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.CAMERA",
    "android.permission.RECORD_AUDIO",
    "android.permission.READ_CALL_LOG",
    "android.permission.WRITE_CALL_LOG",
    "android.permission.PROCESS_OUTGOING_CALLS",
    "android.permission.READ_PHONE_STATE",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.BODY_SENSORS",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.PACKAGE_USAGE_STATS",
}

# Secret scanning
SECRET_PATTERNS = {
    "AWS Access Key": r"AKIA[0-9A-Z]{16}",
    "Google API Key": r"AIza[0-9A-Za-z\-_]{35}",
    "Slack Token": r"xox[baprs]-[0-9A-Za-z\-]{10,48}",
    "Private Key": r"-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----",
    "JWT": r"eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+",
    "Firebase URL": r"https://[a-z0-9\-]+\.firebaseio\.com",
    "Basic Auth URL": r"https?://[^:\s/]+:[^:\s/]+@[^\s/]+",
    "Hardcoded password": r"(?i)(?:password|passwd|pwd)\s*[:=]\s*['\"][^'\"]{6,}['\"]",
    "Hardcoded token": r"(?i)(?:api[_-]?key|secret|token)\s*[:=]\s*['\"][A-Za-z0-9_\-]{12,}['\"]",
    "Hex Secret (32+)": r"\b[0-9a-fA-F]{32,}\b",
}

# Capstone disasm
DISASM_MAX_BYTES = 4096
DISASM_ARCH_MAP = {
    # machine -> (capstone arch, mode, label)
    "EM_X86_64": ("CS_ARCH_X86", "CS_MODE_64", "x86_64"),
    "EM_386": ("CS_ARCH_X86", "CS_MODE_32", "x86"),
    "EM_ARM": ("CS_ARCH_ARM", "CS_MODE_ARM", "arm"),
    "EM_AARCH64": ("CS_ARCH_ARM64", "CS_MODE_ARM", "aarch64"),
    "EM_MIPS": ("CS_ARCH_MIPS", "CS_MODE_MIPS32", "mips"),
    "EM_RISCV": ("CS_ARCH_RISCV", "CS_MODE_RISCV32", "riscv"),
}

# Security scoring
SEVERITY = {
    "LOW": 1,
    "MEDIUM": 3,
    "HIGH": 5,
    "CRITICAL": 10,
}

def ensure_output_dir() -> Path:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    return OUTPUT_DIR

def env_verbose() -> bool:
    return os.environ.get("PART_VERBOSE", "0") == "1"
