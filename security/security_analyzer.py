"""Aggregated security analyzer: permissions, config, secrets."""

from __future__ import annotations
from typing import Dict, Any, List

from config import DANGEROUS_PERMISSIONS, SEVERITY
from android.manifest_parser import parse_apk_manifest
from security.secret_scanner import scan_file

DANGEROUS_APIS = {
    "java.lang.Runtime.exec": "HIGH - shell command execution",
    "java.lang.ProcessBuilder": "HIGH - process creation",
    "android.telephony.SmsManager": "MEDIUM - sends SMS",
    "android.location.LocationManager": "MEDIUM - location access",
    "android.hardware.Camera": "MEDIUM - camera access",
    "javax.crypto.Cipher": "LOW - crypto operations",
    "android.webkit.WebView": "MEDIUM - WebView (XSS surface)",
    "dalvik.system.DexClassLoader": "HIGH - dynamic code loading",
    "android.provider.Settings$Secure": "HIGH - secure settings access",
    "java.lang.reflect": "LOW - reflection",
}


def _score(severity: str) -> int:
    return SEVERITY.get(severity, 1)


def analyze_apk_security(apk_path: str) -> Dict[str, Any]:
    from androguard.core.apk import APK
    manifest = parse_apk_manifest(apk_path)
    findings: List[Dict[str, Any]] = []

    for perm in manifest.permissions:
        if perm in DANGEROUS_PERMISSIONS:
            findings.append({
                "rule": "Dangerous permission",
                "detail": perm,
                "severity": "MEDIUM",
            })

    if manifest.debuggable:
        findings.append({"rule": "Application debuggable", "detail": "debuggable=true",
                         "severity": "HIGH"})
    if manifest.allow_backup:
        findings.append({"rule": "Allow backup enabled", "detail": "allowBackup=true",
                         "severity": "LOW"})
    if manifest.uses_cleartext_traffic:
        findings.append({"rule": "Cleartext traffic",
                         "detail": "usesCleartextTraffic=true", "severity": "MEDIUM"})
    if manifest.target_sdk and manifest.target_sdk.isdigit() and int(manifest.target_sdk) < 29:
        findings.append({"rule": "Old targetSdk", "detail": f"targetSdk={manifest.target_sdk}",
                         "severity": "MEDIUM"})

    secrets = scan_file(apk_path)
    if secrets["count"]:
        findings.append({
            "rule": "Hardcoded secrets",
            "detail": f"{secrets['count']} potential secrets (see secret_scanner)",
            "severity": "HIGH",
        })

    # Dangerous API check via DEX strings
    apk = APK(apk_path)
    dex_strings = set()
    for name in apk.get_files():
        if name.endswith(".dex"):
            data = apk.get_file(name)
            for s in apk.get_dex().get_strings() if hasattr(apk, "get_dex") else []:
                dex_strings.add(str(s))
            # fallback: raw scan
            try:
                from androguard.core.dex import DEX
                d = DEX(data)
                for s in d.get_strings():
                    dex_strings.add(str(s))
            except Exception:
                pass

    for api, desc in DANGEROUS_APIS.items():
        if any(api in s for s in dex_strings):
            findings.append({"rule": "Dangerous API", "detail": f"{api} - {desc}",
                             "severity": desc.split(" - ")[0]})

    total = sum(_score(f["severity"]) for f in findings)
    rating = "LOW" if total < 15 else "MEDIUM" if total < 35 else "HIGH" if total < 70 else "CRITICAL"

    return {
        "apk": apk_path,
        "package": manifest.package,
        "findings": findings,
        "score": total,
        "rating": rating,
        "secret_hits": secrets["hits"],
    }
