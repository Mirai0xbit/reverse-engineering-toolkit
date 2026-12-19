"""Parse AndroidManifest.xml (binary XML in APK) using androguard."""

from __future__ import annotations
from dataclasses import dataclass, asdict, field
from typing import List, Dict, Any

from androguard.core.apk import APK


@dataclass
class ManifestInfo:
    package: str
    version_name: str
    version_code: str
    min_sdk: str
    target_sdk: str
    permissions: List[str] = field(default_factory=list)
    activities: List[str] = field(default_factory=list)
    services: List[str] = field(default_factory=list)
    receivers: List[str] = field(default_factory=list)
    providers: List[str] = field(default_factory=list)
    main_activity: str = ""
    debuggable: bool = False
    allow_backup: bool = False
    uses_cleartext_traffic: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


def parse_apk_manifest(apk_path: str) -> ManifestInfo:
    apk = APK(apk_path)
    if not apk.is_valid_APK():
        raise ValueError(f"Not a valid APK: {apk_path}")

    permissions = sorted(apk.get_permissions() or [])
    activities = sorted(apk.get_activities() or [])
    services = sorted(apk.get_services() or [])
    receivers = sorted(apk.get_receivers() or [])
    providers = sorted(apk.get_providers() or [])

    xml = apk.get_android_manifest_xml()
    debuggable = allow_backup = cleartext = False
    if xml is not None:
        ns = "{http://schemas.android.com/apk/res/android}"
        app = xml.find("application")
        if app is not None:
            debuggable = app.attrib.get(ns + "debuggable", "false").lower() == "true"
            allow_backup = app.attrib.get(ns + "allowBackup", "true").lower() == "true"
            cleartext = app.attrib.get(ns + "usesCleartextTraffic", "false").lower() == "true"

    return ManifestInfo(
        package=apk.get_package() or "",
        version_name=apk.get_androidversion_name() or "",
        version_code=apk.get_androidversion_code() or "",
        min_sdk=apk.get_min_sdk_version() or "",
        target_sdk=apk.get_target_sdk_version() or "",
        permissions=permissions,
        activities=activities,
        services=services,
        receivers=receivers,
        providers=providers,
        main_activity=apk.get_main_activity() or "",
        debuggable=debuggable,
        allow_backup=allow_backup,
        uses_cleartext_traffic=cleartext,
    )
