"""Mobile Security Engine orchestrating Android & iOS static + dynamic analysis."""

from pathlib import Path
from typing import Any

from mobile_scanner.android_static import analyze_android_artifact
from mobile_scanner.contracts import MobilePlatform, MobileScannerEngine
from mobile_scanner.ios_static import analyze_ios_artifact
from scanner_adapters.base import ScannerAdapter
from scanner_adapters.mobile_tools import (
    ApkleaksAdapter,
    FridaAdapter,
    JadxAdapter,
    MobSFAdapter,
    ObjectionAdapter,
)


class DefaultMobileScannerEngine(MobileScannerEngine):
    """Separates static package findings from dynamic runtime findings."""

    ADAPTERS: dict[str, type[ScannerAdapter]] = {
        "mobsf": MobSFAdapter,
        "jadx": JadxAdapter,
        "apkleaks": ApkleaksAdapter,
        "frida": FridaAdapter,
        "objection": ObjectionAdapter,
    }

    def supported_tools(self, platform: MobilePlatform) -> list[str]:
        if platform == "android":
            return ["android_static", "mobsf", "jadx", "apkleaks", "frida", "objection"]
        return ["ios_static", "mobsf", "frida", "objection"]

    @staticmethod
    def run_builtin_static(platform: MobilePlatform, artifact_path: Path) -> list[dict[str, Any]]:
        if platform == "android":
            return analyze_android_artifact(artifact_path)
        return analyze_ios_artifact(artifact_path)
