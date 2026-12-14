"""External mobile security adapters (MobSF, JADX, APKLeaks, Frida, Objection)."""

import json
from pathlib import Path
from typing import Any

import httpx

from core.config import get_settings
from core.exceptions import ScannerExecutionError
from scanner_adapters.base import (
    RawScannerOutput,
    ScanContext,
    ScannerAdapter,
    ScannerHealthStatus,
    ScannerMetadata,
)
from scanner_adapters.registry import get_scanner_registry
from scanner_adapters.subprocess_runner import SubprocessRunner


def _probe(name: str) -> ScannerHealthStatus:
    reg = get_scanner_registry()
    meta = reg.get_tool(name)
    assert meta is not None
    return reg.probe_tool(meta)


class JadxAdapter(ScannerAdapter):
    def metadata(self) -> ScannerMetadata:
        meta = get_scanner_registry().get_tool("jadx")
        assert meta is not None
        return meta

    def check_health(self) -> ScannerHealthStatus:
        return _probe("jadx")

    def execute(self, context: ScanContext) -> RawScannerOutput:
        self.validate_context(context)
        out_dir = context.work_dir / "jadx_src"
        res = SubprocessRunner.run("jadx", ["-d", str(out_dir), context.target_identifier], cwd=context.work_dir, timeout_seconds=context.timeout_seconds)
        return RawScannerOutput("jadx", res.exit_code, res.stdout, res.stderr, res.duration_ms, [out_dir] if out_dir.exists() else [], [])


class ApkleaksAdapter(ScannerAdapter):
    def metadata(self) -> ScannerMetadata:
        meta = get_scanner_registry().get_tool("apkleaks")
        assert meta is not None
        return meta

    def check_health(self) -> ScannerHealthStatus:
        return _probe("apkleaks")

    def execute(self, context: ScanContext) -> RawScannerOutput:
        self.validate_context(context)
        out_file = context.work_dir / "apkleaks.json"
        res = SubprocessRunner.run(
            "apkleaks",
            ["-f", context.target_identifier, "-o", str(out_file), "--json"],
            cwd=context.work_dir,
            timeout_seconds=context.timeout_seconds,
        )
        data = json.loads(out_file.read_text(encoding="utf-8")) if out_file.is_file() and out_file.stat().st_size > 0 else {}
        records: list[dict[str, Any]] = [
            {
                "title": f"APKLeaks Secret/URI Finding: {rule_name}",
                "description": f"Matched {len(matches)} occurrences in mobile package.",
                "severity": "medium",
                "url_or_component": context.target_identifier,
                "cwe": "CWE-798",
                "confidence": 70.0,
                "scanner_source": "apkleaks",
                "analysis_mode": "static_analysis",
            }
            for rule_name, matches in (data.items() if isinstance(data, dict) else [])
            if matches
        ]
        return RawScannerOutput("apkleaks", res.exit_code, res.stdout, res.stderr, res.duration_ms, [out_file] if out_file.is_file() else [], records)


class MobSFAdapter(ScannerAdapter):
    """Integrates with a running MobSF REST API when configured."""

    def metadata(self) -> ScannerMetadata:
        meta = get_scanner_registry().get_tool("mobsf")
        assert meta is not None
        return meta

    def check_health(self) -> ScannerHealthStatus:
        settings = get_settings()
        if settings.mobsf_api_url and settings.mobsf_api_key:
            try:
                r = httpx.get(f"{settings.mobsf_api_url.rstrip('/')}/api/v1/scans", headers={"Authorization": settings.mobsf_api_key}, timeout=5.0)
                return ScannerHealthStatus("mobsf", "MobSF", "mobile_android", "docker", settings.mobsf_api_url, r.status_code < 500, "ready" if r.status_code < 500 else "error", message=f"HTTP {r.status_code}")
            except Exception as exc:
                return ScannerHealthStatus("mobsf", "MobSF", "mobile_android", "docker", settings.mobsf_api_url, False, "error", message=str(exc))
        return _probe("mobsf")

    def execute(self, context: ScanContext) -> RawScannerOutput:
        self.validate_context(context)
        settings = get_settings()
        if not settings.mobsf_api_url or not settings.mobsf_api_key:
            raise ScannerExecutionError("MobSF API URL/key not configured (MOBSF_API_URL, MOBSF_API_KEY).")
        pkg = Path(context.target_identifier)
        if not pkg.is_file():
            raise ScannerExecutionError(f"Mobile package not found: {pkg}")
        with pkg.open("rb") as fh:
            up = httpx.post(
                f"{settings.mobsf_api_url.rstrip('/')}/api/v1/upload",
                headers={"Authorization": settings.mobsf_api_key},
                files={"file": (pkg.name, fh, "application/octet-stream")},
                timeout=60.0,
            )
        up.raise_for_status()
        scan_hash = up.json()["hash"]
        scan_resp = httpx.post(
            f"{settings.mobsf_api_url.rstrip('/')}/api/v1/scan",
            headers={"Authorization": settings.mobsf_api_key},
            data={"hash": scan_hash},
            timeout=180.0,
        )
        scan_resp.raise_for_status()
        return RawScannerOutput("mobsf", 0, scan_resp.text, "", 0, [], [])


class FridaAdapter(ScannerAdapter):
    """Dynamic runtime instrumentation via Frida on an authorized device/emulator."""

    def metadata(self) -> ScannerMetadata:
        meta = get_scanner_registry().get_tool("frida")
        assert meta is not None
        return meta

    def check_health(self) -> ScannerHealthStatus:
        return _probe("frida")

    def execute(self, context: ScanContext) -> RawScannerOutput:
        self.validate_context(context)
        if not context.auth_config.get("enable_dynamic_analysis"):
            raise ScannerExecutionError("Dynamic Frida testing requires explicit enable_dynamic_analysis=True and an authorized device.")
        device_flag = ["-D", str(context.auth_config["device_id"])] if context.auth_config.get("device_id") else ["-U"]
        res = SubprocessRunner.run("frida-ps", device_flag, cwd=context.work_dir, timeout_seconds=30)
        return RawScannerOutput("frida", res.exit_code, res.stdout, res.stderr, res.duration_ms, [], [])


class ObjectionAdapter(ScannerAdapter):
    def metadata(self) -> ScannerMetadata:
        meta = get_scanner_registry().get_tool("objection")
        assert meta is not None
        return meta

    def check_health(self) -> ScannerHealthStatus:
        return _probe("objection")

    def execute(self, context: ScanContext) -> RawScannerOutput:
        self.validate_context(context)
        if not context.auth_config.get("enable_dynamic_analysis"):
            raise ScannerExecutionError("Dynamic Objection testing requires explicit enable_dynamic_analysis=True.")
        res = SubprocessRunner.run("objection", ["--gadget", context.target_identifier, "explore", "-s", "env"], cwd=context.work_dir, timeout_seconds=60)
        return RawScannerOutput("objection", res.exit_code, res.stdout, res.stderr, res.duration_ms, [], [])
