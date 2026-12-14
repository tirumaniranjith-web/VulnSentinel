"""External Thick Client static & isolated analysis adapters."""

import json
from typing import Any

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


class WinchecksecAdapter(ScannerAdapter):
    def metadata(self) -> ScannerMetadata:
        meta = get_scanner_registry().get_tool("winchecksec")
        assert meta is not None
        return meta

    def check_health(self) -> ScannerHealthStatus:
        return _probe("winchecksec")

    def execute(self, context: ScanContext) -> RawScannerOutput:
        self.validate_context(context)
        res = SubprocessRunner.run("winchecksec", ["-j", context.target_identifier], cwd=context.work_dir, timeout_seconds=context.timeout_seconds)
        records: list[dict[str, Any]] = []
        if res.stdout.strip():
            try:
                data = json.loads(res.stdout)
                mitigations = data.get("mitigations", {})
                for key in ("aslr", "dep", "cfg", "authenticode"):
                    info = mitigations.get(key, {})
                    if info.get("presence") is False:
                        records.append(
                            {
                                "title": f"Winchecksec: Missing {key.upper()} Mitigation",
                                "description": f"Binary {context.target_identifier} lacks {key.upper()}.",
                                "severity": "medium",
                                "url_or_component": context.target_identifier,
                                "cwe": "CWE-693",
                                "confidence": 90.0,
                                "scanner_source": "winchecksec",
                                "analysis_mode": "static_analysis",
                            }
                        )
            except json.JSONDecodeError:
                pass
        return RawScannerOutput("winchecksec", res.exit_code, res.stdout, res.stderr, res.duration_ms, [], records)


class YaraAdapter(ScannerAdapter):
    def metadata(self) -> ScannerMetadata:
        meta = get_scanner_registry().get_tool("yara")
        assert meta is not None
        return meta

    def check_health(self) -> ScannerHealthStatus:
        return _probe("yara")

    def execute(self, context: ScanContext) -> RawScannerOutput:
        self.validate_context(context)
        rules_path = str(context.auth_config.get("yara_rules_path", "rules.yar"))
        res = SubprocessRunner.run("yara", ["-r", rules_path, context.target_identifier], cwd=context.work_dir, timeout_seconds=context.timeout_seconds)
        records = [
            {
                "title": f"YARA Signature Match: {line.split()[0]}",
                "description": f"YARA matched line: {line}",
                "severity": "medium",
                "url_or_component": context.target_identifier,
                "confidence": 80.0,
                "scanner_source": "yara",
                "analysis_mode": "static_analysis",
            }
            for line in res.stdout.splitlines()
            if line.strip()
        ]
        return RawScannerOutput("yara", res.exit_code, res.stdout, res.stderr, res.duration_ms, [], records)


class CapaAdapter(ScannerAdapter):
    def metadata(self) -> ScannerMetadata:
        meta = get_scanner_registry().get_tool("capa")
        assert meta is not None
        return meta

    def check_health(self) -> ScannerHealthStatus:
        return _probe("capa")

    def execute(self, context: ScanContext) -> RawScannerOutput:
        self.validate_context(context)
        res = SubprocessRunner.run("capa", ["-j", context.target_identifier], cwd=context.work_dir, timeout_seconds=context.timeout_seconds)
        return RawScannerOutput("capa", res.exit_code, res.stdout, res.stderr, res.duration_ms, [], [])


class FlossAdapter(ScannerAdapter):
    def metadata(self) -> ScannerMetadata:
        meta = get_scanner_registry().get_tool("floss")
        assert meta is not None
        return meta

    def check_health(self) -> ScannerHealthStatus:
        return _probe("floss")

    def execute(self, context: ScanContext) -> RawScannerOutput:
        self.validate_context(context)
        out_file = context.work_dir / "floss.json"
        res = SubprocessRunner.run("floss", ["-j", "-o", str(out_file), context.target_identifier], cwd=context.work_dir, timeout_seconds=context.timeout_seconds)
        return RawScannerOutput("floss", res.exit_code, res.stdout, res.stderr, res.duration_ms, [out_file] if out_file.is_file() else [], [])


class GhidraAdapter(ScannerAdapter):
    def metadata(self) -> ScannerMetadata:
        meta = get_scanner_registry().get_tool("ghidra")
        assert meta is not None
        return meta

    def check_health(self) -> ScannerHealthStatus:
        return _probe("ghidra")

    def execute(self, context: ScanContext) -> RawScannerOutput:
        self.validate_context(context)
        proj_dir = context.work_dir / "ghidra_proj"
        proj_dir.mkdir(exist_ok=True)
        res = SubprocessRunner.run(
            "analyzeHeadless",
            [str(proj_dir), "vs_proj", "-import", context.target_identifier, "-deleteProject"],
            cwd=context.work_dir,
            timeout_seconds=context.timeout_seconds,
        )
        return RawScannerOutput("ghidra", res.exit_code, res.stdout, res.stderr, res.duration_ms, [], [])


class ProcmonAdapter(ScannerAdapter):
    """Isolated runtime monitoring adapter — never executes unknown binaries directly on host."""

    def metadata(self) -> ScannerMetadata:
        return ScannerMetadata("procmon", "Sysinternals Procmon (Isolated)", "thick_client", "subprocess", "Procmon.exe", ("/?",), requires_high_impact_auth=True, priority=40)

    def check_health(self) -> ScannerHealthStatus:
        resolved = SubprocessRunner.resolve_binary("Procmon.exe")
        return ScannerHealthStatus(
            name="procmon",
            display_name="Sysinternals Procmon (Isolated)",
            category="thick_client",
            execution_mode="subprocess",
            binary_or_image="Procmon.exe",
            available=bool(resolved),
            status="ready" if resolved else "missing",
            message=f"Resolved at {resolved}" if resolved else "Procmon.exe not found on PATH.",
        )

    def execute(self, context: ScanContext) -> RawScannerOutput:
        self.validate_context(context)
        if not context.auth_config.get("allow_isolated_runtime"):
            raise ScannerExecutionError(
                "Unknown thick-client binaries cannot be executed automatically; "
                "enable allow_isolated_runtime inside an isolated sandbox/VM."
            )
        pml_file = context.work_dir / "trace.pml"
        res = SubprocessRunner.run("Procmon.exe", ["/BackingFile", str(pml_file), "/Quiet", "/Minimized"], cwd=context.work_dir, timeout_seconds=30)
        return RawScannerOutput("procmon", res.exit_code, res.stdout, res.stderr, res.duration_ms, [pml_file] if pml_file.is_file() else [], [])
