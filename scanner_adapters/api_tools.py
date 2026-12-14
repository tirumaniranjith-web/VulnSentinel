"""Real external API security scanner adapters (Schemathesis, RESTler, OFFAT, InQL)."""

import json
from typing import Any

from scanner_adapters.base import (
    RawScannerOutput,
    ScanContext,
    ScannerAdapter,
    ScannerHealthStatus,
    ScannerMetadata,
)
from scanner_adapters.docker_runner import DockerRunner
from scanner_adapters.registry import get_scanner_registry
from scanner_adapters.subprocess_runner import SubprocessRunner


def _probe(name: str) -> ScannerHealthStatus:
    reg = get_scanner_registry()
    meta = reg.get_tool(name)
    assert meta is not None
    return reg.probe_tool(meta)


class SchemathesisAdapter(ScannerAdapter):
    def metadata(self) -> ScannerMetadata:
        meta = get_scanner_registry().get_tool("schemathesis")
        assert meta is not None
        return meta

    def check_health(self) -> ScannerHealthStatus:
        return _probe("schemathesis")

    def execute(self, context: ScanContext) -> RawScannerOutput:
        self.validate_context(context)
        spec_loc = context.auth_config.get("spec_location") or context.target_identifier
        junit_out = context.work_dir / "schemathesis_junit.xml"
        args = ["run", str(spec_loc), "--base-url", context.target_identifier, "--junit-xml", str(junit_out)]
        if context.profile == "quick":
            args.extend(["--max-examples", "10"])
        res = SubprocessRunner.run("schemathesis", args, cwd=context.work_dir, timeout_seconds=context.timeout_seconds)
        return RawScannerOutput("schemathesis", res.exit_code, res.stdout, res.stderr, res.duration_ms, [junit_out] if junit_out.is_file() else [], [])


class OffatAdapter(ScannerAdapter):
    def metadata(self) -> ScannerMetadata:
        meta = get_scanner_registry().get_tool("offat")
        assert meta is not None
        return meta

    def check_health(self) -> ScannerHealthStatus:
        return _probe("offat")

    def execute(self, context: ScanContext) -> RawScannerOutput:
        self.validate_context(context)
        spec_loc = context.auth_config.get("spec_location") or context.target_identifier
        out_file = context.work_dir / "offat.json"
        args = ["-f", str(spec_loc), "-o", str(out_file), "-of", "json"]
        res = SubprocessRunner.run("offat", args, cwd=context.work_dir, timeout_seconds=context.timeout_seconds)
        data = json.loads(out_file.read_text(encoding="utf-8")) if out_file.is_file() and out_file.stat().st_size > 0 else {}
        records: list[dict[str, Any]] = [
            {
                "title": item.get("test_name", "OFFAT API Finding"),
                "description": item.get("result_details", ""),
                "severity": "high" if "bola" in str(item.get("test_name", "")).lower() else "medium",
                "url_or_component": item.get("endpoint") or context.target_identifier,
                "http_method": item.get("method"),
                "owasp_category": "API1:2023-Broken Object Level Authorization",
                "confidence": 65.0,
                "scanner_source": "offat",
            }
            for item in (data.get("results", []) if isinstance(data, dict) else [])
            if item.get("vulnerable")
        ]
        return RawScannerOutput("offat", res.exit_code, res.stdout, res.stderr, res.duration_ms, [out_file] if out_file.is_file() else [], records)


class RestlerAdapter(ScannerAdapter):
    def metadata(self) -> ScannerMetadata:
        meta = get_scanner_registry().get_tool("restler")
        assert meta is not None
        return meta

    def check_health(self) -> ScannerHealthStatus:
        return _probe("restler")

    def execute(self, context: ScanContext) -> RawScannerOutput:
        self.validate_context(context)
        spec_loc = context.auth_config.get("spec_location") or "openapi.json"
        res = DockerRunner.run(
            self.metadata().binary_or_image,
            ["--restler_grammar", str(spec_loc)],
            work_dir=context.work_dir,
            network_mode="bridge",
            timeout_seconds=context.timeout_seconds,
        )
        return RawScannerOutput("restler", res.exit_code, res.stdout, res.stderr, res.duration_ms, [], [])


class InqlAdapter(ScannerAdapter):
    def metadata(self) -> ScannerMetadata:
        return ScannerMetadata("inql", "InQL GraphQL", "api", "subprocess", "inql", ("--help",), priority=35)

    def check_health(self) -> ScannerHealthStatus:
        resolved = SubprocessRunner.resolve_binary("inql")
        return ScannerHealthStatus(
            name="inql",
            display_name="InQL GraphQL",
            category="api",
            execution_mode="subprocess",
            binary_or_image="inql",
            available=bool(resolved),
            status="ready" if resolved else "missing",
            message=f"Resolved at {resolved}" if resolved else "Executable 'inql' not found on PATH.",
        )

    def execute(self, context: ScanContext) -> RawScannerOutput:
        self.validate_context(context)
        out_dir = context.work_dir / "inql_out"
        out_dir.mkdir(exist_ok=True)
        res = SubprocessRunner.run("inql", ["-t", context.target_identifier, "-o", str(out_dir)], cwd=context.work_dir, timeout_seconds=context.timeout_seconds)
        return RawScannerOutput("inql", res.exit_code, res.stdout, res.stderr, res.duration_ms, [], [])
