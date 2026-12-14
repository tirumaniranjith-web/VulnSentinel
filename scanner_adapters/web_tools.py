"""Real external Web, SAST, TLS, and Secrets scanner adapters."""

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import defusedxml.ElementTree as ET
import httpx

from core.config import get_settings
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


def _probe_from_registry(name: str) -> ScannerHealthStatus:
    registry = get_scanner_registry()
    meta = registry.get_tool(name)
    assert meta is not None
    return registry.probe_tool(meta)


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    records: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if line:
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return records


class NucleiAdapter(ScannerAdapter):
    def metadata(self) -> ScannerMetadata:
        meta = get_scanner_registry().get_tool("nuclei")
        assert meta is not None
        return meta

    def check_health(self) -> ScannerHealthStatus:
        return _probe_from_registry("nuclei")

    def execute(self, context: ScanContext) -> RawScannerOutput:
        self.validate_context(context)
        out_file = context.work_dir / "nuclei.jsonl"
        args = ["-u", context.target_identifier, "-jsonl", "-o", str(out_file), "-silent"]
        if context.profile == "quick":
            args.extend(["-severity", "critical,high"])
        for k, v in context.auth_config.get("headers", {}).items():
            args.extend(["-H", f"{k}: {v}"])

        res = SubprocessRunner.run("nuclei", args, cwd=context.work_dir, timeout_seconds=context.timeout_seconds)
        raw_items = _read_jsonl(out_file)
        records = [
            {
                "title": item.get("info", {}).get("name") or item.get("template-id", "Nuclei Finding"),
                "description": item.get("info", {}).get("description") or item.get("matched-at", ""),
                "severity": str(item.get("info", {}).get("severity", "medium")).lower(),
                "url_or_component": item.get("matched-at") or context.target_identifier,
                "cwe": (item.get("info", {}).get("classification", {}).get("cwe-id") or [None])[0],
                "cve": (item.get("info", {}).get("classification", {}).get("cve-id") or [None])[0],
                "confidence": 65.0,
                "scanner_source": "nuclei",
            }
            for item in raw_items
        ]
        return RawScannerOutput(
            scanner_name="nuclei",
            exit_code=res.exit_code,
            stdout=res.stdout,
            stderr=res.stderr,
            duration_ms=res.duration_ms,
            artifact_paths=[out_file] if out_file.is_file() else [],
            parsed_records=records,
        )


class KatanaAdapter(ScannerAdapter):
    def metadata(self) -> ScannerMetadata:
        return ScannerMetadata("katana", "Katana", "web", "subprocess", "katana", ("-version",), priority=21)

    def check_health(self) -> ScannerHealthStatus:
        return _probe_from_registry("katana")

    def execute(self, context: ScanContext) -> RawScannerOutput:
        self.validate_context(context)
        out_file = context.work_dir / "katana.jsonl"
        depth = "2" if context.profile == "quick" else ("4" if context.profile == "deep" else "3")
        args = ["-u", context.target_identifier, "-d", depth, "-jc", "-jsonl", "-o", str(out_file), "-silent"]
        res = SubprocessRunner.run("katana", args, cwd=context.work_dir, timeout_seconds=context.timeout_seconds)
        items = _read_jsonl(out_file)
        records = [
            {
                "asset_kind": "endpoint",
                "identifier": item.get("request", {}).get("endpoint") or item.get("endpoint", ""),
                "method": item.get("request", {}).get("method", "GET"),
            }
            for item in items
            if item.get("request", {}).get("endpoint") or item.get("endpoint")
        ]
        return RawScannerOutput(
            scanner_name="katana",
            exit_code=res.exit_code,
            stdout=res.stdout,
            stderr=res.stderr,
            duration_ms=res.duration_ms,
            artifact_paths=[out_file] if out_file.is_file() else [],
            parsed_records=records,
        )


class DalfoxAdapter(ScannerAdapter):
    def metadata(self) -> ScannerMetadata:
        meta = get_scanner_registry().get_tool("dalfox")
        assert meta is not None
        return meta

    def check_health(self) -> ScannerHealthStatus:
        return _probe_from_registry("dalfox")

    def execute(self, context: ScanContext) -> RawScannerOutput:
        self.validate_context(context)
        out_file = context.work_dir / "dalfox.json"
        args = ["url", context.target_identifier, "--format", "json", "-o", str(out_file), "--silence"]
        if context.profile == "quick":
            args.append("--only-discovery")
        res = SubprocessRunner.run("dalfox", args, cwd=context.work_dir, timeout_seconds=context.timeout_seconds)
        raw = json.loads(out_file.read_text(encoding="utf-8")) if out_file.is_file() and out_file.stat().st_size > 0 else []
        records = [
            {
                "title": f"Cross-Site Scripting ({item.get('type', 'XSS')})",
                "description": item.get("evidence") or "Dalfox detected reflected/DOM XSS payload execution.",
                "severity": "high" if str(item.get("severity", "")).lower() in {"high", "critical"} else "medium",
                "url_or_component": item.get("data") or context.target_identifier,
                "parameter": item.get("param"),
                "cwe": "CWE-79",
                "owasp_category": "A03:2021-Injection",
                "confidence": 75.0,
                "scanner_source": "dalfox",
            }
            for item in (raw if isinstance(raw, list) else [])
        ]
        return RawScannerOutput("dalfox", res.exit_code, res.stdout, res.stderr, res.duration_ms, [out_file] if out_file.is_file() else [], records)


class ArjunAdapter(ScannerAdapter):
    def metadata(self) -> ScannerMetadata:
        meta = get_scanner_registry().get_tool("arjun")
        assert meta is not None
        return meta

    def check_health(self) -> ScannerHealthStatus:
        return _probe_from_registry("arjun")

    def execute(self, context: ScanContext) -> RawScannerOutput:
        self.validate_context(context)
        out_file = context.work_dir / "arjun.json"
        args = ["-u", context.target_identifier, "-oJ", str(out_file)]
        res = SubprocessRunner.run("arjun", args, cwd=context.work_dir, timeout_seconds=context.timeout_seconds)
        data = json.loads(out_file.read_text(encoding="utf-8")) if out_file.is_file() and out_file.stat().st_size > 0 else {}
        records = [
            {
                "title": "Hidden HTTP Parameters Discovered",
                "description": f"Arjun discovered undocumented parameters: {', '.join(params)}",
                "severity": "informational",
                "url_or_component": endpoint,
                "parameter": ", ".join(params[:10]),
                "confidence": 70.0,
                "scanner_source": "arjun",
            }
            for endpoint, params in (data.items() if isinstance(data, dict) else [])
            if params
        ]
        return RawScannerOutput("arjun", res.exit_code, res.stdout, res.stderr, res.duration_ms, [out_file] if out_file.is_file() else [], records)


class FfufAdapter(ScannerAdapter):
    def metadata(self) -> ScannerMetadata:
        meta = get_scanner_registry().get_tool("ffuf")
        assert meta is not None
        return meta

    def check_health(self) -> ScannerHealthStatus:
        return _probe_from_registry("ffuf")

    def execute(self, context: ScanContext) -> RawScannerOutput:
        self.validate_context(context)
        wordlist = Path(context.auth_config.get("wordlist", "/usr/share/wordlists/common.txt"))
        out_file = context.work_dir / "ffuf.json"
        target_fuzz = context.target_identifier.rstrip("/") + "/FUZZ"
        args = ["-u", target_fuzz, "-w", str(wordlist), "-of", "json", "-o", str(out_file), "-s"]
        res = SubprocessRunner.run("ffuf", args, cwd=context.work_dir, timeout_seconds=context.timeout_seconds)
        data = json.loads(out_file.read_text(encoding="utf-8")) if out_file.is_file() and out_file.stat().st_size > 0 else {}
        records = [
            {
                "title": f"Exposed Path Discovered ({item.get('status')})",
                "description": f"ffuf discovered content at {item.get('url')} (HTTP {item.get('status')}, length {item.get('length')}).",
                "severity": "medium" if any(k in str(item.get("url", "")).lower() for k in ("admin", "backup", ".git", "env")) else "informational",
                "url_or_component": item.get("url"),
                "cwe": "CWE-538",
                "confidence": 65.0,
                "scanner_source": "ffuf",
            }
            for item in data.get("results", [])
        ]
        return RawScannerOutput("ffuf", res.exit_code, res.stdout, res.stderr, res.duration_ms, [out_file] if out_file.is_file() else [], records)


class WapitiAdapter(ScannerAdapter):
    def metadata(self) -> ScannerMetadata:
        meta = get_scanner_registry().get_tool("wapiti")
        assert meta is not None
        return meta

    def check_health(self) -> ScannerHealthStatus:
        return _probe_from_registry("wapiti")

    def execute(self, context: ScanContext) -> RawScannerOutput:
        self.validate_context(context)
        out_file = context.work_dir / "wapiti.json"
        args = ["-u", context.target_identifier, "-f", "json", "-o", str(out_file), "--flush-session"]
        if context.profile == "quick":
            args.extend(["-m", "xss,sql,htaccess"])
        res = SubprocessRunner.run("wapiti", args, cwd=context.work_dir, timeout_seconds=context.timeout_seconds)
        data = json.loads(out_file.read_text(encoding="utf-8")) if out_file.is_file() and out_file.stat().st_size > 0 else {}
        records: list[dict[str, Any]] = []
        for cat, items in (data.get("vulnerabilities", {}) or {}).items():
            for item in items:
                records.append(
                    {
                        "title": cat,
                        "description": item.get("info", cat),
                        "severity": "high" if item.get("level", 1) >= 3 else "medium",
                        "url_or_component": item.get("path") or context.target_identifier,
                        "http_method": item.get("method"),
                        "parameter": item.get("parameter"),
                        "confidence": 65.0,
                        "scanner_source": "wapiti",
                    }
                )
        return RawScannerOutput("wapiti", res.exit_code, res.stdout, res.stderr, res.duration_ms, [out_file] if out_file.is_file() else [], records)


class NmapAdapter(ScannerAdapter):
    def metadata(self) -> ScannerMetadata:
        meta = get_scanner_registry().get_tool("nmap")
        assert meta is not None
        return meta

    def check_health(self) -> ScannerHealthStatus:
        return _probe_from_registry("nmap")

    def execute(self, context: ScanContext) -> RawScannerOutput:
        self.validate_context(context)
        parsed = urlparse(context.target_identifier)
        host = parsed.hostname or context.target_identifier
        out_file = context.work_dir / "nmap.xml"
        args = ["-sV", "-Pn", "--top-ports", "100" if context.profile == "quick" else "1000", "-oX", str(out_file), host]
        res = SubprocessRunner.run("nmap", args, cwd=context.work_dir, timeout_seconds=context.timeout_seconds)
        records: list[dict[str, Any]] = []
        if out_file.is_file() and out_file.stat().st_size > 0:
            root = ET.fromstring(out_file.read_text(encoding="utf-8", errors="replace"))
            for port in root.findall(".//port"):
                state = port.find("state")
                if state is not None and state.attrib.get("state") == "open":
                    svc = port.find("service")
                    svc_name = svc.attrib.get("name", "unknown") if svc is not None else "unknown"
                    records.append(
                        {
                            "title": f"Open Network Service: {port.attrib.get('portid')}/{port.attrib.get('protocol')} ({svc_name})",
                            "description": f"Service {svc_name} exposed on {host}:{port.attrib.get('portid')}.",
                            "severity": "informational",
                            "url_or_component": f"{host}:{port.attrib.get('portid')}",
                            "confidence": 85.0,
                            "scanner_source": "nmap",
                        }
                    )
        return RawScannerOutput("nmap", res.exit_code, res.stdout, res.stderr, res.duration_ms, [out_file] if out_file.is_file() else [], records)


class SemgrepAdapter(ScannerAdapter):
    def metadata(self) -> ScannerMetadata:
        meta = get_scanner_registry().get_tool("semgrep")
        assert meta is not None
        return meta

    def check_health(self) -> ScannerHealthStatus:
        return _probe_from_registry("semgrep")

    def execute(self, context: ScanContext) -> RawScannerOutput:
        self.validate_context(context)
        source_dir = context.auth_config.get("source_path") or context.target_identifier
        out_file = context.work_dir / "semgrep.json"
        args = ["scan", "--config", "auto", "--json", "--output", str(out_file), str(source_dir)]
        res = SubprocessRunner.run("semgrep", args, cwd=context.work_dir, timeout_seconds=context.timeout_seconds)
        data = json.loads(out_file.read_text(encoding="utf-8")) if out_file.is_file() and out_file.stat().st_size > 0 else {}
        records = [
            {
                "title": r.get("check_id", "Semgrep SAST Finding"),
                "description": r.get("extra", {}).get("message", ""),
                "severity": "high" if str(r.get("extra", {}).get("severity", "")).upper() == "ERROR" else "medium",
                "url_or_component": f"{r.get('path')}:{r.get('start', {}).get('line')}",
                "cwe": (r.get("extra", {}).get("metadata", {}).get("cwe") or [None])[0],
                "confidence": 70.0,
                "scanner_source": "semgrep",
            }
            for r in data.get("results", [])
        ]
        return RawScannerOutput("semgrep", res.exit_code, res.stdout, res.stderr, res.duration_ms, [out_file] if out_file.is_file() else [], records)


class GitleaksAdapter(ScannerAdapter):
    def metadata(self) -> ScannerMetadata:
        meta = get_scanner_registry().get_tool("gitleaks")
        assert meta is not None
        return meta

    def check_health(self) -> ScannerHealthStatus:
        return _probe_from_registry("gitleaks")

    def execute(self, context: ScanContext) -> RawScannerOutput:
        self.validate_context(context)
        source_dir = context.auth_config.get("source_path") or context.target_identifier
        out_file = context.work_dir / "gitleaks.json"
        args = ["detect", "--source", str(source_dir), "--report-format", "json", "--report-path", str(out_file), "--no-git"]
        res = SubprocessRunner.run("gitleaks", args, cwd=context.work_dir, timeout_seconds=context.timeout_seconds)
        items = json.loads(out_file.read_text(encoding="utf-8")) if out_file.is_file() and out_file.stat().st_size > 0 else []
        records = [
            {
                "title": f"Hardcoded Secret Detected ({item.get('RuleID', 'secret')})",
                "description": f"Potential secret found in {item.get('File')}:{item.get('StartLine')}.",
                "severity": "high",
                "url_or_component": f"{item.get('File')}:{item.get('StartLine')}",
                "cwe": "CWE-798",
                "confidence": 75.0,
                "scanner_source": "gitleaks",
            }
            for item in (items if isinstance(items, list) else [])
        ]
        return RawScannerOutput("gitleaks", res.exit_code, res.stdout, res.stderr, res.duration_ms, [out_file] if out_file.is_file() else [], records)


class TrivyAdapter(ScannerAdapter):
    def metadata(self) -> ScannerMetadata:
        meta = get_scanner_registry().get_tool("trivy")
        assert meta is not None
        return meta

    def check_health(self) -> ScannerHealthStatus:
        return _probe_from_registry("trivy")

    def execute(self, context: ScanContext) -> RawScannerOutput:
        self.validate_context(context)
        source_dir = context.auth_config.get("source_path") or context.target_identifier
        out_file = context.work_dir / "trivy.json"
        args = ["fs", "--format", "json", "--output", str(out_file), str(source_dir)]
        res = SubprocessRunner.run("trivy", args, cwd=context.work_dir, timeout_seconds=context.timeout_seconds)
        data = json.loads(out_file.read_text(encoding="utf-8")) if out_file.is_file() and out_file.stat().st_size > 0 else {}
        records: list[dict[str, Any]] = []
        for result in data.get("Results", []):
            for vuln in result.get("Vulnerabilities", []) or []:
                records.append(
                    {
                        "title": f"{vuln.get('VulnerabilityID')}: {vuln.get('PkgName')} {vuln.get('InstalledVersion')}",
                        "description": vuln.get("Title") or vuln.get("Description", ""),
                        "severity": str(vuln.get("Severity", "medium")).lower(),
                        "url_or_component": f"{result.get('Target')} ({vuln.get('PkgName')})",
                        "cve": vuln.get("VulnerabilityID"),
                        "remediation": f"Upgrade {vuln.get('PkgName')} to {vuln.get('FixedVersion')}" if vuln.get("FixedVersion") else None,
                        "confidence": 85.0,
                        "scanner_source": "trivy",
                    }
                )
        return RawScannerOutput("trivy", res.exit_code, res.stdout, res.stderr, res.duration_ms, [out_file] if out_file.is_file() else [], records)


class ZapAdapter(ScannerAdapter):
    def metadata(self) -> ScannerMetadata:
        meta = get_scanner_registry().get_tool("zap")
        assert meta is not None
        return meta

    def check_health(self) -> ScannerHealthStatus:
        return _probe_from_registry("zap")

    def execute(self, context: ScanContext) -> RawScannerOutput:
        self.validate_context(context)
        out_file = context.work_dir / "zap_report.json"
        script = "zap-full-scan.py" if context.profile == "deep" else "zap-baseline.py"
        res = DockerRunner.run(
            self.metadata().binary_or_image,
            [script, "-t", context.target_identifier, "-J", "zap_report.json"],
            work_dir=context.work_dir,
            network_mode="bridge",
            timeout_seconds=context.timeout_seconds,
        )
        data = json.loads(out_file.read_text(encoding="utf-8")) if out_file.is_file() and out_file.stat().st_size > 0 else {}
        records: list[dict[str, Any]] = []
        risk_map = {"3": "high", "2": "medium", "1": "low", "0": "informational"}
        for site in data.get("site", []):
            for alert in site.get("alerts", []):
                records.append(
                    {
                        "title": alert.get("name") or alert.get("alert", "ZAP Alert"),
                        "description": alert.get("desc", ""),
                        "severity": risk_map.get(str(alert.get("riskcode", "1")), "low"),
                        "url_or_component": (alert.get("instances") or [{}])[0].get("uri") or context.target_identifier,
                        "cwe": f"CWE-{alert['cweid']}" if alert.get("cweid") else None,
                        "remediation": alert.get("solution"),
                        "confidence": 65.0,
                        "scanner_source": "zap",
                    }
                )
        return RawScannerOutput("zap", res.exit_code, res.stdout, res.stderr, res.duration_ms, [out_file] if out_file.is_file() else [], records)


class TestsslAdapter(ScannerAdapter):
    def metadata(self) -> ScannerMetadata:
        meta = get_scanner_registry().get_tool("testssl")
        assert meta is not None
        return meta

    def check_health(self) -> ScannerHealthStatus:
        return _probe_from_registry("testssl")

    def execute(self, context: ScanContext) -> RawScannerOutput:
        self.validate_context(context)
        out_file = context.work_dir / "testssl.json"
        res = DockerRunner.run(
            self.metadata().binary_or_image,
            ["--jsonfile", "testssl.json", context.target_identifier],
            work_dir=context.work_dir,
            network_mode="bridge",
            timeout_seconds=context.timeout_seconds,
        )
        items = json.loads(out_file.read_text(encoding="utf-8")) if out_file.is_file() and out_file.stat().st_size > 0 else []
        records = [
            {
                "title": f"TLS Issue: {item.get('id')}",
                "description": item.get("finding", ""),
                "severity": str(item.get("severity", "medium")).lower(),
                "url_or_component": context.target_identifier,
                "cwe": "CWE-326",
                "confidence": 80.0,
                "scanner_source": "testssl",
            }
            for item in (items if isinstance(items, list) else [])
            if str(item.get("severity", "")).upper() in {"HIGH", "CRITICAL", "MEDIUM"}
        ]
        return RawScannerOutput("testssl", res.exit_code, res.stdout, res.stderr, res.duration_ms, [out_file] if out_file.is_file() else [], records)


class BurpSuiteAdapter(ScannerAdapter):
    """Optional licensed Burp Suite Enterprise/REST API adapter."""

    def metadata(self) -> ScannerMetadata:
        return ScannerMetadata("burp", "Burp Suite Pro/Enterprise", "web", "subprocess", "burp-rest-api", ("--version",), priority=50)

    def check_health(self) -> ScannerHealthStatus:
        settings = get_settings()
        if not settings.burp_api_url or not settings.burp_api_key:
            return ScannerHealthStatus(
                name="burp",
                display_name="Burp Suite Pro/Enterprise",
                category="web",
                execution_mode="subprocess",
                binary_or_image="BURP_API_URL",
                available=False,
                status="missing",
                message="BURP_API_URL / BURP_API_KEY not configured.",
            )
        try:
            resp = httpx.get(f"{settings.burp_api_url.rstrip('/')}/v0.1/", timeout=5.0)
            return ScannerHealthStatus(
                name="burp",
                display_name="Burp Suite Pro/Enterprise",
                category="web",
                execution_mode="subprocess",
                binary_or_image=settings.burp_api_url,
                available=resp.status_code < 500,
                status="ready" if resp.status_code < 500 else "error",
                message=f"HTTP {resp.status_code}",
            )
        except Exception as exc:
            return ScannerHealthStatus("burp", "Burp Suite Pro/Enterprise", "web", "subprocess", settings.burp_api_url, False, "error", message=str(exc))

    def execute(self, context: ScanContext) -> RawScannerOutput:
        self.validate_context(context)
        settings = get_settings()
        if not settings.burp_api_url or not settings.burp_api_key:
            raise RuntimeError("Burp Suite licensed API is not configured.")
        resp = httpx.post(
            f"{settings.burp_api_url.rstrip('/')}/v0.1/scan",
            headers={"Authorization": settings.burp_api_key},
            json={"urls": [context.target_identifier]},
            timeout=30.0,
        )
        return RawScannerOutput("burp", 0 if resp.is_success else 1, resp.text, "", 0, [], [])
