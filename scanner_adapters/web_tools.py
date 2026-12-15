"""Real external Web, SAST, TLS, and Secrets scanner adapters."""

import json
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import defusedxml.ElementTree as ET
import httpx

from core.config import get_settings
from core.exceptions import ScannerExecutionError
from core.proxy_support import is_proxy_reachable, resolve_effective_proxy
from scanner_adapters.burp_parser import parse_burp_rest_issues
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
        proxy_url = resolve_effective_proxy(context.auth_config.get("proxy_url"))
        if proxy_url and is_proxy_reachable(proxy_url)[0]:
            args.extend(["-p", proxy_url])
        if context.profile == "quick":
            args.extend(["-m", "xss,http_headers,cookieflags,backup"])
        res = SubprocessRunner.run("wapiti", args, cwd=context.work_dir, timeout_seconds=context.timeout_seconds)
        data = json.loads(out_file.read_text(encoding="utf-8")) if out_file.is_file() and out_file.stat().st_size > 0 else {}
        classifications = data.get("classifications", {}) or {}
        cwe_hints = {
            "Reflected Cross Site Scripting": "CWE-79",
            "Stored Cross Site Scripting": "CWE-79",
            "Clickjacking Protection": "CWE-1021",
            "HttpOnly Flag cookie": "CWE-1004",
            "Secure Flag cookie": "CWE-614",
            "MIME Type Confusion": "CWE-16",
            "SQL Injection": "CWE-89",
        }
        records: list[dict[str, Any]] = []
        for bucket in ("vulnerabilities", "anomalies"):
            for cat, items in (data.get(bucket, {}) or {}).items():
                cls_info = classifications.get(cat, {}) or {}
                for item in items:
                    level = int(item.get("level", 1) or 1)
                    sev = "high" if level >= 3 else ("medium" if level == 2 else "low")
                    if "Cross Site Scripting" in cat:
                        sev = "high"
                    elif "HttpOnly" in cat or "Secure Flag" in cat or "Clickjacking" in cat:
                        sev = "medium"
                    path_part = item.get("path") or ""
                    full_url = f"{context.target_identifier.rstrip('/')}{path_part}" if path_part.startswith("/") else context.target_identifier
                    records.append(
                        {
                            "title": cat,
                            "description": item.get("info") or cls_info.get("desc") or cat,
                            "severity": sev,
                            "url_or_component": full_url,
                            "http_method": item.get("method"),
                            "parameter": item.get("parameter"),
                            "cwe": cwe_hints.get(cat),
                            "reproduction_steps": item.get("curl_command") or item.get("http_request"),
                            "actual_result": item.get("info"),
                            "remediation": cls_info.get("sol"),
                            "references": list((cls_info.get("ref") or {}).values()),
                            "confidence": 75.0,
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
        port_args = (
            ["-p", str(parsed.port)]
            if (parsed.port and context.profile == "quick")
            else ["--top-ports", "100" if context.profile == "quick" else "1000"]
        )
        args = ["-sV", "-Pn", *port_args, "-oX", str(out_file), host]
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
        settings = get_settings()
        if settings.zap_api_url:
            params = {"apikey": settings.zap_api_key} if settings.zap_api_key else {}
            try:
                resp = httpx.get(
                    f"{settings.zap_api_url.rstrip('/')}/JSON/core/view/version/",
                    params=params,
                    timeout=1.5,
                )
                if resp.is_success:
                    ver = resp.json().get("version", "unknown")
                    return ScannerHealthStatus(
                        name="zap",
                        display_name="OWASP ZAP",
                        category="web",
                        execution_mode="docker",
                        binary_or_image=settings.zap_api_url,
                        available=True,
                        status="ready",
                        version=f"OWASP ZAP {ver}",
                        message=f"REST API & Proxy active at {settings.zap_api_url}",
                    )
                return ScannerHealthStatus(
                    name="zap",
                    display_name="OWASP ZAP",
                    category="web",
                    execution_mode="docker",
                    binary_or_image=settings.zap_api_url,
                    available=False,
                    status="error",
                    message=f"ZAP API returned HTTP {resp.status_code}",
                )
            except Exception as exc:
                return ScannerHealthStatus(
                    name="zap",
                    display_name="OWASP ZAP",
                    category="web",
                    execution_mode="docker",
                    binary_or_image=settings.zap_api_url,
                    available=False,
                    status="docker_unavailable",
                    message=f"ZAP API unreachable at {settings.zap_api_url}: {exc}",
                )
        return _probe_from_registry("zap")

    def _execute_via_api(self, context: ScanContext) -> RawScannerOutput:
        settings = get_settings()
        assert settings.zap_api_url
        base = settings.zap_api_url.rstrip("/")
        key_params = {"apikey": settings.zap_api_key} if settings.zap_api_key else {}
        started = time.perf_counter()

        with httpx.Client(timeout=30.0) as client:
            # 1. Seed target URL in ZAP Sites tree
            client.get(f"{base}/JSON/core/action/accessUrl/", params={**key_params, "url": context.target_identifier, "followRedirects": "true"})

            # 2. Run ZAP Spider to crawl all reachable endpoints
            spider_resp = client.get(
                f"{base}/JSON/spider/action/scan/",
                params={**key_params, "url": context.target_identifier, "recurse": "true"},
            )
            spider_resp.raise_for_status()
            spider_id = spider_resp.json().get("scan", "0")
            deadline = time.monotonic() + min(context.timeout_seconds, 180)
            while time.monotonic() < deadline:
                st = client.get(f"{base}/JSON/spider/view/status/", params={**key_params, "scanId": spider_id}).json()
                if int(st.get("status", 0)) >= 100:
                    break
                time.sleep(1.0)

            crawled_urls = client.get(
                f"{base}/JSON/spider/view/results/",
                params={**key_params, "scanId": spider_id},
            ).json().get("results", [])

            # 3. Passive scan drain or Active Scan depending on profile
            if context.profile in {"standard", "deep"}:
                ascan_resp = client.get(
                    f"{base}/JSON/ascan/action/scan/",
                    params={**key_params, "url": context.target_identifier, "recurse": "true"},
                )
                if ascan_resp.is_success:
                    ascan_id = ascan_resp.json().get("scan", "0")
                    ascan_deadline = time.monotonic() + min(context.timeout_seconds, 300)
                    while time.monotonic() < ascan_deadline:
                        st = client.get(f"{base}/JSON/ascan/view/status/", params={**key_params, "scanId": ascan_id}).json()
                        if int(st.get("status", 0)) >= 100:
                            break
                        time.sleep(1.5)
            else:
                pscan_deadline = time.monotonic() + 15
                while time.monotonic() < pscan_deadline:
                    rem = client.get(f"{base}/JSON/pscan/view/recordsToScan/", params=key_params).json()
                    if int(rem.get("recordsToScan", 0)) == 0:
                        break
                    time.sleep(0.5)

            alerts = client.get(
                f"{base}/JSON/core/view/alerts/",
                params={**key_params, "baseurl": context.target_identifier, "start": "0", "count": "500"},
            ).json().get("alerts", [])

            out_file = context.work_dir / "zap_report.json"
            report_payload = {"crawled_urls": crawled_urls, "alerts": alerts}
            out_file.write_text(json.dumps(report_payload, indent=2), encoding="utf-8")

            records: list[dict[str, Any]] = [
                {
                    "asset_kind": "endpoint",
                    "identifier": u,
                    "method": "GET",
                    "source": "zap_spider",
                }
                for u in crawled_urls
            ]
            risk_map = {"High": "high", "Medium": "medium", "Low": "low", "Informational": "informational"}
            for alert in alerts:
                sev = risk_map.get(str(alert.get("risk", "Low")), "low")
                msg_id = alert.get("messageId")
                req_text = None
                if msg_id:
                    try:
                        msg = client.get(f"{base}/JSON/core/view/message/", params={**key_params, "id": msg_id}).json().get("message", {})
                        req_text = f"{msg.get('requestHeader', '')}\n{msg.get('requestBody', '')}".strip() or None
                    except Exception:
                        req_text = None
                records.append(
                    {
                        "title": alert.get("name") or alert.get("alert", "ZAP Alert"),
                        "description": alert.get("description") or alert.get("alert", ""),
                        "severity": sev,
                        "url_or_component": alert.get("url") or context.target_identifier,
                        "http_method": alert.get("method"),
                        "parameter": alert.get("param") or None,
                        "cwe": f"CWE-{alert['cweid']}" if alert.get("cweid") and str(alert["cweid"]) != "-1" else None,
                        "reproduction_steps": req_text,
                        "actual_result": alert.get("evidence") or None,
                        "remediation": alert.get("solution"),
                        "references": [r for r in str(alert.get("reference", "")).splitlines() if r.strip()],
                        "confidence": 75.0 if str(alert.get("confidence", "")).lower() in {"high", "confirmed"} else 65.0,
                        "scanner_source": "zap",
                    }
                )

        elapsed_ms = int((time.perf_counter() - started) * 1000)
        return RawScannerOutput("zap", 0, json.dumps({"crawled_count": len(crawled_urls), "alerts_count": len(alerts)}), "", elapsed_ms, [out_file], records)

    def execute(self, context: ScanContext) -> RawScannerOutput:
        self.validate_context(context)
        settings = get_settings()
        if settings.zap_api_url:
            return self._execute_via_api(context)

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
            resp = httpx.get(f"{settings.burp_api_url.rstrip('/')}/v0.1/", timeout=1.5)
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
            raise ScannerExecutionError("Burp Suite licensed API is not configured (BURP_API_URL, BURP_API_KEY).")
        base = settings.burp_api_url.rstrip("/")
        headers = {"Authorization": settings.burp_api_key}
        started = time.perf_counter()

        with httpx.Client(headers=headers, timeout=30.0) as client:
            start_resp = client.post(f"{base}/v0.1/scan", json={"urls": [context.target_identifier]})
            start_resp.raise_for_status()

            location = start_resp.headers.get("Location") or ""
            task_id = location.rstrip("/").split("/")[-1] if location else None
            if not task_id and start_resp.text.strip().startswith("{"):
                task_id = str(start_resp.json().get("task_id") or "")

            scan_payload: dict[str, Any] = {}
            if task_id:
                deadline = time.monotonic() + min(context.timeout_seconds, 300)
                while time.monotonic() < deadline:
                    poll = client.get(f"{base}/v0.1/scan/{task_id}")
                    if poll.is_success:
                        scan_payload = poll.json()
                        status = str(scan_payload.get("scan_status", "")).lower()
                        if status in {"succeeded", "failed", "cancelled"}:
                            break
                    time.sleep(2.0)

        out_file = context.work_dir / "burp_report.json"
        out_file.write_text(json.dumps(scan_payload or {"raw": start_resp.text}, indent=2), encoding="utf-8")
        records = parse_burp_rest_issues(scan_payload, context.target_identifier)
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        return RawScannerOutput("burp", 0, json.dumps(scan_payload), "", elapsed_ms, [out_file], records)
