"""Web Application Security Engine implementation (Prompt 2)."""

import re
from dataclasses import dataclass
from typing import Iterable

import httpx

from scanner_adapters.base import ScannerAdapter
from scanner_adapters.web_tools import (
    ArjunAdapter,
    BurpSuiteAdapter,
    DalfoxAdapter,
    FfufAdapter,
    GitleaksAdapter,
    KatanaAdapter,
    NmapAdapter,
    NucleiAdapter,
    SemgrepAdapter,
    TestsslAdapter,
    TrivyAdapter,
    WapitiAdapter,
    ZapAdapter,
)
from web_scanner.contracts import WebScanConfig, WebScannerEngine

JS_ENDPOINT_PATTERN = re.compile(
    r"""["']((?:https?://[^\s"'<>]+|/(?:api|v\d+|graphql|auth|admin|users)[a-zA-Z0-9_/\-{}.?=&]*))["']"""
)


def extract_js_endpoints(js_source: str) -> list[str]:
    """Extract unique API and application route paths from JavaScript bundles."""
    matches = JS_ENDPOINT_PATTERN.findall(js_source)
    return sorted({m.strip() for m in matches if len(m.strip()) > 1})


@dataclass(frozen=True, slots=True)
class BaselineComparison:
    """Controlled comparison between baseline and test HTTP responses."""

    status_changed: bool
    baseline_status: int
    test_status: int
    body_length_delta: int
    suspicious_indicator: bool


def compare_baseline_and_test_response(
    baseline: httpx.Response,
    test_response: httpx.Response,
    *,
    error_markers: Iterable[str] = ("sql syntax", "unclosed quotation", "syntax error", "traceback"),
) -> BaselineComparison:
    """Compare baseline vs probe response to reduce false positives before confirmation."""
    lowered = test_response.text.lower()
    baseline_lower = baseline.text.lower()
    new_error = any(m in lowered and m not in baseline_lower for m in error_markers)
    return BaselineComparison(
        status_changed=baseline.status_code != test_response.status_code,
        baseline_status=baseline.status_code,
        test_status=test_response.status_code,
        body_length_delta=len(test_response.content) - len(baseline.content),
        suspicious_indicator=new_error,
    )


class DefaultWebScannerEngine(WebScannerEngine):
    """Orchestrates Quick, Standard, and Deep web assessment pipelines."""

    ADAPTERS: dict[str, type[ScannerAdapter]] = {
        "zap": ZapAdapter,
        "nuclei": NucleiAdapter,
        "nmap": NmapAdapter,
        "katana": KatanaAdapter,
        "ffuf": FfufAdapter,
        "wapiti": WapitiAdapter,
        "semgrep": SemgrepAdapter,
        "dalfox": DalfoxAdapter,
        "arjun": ArjunAdapter,
        "testssl": TestsslAdapter,
        "gitleaks": GitleaksAdapter,
        "trivy": TrivyAdapter,
        "burp": BurpSuiteAdapter,
    }

    def supported_tools(self) -> list[str]:
        return sorted(self.ADAPTERS.keys())

    def build_execution_plan(self, config: WebScanConfig) -> list[str]:
        if config.selected_scanners:
            return [s for s in config.selected_scanners if s in self.ADAPTERS]
        if config.profile == "quick":
            return ["katana", "nuclei", "testssl"]
        if config.profile == "deep":
            return ["nmap", "katana", "arjun", "ffuf", "zap", "nuclei", "dalfox", "wapiti", "testssl"]
        return ["katana", "arjun", "zap", "nuclei", "dalfox", "testssl"]

    def get_adapter(self, name: str) -> ScannerAdapter:
        return self.ADAPTERS[name]()
