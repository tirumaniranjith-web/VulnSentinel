"""Built-in pure-Python Web Crawler & HTTP Security Audit (works without external binaries)."""

import re
import time
from collections import deque
from typing import Any
from urllib.parse import parse_qs, urlencode, urljoin, urlparse, urlunparse

import httpx

from core.proxy_support import is_proxy_reachable, resolve_effective_proxy
from scanner_adapters.base import (
    RawScannerOutput,
    ScanContext,
    ScannerAdapter,
    ScannerHealthStatus,
    ScannerMetadata,
)

LINK_RE = re.compile(r"""(?:href|src|action)\s*=\s*["']([^"'#]+)["']""", re.IGNORECASE)
INPUT_NAME_RE = re.compile(r"""<input[^>]+name\s*=\s*["']([^"']+)["']""", re.IGNORECASE)


class BuiltinWebAuditAdapter(ScannerAdapter):
    """Pure-Python httpx crawler & passive/safe-probe web vulnerability scanner."""

    def metadata(self) -> ScannerMetadata:
        return ScannerMetadata(
            name="builtin_web",
            display_name="VulnSentinel Web Crawler & HTTP Audit",
            category="web",
            execution_mode="subprocess",
            binary_or_image="python-httpx",
            priority=0,
        )

    def check_health(self) -> ScannerHealthStatus:
        return ScannerHealthStatus(
            name="builtin_web",
            display_name="VulnSentinel Web Crawler & HTTP Audit",
            category="web",
            execution_mode="subprocess",
            binary_or_image="python-httpx",
            available=True,
            status="ready",
            version="Built-in Python httpx",
            message="Always available natively in Python",
        )

    def execute(self, context: ScanContext) -> RawScannerOutput:
        self.validate_context(context)
        started = time.perf_counter()
        base_url = context.target_identifier
        parsed_base = urlparse(base_url)
        max_urls = 15 if context.profile == "quick" else (40 if context.profile == "deep" else 25)

        proxy_url = resolve_effective_proxy(context.auth_config.get("proxy_url"))
        effective_proxy = proxy_url if (proxy_url and is_proxy_reachable(proxy_url)[0]) else None

        visited: set[str] = set()
        queue: deque[str] = deque([base_url])
        for seed in ("/robots.txt", "/sitemap.xml", "/.env", "/.git/HEAD", "/backup/"):
            queue.append(urljoin(base_url, seed))

        records: list[dict[str, Any]] = []
        raw_log_lines: list[str] = []
        headers = dict(context.auth_config.get("headers") or {})

        with httpx.Client(
            follow_redirects=True,
            timeout=10.0,
            verify=False,
            proxy=effective_proxy,
            headers=headers,
        ) as client:
            while queue and len(visited) < max_urls:
                url = queue.popleft()
                if url in visited:
                    continue
                p_url = urlparse(url)
                if p_url.netloc != parsed_base.netloc:
                    continue
                visited.add(url)

                try:
                    resp = client.get(url)
                except Exception as exc:
                    raw_log_lines.append(f"ERR {url}: {exc}")
                    continue

                raw_log_lines.append(f"{resp.status_code} GET {url} ({len(resp.content)}B)")
                if resp.status_code < 400:
                    records.append(
                        {
                            "asset_kind": "endpoint",
                            "identifier": str(resp.url),
                            "method": "GET",
                            "source": "builtin_web",
                        }
                    )

                # Analyze primary target & HTML responses
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                content_type = hdrs.get("content-type", "")
                if resp.status_code == 200 and url == base_url:
                    if url.startswith("http://"):
                        records.append(
                            {
                                "title": "Unencrypted HTTP Transport",
                                "description": f"{url} is served over unencrypted HTTP without TLS.",
                                "severity": "medium",
                                "url_or_component": url,
                                "cwe": "CWE-319",
                                "remediation": "Enforce HTTPS with TLS 1.2+ and redirect all HTTP traffic.",
                                "confidence": 90.0,
                                "scanner_source": "builtin_web",
                            }
                        )
                    if "content-security-policy" not in hdrs:
                        records.append(
                            {
                                "title": "Content Security Policy (CSP) Header Not Set",
                                "description": "Response omits Content-Security-Policy header, weakening XSS defense-in-depth.",
                                "severity": "medium",
                                "url_or_component": url,
                                "cwe": "CWE-693",
                                "remediation": "Configure a restrictive Content-Security-Policy header.",
                                "confidence": 85.0,
                                "scanner_source": "builtin_web",
                            }
                        )
                    if "x-frame-options" not in hdrs and "frame-ancestors" not in hdrs.get("content-security-policy", "").lower():
                        records.append(
                            {
                                "title": "Missing Anti-clickjacking Header",
                                "description": "Response lacks X-Frame-Options and CSP frame-ancestors.",
                                "severity": "medium",
                                "url_or_component": url,
                                "cwe": "CWE-1021",
                                "remediation": "Set X-Frame-Options: DENY or SAMEORIGIN and CSP frame-ancestors.",
                                "confidence": 85.0,
                                "scanner_source": "builtin_web",
                            }
                        )
                    if hdrs.get("x-content-type-options", "").lower() != "nosniff":
                        records.append(
                            {
                                "title": "X-Content-Type-Options Header Missing",
                                "description": "Response omits X-Content-Type-Options: nosniff.",
                                "severity": "low",
                                "url_or_component": url,
                                "cwe": "CWE-16",
                                "remediation": "Set X-Content-Type-Options: nosniff on all responses.",
                                "confidence": 85.0,
                                "scanner_source": "builtin_web",
                            }
                        )
                    if "server" in hdrs:
                        records.append(
                            {
                                "title": "Server Version Banner Exposed",
                                "description": f"Server header discloses '{hdrs['server']}'.",
                                "severity": "informational",
                                "url_or_component": url,
                                "cwe": "CWE-200",
                                "confidence": 90.0,
                                "scanner_source": "builtin_web",
                            }
                        )
                    for set_cookie in resp.headers.get_list("set-cookie"):
                        low_c = set_cookie.lower()
                        if "httponly" not in low_c:
                            records.append(
                                {
                                    "title": "Cookie No HttpOnly Flag",
                                    "description": f"Set-Cookie header lacks HttpOnly: {set_cookie.split(';')[0]}",
                                    "severity": "medium",
                                    "url_or_component": url,
                                    "cwe": "CWE-1004",
                                    "confidence": 85.0,
                                    "scanner_source": "builtin_web",
                                }
                            )
                        if "secure" not in low_c:
                            records.append(
                                {
                                    "title": "Cookie Missing Secure Flag",
                                    "description": f"Set-Cookie header lacks Secure flag: {set_cookie.split(';')[0]}",
                                    "severity": "medium",
                                    "url_or_component": url,
                                    "cwe": "CWE-614",
                                    "confidence": 85.0,
                                    "scanner_source": "builtin_web",
                                }
                            )

                if hdrs.get("access-control-allow-origin") == "*" and hdrs.get("access-control-allow-credentials", "").lower() == "true":
                    records.append(
                        {
                            "title": "Permissive CORS Misconfiguration",
                            "description": "Wildcard Access-Control-Allow-Origin paired with Allow-Credentials: true.",
                            "severity": "high",
                            "url_or_component": url,
                            "cwe": "CWE-942",
                            "confidence": 85.0,
                            "scanner_source": "builtin_web",
                        }
                    )

                # Enqueue discovered links & test reflected input parameters safely
                if "html" in content_type.lower() and resp.status_code < 400:
                    for rel in LINK_RE.findall(resp.text):
                        joined = urljoin(str(resp.url), rel)
                        if urlparse(joined).netloc == parsed_base.netloc and joined not in visited:
                            queue.append(joined)
                    input_names = INPUT_NAME_RE.findall(resp.text)
                    for param in input_names[:4]:
                        probe_val = "vsProbe7391<vsTag>"
                        parsed_form = urlparse(str(resp.url))
                        qs = parse_qs(parsed_form.query)
                        qs[param] = [probe_val]
                        probe_url = urlunparse(parsed_form._replace(query=urlencode(qs, doseq=True)))
                        try:
                            probe_resp = client.get(probe_url)
                            if probe_val in probe_resp.text:
                                records.append(
                                    {
                                        "title": "Reflected Cross Site Scripting",
                                        "description": f"Unencoded input marker reflected in response via parameter '{param}'.",
                                        "severity": "high",
                                        "url_or_component": str(resp.url),
                                        "http_method": "GET",
                                        "parameter": param,
                                        "cwe": "CWE-79",
                                        "reproduction_steps": f"GET {probe_url}",
                                        "actual_result": f"Marker '{probe_val}' echoed unescaped in HTML body.",
                                        "remediation": "Apply context-aware HTML output encoding and Content-Security-Policy.",
                                        "confidence": 80.0,
                                        "scanner_source": "builtin_web",
                                    }
                                )
                        except Exception:
                            pass

        elapsed_ms = int((time.perf_counter() - started) * 1000)
        return RawScannerOutput(
            scanner_name="builtin_web",
            exit_code=0,
            stdout="\n".join(raw_log_lines),
            stderr="",
            duration_ms=elapsed_ms,
            artifact_paths=[],
            parsed_records=records,
        )
