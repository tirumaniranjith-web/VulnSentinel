"""Central scanner tool catalog and real-time availability probing."""

from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from pathlib import Path
import time

from core.config import get_settings
from scanner_adapters.base import ScannerHealthStatus, ScannerMetadata
from scanner_adapters.docker_runner import DockerRunner
from scanner_adapters.subprocess_runner import SubprocessRunner

CATALOG_TOOLS: tuple[ScannerMetadata, ...] = (
    ScannerMetadata("builtin_web", "Built-in Web Crawler & HTTP Audit", "web", "subprocess", "python-httpx", ("--version",), priority=0),
    ScannerMetadata("zap", "OWASP ZAP", "web", "docker", "ghcr.io/zaproxy/zaproxy:stable", ("-version",), priority=1),
    ScannerMetadata("nuclei", "Nuclei", "web", "subprocess", "nuclei", ("-version",), priority=2),
    ScannerMetadata("semgrep", "Semgrep", "sast", "subprocess", "semgrep", ("--version",), priority=3),
    ScannerMetadata("dalfox", "Dalfox", "web", "subprocess", "dalfox", ("version",), priority=4),
    ScannerMetadata("arjun", "Arjun", "web", "subprocess", "arjun", ("--help",), priority=5),
    ScannerMetadata("schemathesis", "Schemathesis", "api", "subprocess", "schemathesis", ("--version",), priority=6),
    ScannerMetadata("restler", "RESTler", "api", "docker", "mcr.microsoft.com/restlerfuzzer/restler:latest", ("--help",), requires_high_impact_auth=True, priority=7),
    ScannerMetadata("mobsf", "MobSF", "mobile_android", "docker", "opensecurity/mobile-security-framework-mobsf:latest", ("--help",), priority=8),
    ScannerMetadata("frida", "Frida", "mobile_android", "subprocess", "frida", ("--version",), priority=9),
    ScannerMetadata("ghidra", "Ghidra Headless", "thick_client", "subprocess", "analyzeHeadless", ("-help",), priority=10),
    ScannerMetadata("capa", "FLARE capa", "thick_client", "subprocess", "capa", ("--version",), priority=11),
    ScannerMetadata("floss", "FLARE FLOSS", "thick_client", "subprocess", "floss", ("--version",), priority=12),
    ScannerMetadata("nmap", "Nmap", "network", "subprocess", "nmap", ("--version",), priority=20),
    ScannerMetadata("katana", "Katana", "web", "subprocess", "katana", ("-version",), priority=21),
    ScannerMetadata("ffuf", "ffuf", "web", "subprocess", "ffuf", ("-V",), requires_high_impact_auth=True, priority=22),
    ScannerMetadata("wapiti", "Wapiti", "web", "subprocess", "wapiti", ("--version",), priority=23),
    ScannerMetadata("testssl", "testssl.sh", "web", "docker", "drwetter/testssl.sh:latest", ("--version",), priority=24),
    ScannerMetadata("gitleaks", "Gitleaks", "secrets", "subprocess", "gitleaks", ("version",), priority=25),
    ScannerMetadata("trivy", "Trivy", "sast", "subprocess", "trivy", ("--version",), priority=26),
    ScannerMetadata("offat", "OFFAT", "api", "subprocess", "offat", ("--help",), priority=27),
    ScannerMetadata("jadx", "JADX", "mobile_android", "subprocess", "jadx", ("--version",), priority=28),
    ScannerMetadata("apkleaks", "APKLeaks", "mobile_android", "subprocess", "apkleaks", ("--version",), priority=29),
    ScannerMetadata("objection", "Objection", "mobile_ios", "subprocess", "objection", ("version",), priority=30),
    ScannerMetadata("winchecksec", "Winchecksec", "thick_client", "subprocess", "winchecksec", ("--help",), priority=31),
    ScannerMetadata("yara", "YARA", "thick_client", "subprocess", "yara", ("--version",), priority=32),
    ScannerMetadata("burp", "Burp Suite Pro/Enterprise", "web", "subprocess", "BURP_API_URL", ("--version",), priority=50),
)


class ScannerRegistry:
    """Maintains registered scanner metadata and performs live availability probes."""

    def __init__(self, tools: tuple[ScannerMetadata, ...] = CATALOG_TOOLS) -> None:
        self._tools: dict[str, ScannerMetadata] = {tool.name: tool for tool in tools}
        self._cached_probe: tuple[float, list[ScannerHealthStatus]] | None = None

    def list_tools(self) -> list[ScannerMetadata]:
        """Return all registered tools ordered by installation priority."""
        return sorted(self._tools.values(), key=lambda t: (t.priority, t.name))

    def get_tool(self, name: str) -> ScannerMetadata | None:
        return self._tools.get(name)

    def probe_tool(
        self,
        tool: ScannerMetadata,
        *,
        docker_status: tuple[bool, str] | None = None,
    ) -> ScannerHealthStatus:
        """Probe whether a single scanner binary, REST sidecar, or Docker image is genuinely ready."""
        settings = get_settings()

        if tool.name == "builtin_web":
            from web_scanner.builtin_http_audit import BuiltinWebAuditAdapter

            return BuiltinWebAuditAdapter().check_health()

        if tool.name == "zap" and settings.zap_api_url:
            from scanner_adapters.web_tools import ZapAdapter

            return ZapAdapter().check_health()

        if tool.name == "burp":
            from scanner_adapters.web_tools import BurpSuiteAdapter

            return BurpSuiteAdapter().check_health()

        if tool.name == "mobsf" and settings.mobsf_api_url and settings.mobsf_api_key:
            from scanner_adapters.mobile_tools import MobSFAdapter

            return MobSFAdapter().check_health()

        if tool.execution_mode == "docker":
            if not settings.docker_enabled:
                return ScannerHealthStatus(
                    name=tool.name,
                    display_name=tool.display_name,
                    category=tool.category,
                    execution_mode=tool.execution_mode,
                    binary_or_image=tool.binary_or_image,
                    available=False,
                    status="docker_unavailable",
                    message="Docker execution is disabled in configuration.",
                )
            daemon_ok, daemon_msg = docker_status if docker_status is not None else DockerRunner.is_daemon_available()
            if not daemon_ok:
                return ScannerHealthStatus(
                    name=tool.name,
                    display_name=tool.display_name,
                    category=tool.category,
                    execution_mode=tool.execution_mode,
                    binary_or_image=tool.binary_or_image,
                    available=False,
                    status="docker_unavailable",
                    message=daemon_msg,
                )
            has_image = DockerRunner.image_exists(tool.binary_or_image)
            return ScannerHealthStatus(
                name=tool.name,
                display_name=tool.display_name,
                category=tool.category,
                execution_mode=tool.execution_mode,
                binary_or_image=tool.binary_or_image,
                available=has_image,
                status="ready" if has_image else "missing",
                message="Docker image present locally."
                if has_image
                else f"Docker image '{tool.binary_or_image}' not pulled locally.",
            )

        resolved = SubprocessRunner.resolve_binary(tool.binary_or_image)
        if not resolved:
            return ScannerHealthStatus(
                name=tool.name,
                display_name=tool.display_name,
                category=tool.category,
                execution_mode=tool.execution_mode,
                binary_or_image=tool.binary_or_image,
                available=False,
                status="missing",
                message=f"Executable '{tool.binary_or_image}' not found on PATH.",
            )

        try:
            res = SubprocessRunner.run(
                resolved,
                tool.version_args,
                cwd=Path.cwd(),
                timeout_seconds=10,
            )
            first_line = (res.stdout or res.stderr).strip().splitlines()[0] if (res.stdout or res.stderr).strip() else None
            return ScannerHealthStatus(
                name=tool.name,
                display_name=tool.display_name,
                category=tool.category,
                execution_mode=tool.execution_mode,
                binary_or_image=tool.binary_or_image,
                available=res.exit_code == 0,
                status="ready" if res.exit_code == 0 else "error",
                version=first_line[:96] if first_line else None,
                message=f"Resolved at {resolved}" if res.exit_code == 0 else f"Exited with {res.exit_code}",
            )
        except Exception as exc:
            return ScannerHealthStatus(
                name=tool.name,
                display_name=tool.display_name,
                category=tool.category,
                execution_mode=tool.execution_mode,
                binary_or_image=tool.binary_or_image,
                available=False,
                status="error",
                message=str(exc),
            )

    def probe_all(self, *, use_cache: bool = True) -> list[ScannerHealthStatus]:
        """Probe every registered tool concurrently and cache briefly to keep UI fast."""
        now = time.monotonic()
        if use_cache and self._cached_probe is not None and (now - self._cached_probe[0]) < 15.0:
            return self._cached_probe[1]

        settings = get_settings()
        docker_status = DockerRunner.is_daemon_available() if settings.docker_enabled else (False, "Disabled")
        tools = self.list_tools()
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda t: self.probe_tool(t, docker_status=docker_status), tools))
        self._cached_probe = (now, results)
        return results


@lru_cache(maxsize=1)
def get_scanner_registry() -> ScannerRegistry:
    """Return cached ScannerRegistry instance."""
    return ScannerRegistry()
