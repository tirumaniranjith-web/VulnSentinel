"""Upstream HTTP/HTTPS proxy resolution and reachability verification for scans."""

import socket
from urllib.parse import urlparse

from core.config import get_settings


def resolve_effective_proxy(explicit_proxy: str | None = None) -> str | None:
    """Return explicit proxy or configured SCAN_UPSTREAM_PROXY_URL if set."""
    candidate = (explicit_proxy or "").strip() or (get_settings().scan_upstream_proxy_url or "").strip()
    return candidate or None


def is_proxy_reachable(proxy_url: str, timeout: float = 2.0) -> tuple[bool, str]:
    """Verify TCP reachability of a configured HTTP/HTTPS proxy (ZAP or Burp)."""
    parsed = urlparse(proxy_url)
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 8080)
    if not host:
        return False, f"Invalid proxy URL: {proxy_url}"
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, f"Proxy reachable at {host}:{port}"
    except OSError as exc:
        return False, f"Proxy {host}:{port} unreachable: {exc}"
