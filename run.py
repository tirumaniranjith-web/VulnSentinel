"""Single-command local launcher for VulnSentinel (no Docker required)."""

import os
import socket
import threading
import time
import webbrowser

import uvicorn

# Default to zero-Docker local SQLite + in-process background runner + no-login mode
os.environ.setdefault("DATABASE_URL", "sqlite:///./data/vulnsentinel.db")
os.environ.setdefault("LOCAL_NO_AUTH_MODE", "true")
os.environ.setdefault("ALLOW_PRIVATE_NETWORK_TARGETS", "true")
os.environ.setdefault("USE_INPROCESS_RUNNER", "true")
os.environ.setdefault("DOCKER_ENABLED", "false")


def _is_port_free(host: str, port: int) -> bool:
    """Return True only if nothing is listening on host:port (IPv4 or IPv6)."""
    for family, addr in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
        try:
            with socket.socket(family, socket.SOCK_STREAM) as probe:
                probe.settimeout(0.3)
                if probe.connect_ex((addr, port)) == 0:
                    return False
        except OSError:
            pass
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind((host, port))
            return True
    except OSError:
        return False


def _pick_port(host: str, preferred: int) -> int:
    if _is_port_free(host, preferred):
        return preferred
    for candidate in (8050, 8051, 8052, 8081, 8082, 8888, 9000):
        if _is_port_free(host, candidate):
            return candidate
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


def _open_browser_later(url: str) -> None:
    import urllib.request

    deadline = time.monotonic() + 30.0
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(f"{url}/health", timeout=1.0) as resp:
                if resp.status == 200:
                    break
        except Exception:
            time.sleep(0.4)
    try:
        webbrowser.open(url)
    except Exception:
        pass


def main() -> None:
    host = os.environ.get("API_HOST", "127.0.0.1")
    preferred_port = int(os.environ.get("API_PORT", "8000"))
    port = _pick_port(host, preferred_port)
    display_host = "127.0.0.1" if host == "0.0.0.0" else host
    url = f"http://{display_host}:{port}"

    if port != preferred_port:
        print(f"[VulnSentinel] Port {preferred_port} is already in use; starting on {url}", flush=True)
    else:
        print(f"[VulnSentinel] Starting local platform at {url}", flush=True)
    print(f"[VulnSentinel] OpenAPI docs: {url}/docs", flush=True)

    if os.environ.get("VULNSENTINEL_NO_BROWSER") != "1":
        threading.Thread(target=_open_browser_later, args=(url,), daemon=True).start()

    uvicorn.run("core.app:app", host=host, port=port, reload=False)


if __name__ == "__main__":
    main()
