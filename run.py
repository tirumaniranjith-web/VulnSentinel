"""Single-command local launcher for VulnSentinel (no Docker required)."""

import os
import threading
import time
import webbrowser

import uvicorn

# Default to zero-Docker local SQLite + in-process background runner + no-login mode
os.environ.setdefault("DATABASE_URL", "sqlite:///./data/vulnsentinel.db")
os.environ.setdefault("LOCAL_NO_AUTH_MODE", "true")
os.environ.setdefault("ALLOW_PRIVATE_NETWORK_TARGETS", "true")
os.environ.setdefault("USE_INPROCESS_RUNNER", "true")


def _open_browser_later(url: str) -> None:
    time.sleep(1.5)
    try:
        webbrowser.open(url)
    except Exception:
        pass


def main() -> None:
    host = os.environ.get("API_HOST", "127.0.0.1")
    port = int(os.environ.get("API_PORT", "8000"))
    display_host = "127.0.0.1" if host == "0.0.0.0" else host
    url = f"http://{display_host}:{port}"

    print(f"[VulnSentinel] Starting local platform at {url}")
    print(f"[VulnSentinel] OpenAPI docs: {url}/docs")
    if os.environ.get("VULNSENTINEL_NO_BROWSER") != "1":
        threading.Thread(target=_open_browser_later, args=(url,), daemon=True).start()

    uvicorn.run("core.app:app", host=host, port=port, reload=False)


if __name__ == "__main__":
    main()
