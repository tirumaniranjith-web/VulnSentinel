"""Real headless browser screenshot capture (only when Playwright Chromium is installed)."""

from pathlib import Path
from uuid import UUID

from evidence_engine.store import EvidenceStore


def capture_target_screenshot(
    *,
    url: str,
    project_id: UUID,
    assessment_id: UUID,
    filename: str = "target_capture.png",
    store: EvidenceStore | None = None,
) -> tuple[Path, str, int] | None:
    """Capture a real PNG screenshot via Playwright if installed; return None otherwise."""
    try:
        from playwright.sync_api import sync_playwright
    except Exception:
        return None

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            page = browser.new_page(viewport={"width": 1280, "height": 800})
            page.goto(url, wait_until="networkidle", timeout=15000)
            png_bytes = page.screenshot(full_page=False)
            browser.close()
    except Exception:
        return None

    ev_store = store or EvidenceStore()
    return ev_store.write_bytes(
        project_id=project_id,
        assessment_id=assessment_id,
        filename=filename,
        content=png_bytes,
    )
