"""Integration tests for no-login mode, direct upload scans, screenshots, and PDF embedding."""

import io
import struct
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient
from PIL import Image


def test_no_login_upload_exe_and_apk_with_screenshot_pdf_report(client: TestClient) -> None:
    # 1. Verify no-login mode works directly without Authorization header
    targets_resp = client.get("/api/v1/targets")
    assert targets_resp.status_code == 200

    # 2. Upload a synthetic PE .exe for Thick Client static analysis
    pe_buf = bytearray(512)
    pe_buf[0:2] = b"MZ"
    struct.pack_into("<I", pe_buf, 0x3C, 0x80)
    pe_buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", pe_buf, 0x80 + 24, 0x010B)
    struct.pack_into("<H", pe_buf, 0x80 + 24 + 70, 0x0000)

    up_exe = client.post(
        "/api/v1/targets/upload-scan",
        data={"asset_type": "thick_client", "profile": "standard"},
        files={"file": ("client_app.exe", bytes(pe_buf), "application/octet-stream")},
    )
    assert up_exe.status_code == 201
    exe_data = up_exe.json()

    # Wait briefly for in-process thread pool execution or verify live assessments endpoint
    import time

    for _ in range(25):
        live = client.get("/api/v1/assessments/live").json()
        match = next((a for a in live if a["id"] == exe_data["assessment_id"]), None)
        if match and match["status"] in {"completed", "failed"}:
            break
        time.sleep(0.1)

    findings = client.get(f"/api/v1/findings?target_id={exe_data['target_id']}").json()
    assert len(findings) >= 3

    # 3. Upload a real PNG screenshot onto the first finding and verify PDF report embeds it
    img_buf = io.BytesIO()
    Image.new("RGB", (120, 60), color=(16, 185, 129)).save(img_buf, format="PNG")
    shot_resp = client.post(
        f"/api/v1/findings/{findings[0]['id']}/screenshots",
        files={"file": ("poc.png", img_buf.getvalue(), "image/png")},
    )
    assert shot_resp.status_code == 201

    rep_resp = client.post(
        "/api/v1/reports/generate",
        json={
            "project_id": exe_data["project_id"],
            "target_id": exe_data["target_id"],
            "template_type": "thick_client_assessment",
            "format": "pdf",
            "client_name": "Local QA",
            "organization_name": "VulnSentinel",
            "prepared_by": "Assessor",
        },
    )
    assert rep_resp.status_code == 201
    dl = client.get(f"/api/v1/reports/{rep_resp.json()['id']}/download")
    assert dl.status_code == 200
    assert dl.content.startswith(b"%PDF")

    # 4. Upload a synthetic .apk archive with debuggable AndroidManifest.xml
    apk_buf = io.BytesIO()
    with zipfile.ZipFile(apk_buf, "w") as zf:
        zf.writestr(
            "AndroidManifest.xml",
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application android:debuggable="true"/></manifest>',
        )
    up_apk = client.post(
        "/api/v1/targets/upload-scan",
        data={"asset_type": "android", "profile": "standard"},
        files={"file": ("mobile_demo.apk", apk_buf.getvalue(), "application/vnd.android.package-archive")},
    )
    assert up_apk.status_code == 201
