"""End-to-end integration test across execution, findings, evidence, dashboard, and reporting."""

from pathlib import Path

from fastapi.testclient import TestClient

from core.config import get_settings


def test_e2e_android_static_scan_dashboard_findings_and_reports(client: TestClient, tmp_path: Path) -> None:
    settings = get_settings()
    login = client.post(
        "/api/v1/auth/login",
        json={"username": settings.default_admin_username, "password": settings.default_admin_password},
    )
    assert login.status_code == 200
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    proj = client.post("/api/v1/projects", headers=headers, json={"name": "Mobile VAPT", "client_name": "FinBank"})
    assert proj.status_code == 201
    project_id = proj.json()["id"]

    # Create sample extracted Android package directory
    apk_dir = tmp_path / "finbank_apk"
    apk_dir.mkdir()
    (apk_dir / "AndroidManifest.xml").write_text(
        """<?xml version="1.0" encoding="utf-8"?>
        <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.finbank.app">
            <application android:debuggable="true" android:usesCleartextTraffic="true" />
        </manifest>""",
        encoding="utf-8",
    )

    client.post(
        f"/api/v1/projects/{project_id}/scope-rules",
        headers=headers,
        json={"rule_type": "include", "pattern_type": "package_id", "pattern": str(apk_dir)},
    )
    tgt = client.post(
        f"/api/v1/projects/{project_id}/targets",
        headers=headers,
        json={"name": "FinBank Android", "asset_type": "android", "uri_or_identifier": str(apk_dir)},
    )
    target_id = tgt.json()["id"]

    assess = client.post(
        "/api/v1/assessments",
        headers=headers,
        json={
            "project_id": project_id,
            "target_id": target_id,
            "name": "Android Static Assessment",
            "assessment_type": "android",
            "profile": "standard",
        },
    )
    assert assess.status_code == 201
    assessment_id = assess.json()["id"]

    exec_resp = client.post(
        f"/api/v1/assessments/{assessment_id}/execute",
        headers=headers,
        json={"scanners": []},
    )
    assert exec_resp.status_code == 200
    assert exec_resp.json()["findings_persisted"] >= 2

    # Dashboard reflects live DB findings
    dash = client.get("/api/v1/dashboard/summary", headers=headers)
    assert dash.status_code == 200
    assert dash.json()["totals"]["findings"] >= 2

    # Findings Deep-Dive + triage
    findings = client.get("/api/v1/findings", headers=headers).json()
    fid = findings[0]["id"]
    deep = client.get(f"/api/v1/findings/{fid}", headers=headers)
    assert deep.status_code == 200
    assert deep.json()["analysis_mode"] == "static_analysis"

    # Generate DOCX, PDF, JSON, and CSV reports
    for fmt in ("docx", "pdf", "json", "csv"):
        rep = client.post(
            "/api/v1/reports/generate",
            headers=headers,
            json={
                "project_id": project_id,
                "assessment_id": assessment_id,
                "template_type": "android_vapt",
                "format": fmt,
                "client_name": "FinBank",
                "organization_name": "SecOps",
                "prepared_by": "Lead Assessor",
            },
        )
        assert rep.status_code == 201
        dl = client.get(f"/api/v1/reports/{rep.json()['id']}/download", headers=headers)
        assert dl.status_code == 200
        assert len(dl.content) > 50
