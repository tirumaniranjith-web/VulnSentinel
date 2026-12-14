"""Integration tests for FastAPI routes, DB persistence, RBAC, and Typer CLI."""

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from cli.main import app as cli_app
from core.config import get_settings


def test_health_and_authenticated_project_assessment_flow(client: TestClient) -> None:
    settings = get_settings()

    # Liveness
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"

    # System health
    sys_health = client.get("/api/v1/system/health")
    assert sys_health.status_code == 200
    assert sys_health.json()["dependencies"]["database"]["healthy"] is True

    # Login as seeded admin
    login_resp = client.post(
        "/api/v1/auth/login",
        json={
            "username": settings.default_admin_username,
            "password": settings.default_admin_password,
        },
    )
    assert login_resp.status_code == 200
    token = login_resp.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Create project
    proj_resp = client.post(
        "/api/v1/projects",
        headers=headers,
        json={"name": "Portal VAPT", "client_name": "Acme Corp"},
    )
    assert proj_resp.status_code == 201
    project_id = proj_resp.json()["id"]

    # Register target
    target_resp = client.post(
        f"/api/v1/projects/{project_id}/targets",
        headers=headers,
        json={
            "name": "Acme App",
            "asset_type": "web",
            "uri_or_identifier": "https://portal.acme.example",
        },
    )
    assert target_resp.status_code == 201
    target_id = target_resp.json()["id"]

    # Creating assessment before scope rule must fail closed (403)
    blocked_resp = client.post(
        "/api/v1/assessments",
        headers=headers,
        json={
            "project_id": project_id,
            "target_id": target_id,
            "name": "Initial Web Scan",
            "assessment_type": "web",
            "profile": "standard",
        },
    )
    assert blocked_resp.status_code == 403
    assert blocked_resp.json()["error"] == "scope_violation"

    # Add include scope rule
    rule_resp = client.post(
        f"/api/v1/projects/{project_id}/scope-rules",
        headers=headers,
        json={
            "rule_type": "include",
            "pattern_type": "domain",
            "pattern": "portal.acme.example",
        },
    )
    assert rule_resp.status_code == 201

    # Now assessment creation succeeds
    ok_resp = client.post(
        "/api/v1/assessments",
        headers=headers,
        json={
            "project_id": project_id,
            "target_id": target_id,
            "name": "Initial Web Scan",
            "assessment_type": "web",
            "profile": "standard",
        },
    )
    assert ok_resp.status_code == 201
    assert ok_resp.json()["status"] == "pending"

    # Scanner status endpoint
    scanners_resp = client.get("/api/v1/scanners/status", headers=headers)
    assert scanners_resp.status_code == 200
    assert len(scanners_resp.json()) >= 12


def test_cli_tools_check_runs() -> None:
    runner = CliRunner()
    result = runner.invoke(cli_app, ["tools", "check"])
    assert result.exit_code == 0
    assert "OWASP ZAP" in result.stdout
