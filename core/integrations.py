"""Webhook/Jira/GitHub/GitLab dispatchers and grounded finding analysis helper."""

from typing import Any

import httpx

from database.models import Finding, IntegrationConfig


def build_grounded_finding_brief(finding: Finding) -> dict[str, Any]:
    """Summarize persisted finding & evidence facts without fabricating evidence or status."""
    missing_evidence: list[str] = []
    if not finding.evidence_artifacts:
        missing_evidence.append("No persisted evidence artifacts attached yet.")
    if not finding.reproduction_steps:
        missing_evidence.append("Reproduction steps have not been documented.")
    if finding.validation_status not in {"confirmed", "false_positive"}:
        missing_evidence.append(
            f"Finding is currently '{finding.validation_status}'; requires manual or controlled verification before marking confirmed."
        )

    return {
        "finding_id": str(finding.id),
        "title": finding.title,
        "why_flagged": f"Reported by {finding.scanner_source} ({finding.analysis_mode}) with confidence {finding.confidence}%.",
        "owasp_cwe_mapping": {
            "cwe": finding.cwe_id,
            "owasp_category": finding.owasp_category,
            "cvss_v3_score": float(finding.cvss_v3_score) if finding.cvss_v3_score is not None else None,
        },
        "suggested_remediation": finding.remediation or "Apply input/access validation controls and verify via retest.",
        "missing_evidence_checks": missing_evidence,
    }


def dispatch_finding_to_integration(integration: IntegrationConfig, finding: Finding) -> dict[str, Any]:
    """Send a finding payload to a configured webhook, Jira, GitHub, or GitLab endpoint."""
    payload: dict[str, Any]
    if integration.provider == "github":
        payload = {
            "title": f"[{finding.severity.upper()}] {finding.title}",
            "body": (
                f"**Affected:** {finding.url_or_component or finding.affected_asset}\n"
                f"**CWE:** {finding.cwe_id or 'N/A'} | **Status:** {finding.validation_status}\n\n"
                f"{finding.description}"
            ),
        }
    elif integration.provider == "jira":
        payload = {
            "fields": {
                "project": {"key": integration.config.get("project_key", "SEC")},
                "summary": f"[{finding.severity.upper()}] {finding.title}",
                "description": finding.description,
                "issuetype": {"name": integration.config.get("issue_type", "Bug")},
            }
        }
    else:
        payload = {
            "event": "finding.created",
            "finding_id": str(finding.id),
            "title": finding.title,
            "severity": finding.severity,
            "validation_status": finding.validation_status,
            "affected_asset": finding.affected_asset,
        }

    headers = dict(integration.config.get("headers") or {})
    resp = httpx.post(integration.endpoint_url, json=payload, headers=headers, timeout=10.0)
    return {"status_code": resp.status_code, "ok": resp.is_success}
