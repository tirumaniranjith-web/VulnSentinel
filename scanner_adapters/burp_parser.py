"""Parsers for Burp Suite Professional XML exports and Burp REST API issues."""

import base64
from typing import Any

import defusedxml.ElementTree as ET


def _decode_maybe_base64(el) -> str:
    if el is None or not el.text:
        return ""
    if el.attrib.get("base64", "").lower() == "true":
        try:
            return base64.b64decode(el.text).decode("utf-8", errors="replace")
        except Exception:
            return el.text
    return el.text


def parse_burp_xml_issues(xml_bytes: bytes) -> list[dict[str, Any]]:
    """Parse Burp Suite Pro XML report (`<issues><issue>...</issue></issues>`) into normalized records."""
    root = ET.fromstring(xml_bytes)
    sev_map = {
        "high": "high",
        "medium": "medium",
        "low": "low",
        "information": "informational",
        "informational": "informational",
        "critical": "critical",
    }
    conf_map = {"certain": 90.0, "firm": 75.0, "tentative": 55.0}

    records: list[dict[str, Any]] = []
    for issue in root.findall(".//issue"):
        name = (issue.findtext("name") or "Burp Suite Finding").strip()
        host = (issue.findtext("host") or "").strip()
        path = (issue.findtext("path") or "").strip()
        location = (issue.findtext("location") or "").strip()
        raw_sev = (issue.findtext("severity") or "medium").strip().lower()
        raw_conf = (issue.findtext("confidence") or "firm").strip().lower()
        detail = (issue.findtext("issueDetail") or issue.findtext("issueBackground") or "").strip()
        remediation = (issue.findtext("remediationDetail") or issue.findtext("remediationBackground") or "").strip()
        req_text = _decode_maybe_base64(issue.find("requestresponse/request"))
        resp_text = _decode_maybe_base64(issue.find("requestresponse/response"))

        full_url = f"{host.rstrip('/')}{path}" if host.startswith("http") else (location or path or host)
        records.append(
            {
                "title": name,
                "description": detail or name,
                "severity": sev_map.get(raw_sev, "medium"),
                "affected_asset": host or full_url or "burp-import",
                "url_or_component": full_url,
                "reproduction_steps": req_text[:4000] if req_text else None,
                "actual_result": resp_text[:2000] if resp_text else None,
                "remediation": remediation or None,
                "confidence": conf_map.get(raw_conf, 70.0),
                "scanner_source": "burp",
            }
        )
    return records


def parse_burp_rest_issues(payload: dict[str, Any], default_target: str) -> list[dict[str, Any]]:
    """Parse Burp Suite REST/Enterprise scan JSON response into normalized records."""
    events = payload.get("issue_events") or payload.get("issues") or []
    records: list[dict[str, Any]] = []
    for ev in events:
        issue = ev.get("issue", ev) if isinstance(ev, dict) else {}
        if not isinstance(issue, dict) or not issue.get("name"):
            continue
        sev = str(issue.get("severity", "medium")).lower()
        if sev == "info":
            sev = "informational"
        origin = str(issue.get("origin") or "")
        path = str(issue.get("path") or "")
        url = f"{origin.rstrip('/')}{path}" if origin else (path or default_target)
        records.append(
            {
                "title": str(issue["name"]),
                "description": str(issue.get("description") or issue.get("name")),
                "severity": sev if sev in {"critical", "high", "medium", "low", "informational"} else "medium",
                "url_or_component": url,
                "remediation": issue.get("remediation"),
                "confidence": 75.0,
                "scanner_source": "burp",
            }
        )
    return records
