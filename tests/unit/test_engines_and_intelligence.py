"""Unit tests covering Web, API/JWT, Mobile, Thick Client, CVSS, EPSS, and Correlation."""

import plistlib
import struct
from decimal import Decimal
from pathlib import Path

import jwt
from sqlalchemy.orm import Session

from api_scanner.jwt_analyzer import analyze_jwt_token
from api_scanner.spec_parser import parse_api_specification
from core.orchestrator import AssessmentOrchestrator
from mobile_scanner.android_static import analyze_android_manifest_xml
from mobile_scanner.ios_static import analyze_ios_info_plist
from thickclient_scanner.binary_analyzer import inspect_elf_headers, inspect_electron_or_configs, inspect_pe_headers
from vulnerability_engine.cvss import calculate_cvss_v31_base, map_cwe_to_owasp, validate_cvss_v4_vector
from vulnerability_engine.enrichment import fetch_epss_score, is_valid_cve_id
from vulnerability_engine.engine import VulnerabilityIntelligenceEngine
from web_scanner.engine import extract_js_endpoints


def test_cvss_and_owasp_mapping() -> None:
    score = calculate_cvss_v31_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert score == Decimal("9.8")
    assert validate_cvss_v4_vector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N") is True
    assert map_cwe_to_owasp("CWE-79") == "A03:2021-Injection"


def test_epss_never_invented_without_valid_cve() -> None:
    assert is_valid_cve_id("CVE-2024-12345") is True
    assert is_valid_cve_id("not-a-cve") is False
    assert fetch_epss_score(None) is None
    assert fetch_epss_score("invalid") is None


def test_js_endpoint_extraction_and_api_spec_parsers() -> None:
    endpoints = extract_js_endpoints('fetch("/api/v1/users"); const x = "https://api.example.com/graphql";')
    assert "/api/v1/users" in endpoints
    assert "https://api.example.com/graphql" in endpoints

    openapi = '{"paths": {"/orders/{id}": {"get": {"summary": "Get order", "parameters": [{"name": "id"}]}}}}'
    parsed = parse_api_specification(openapi, "openapi")
    assert len(parsed) == 1
    assert parsed[0].method == "GET"
    assert parsed[0].path == "/orders/{id}"


def test_jwt_analyzer_does_not_flag_custom_claims_falsely() -> None:
    valid_token = jwt.encode(
        {"sub": "u1", "exp": 4102444800, "iss": "https://auth.example", "custom_role": "auditor"},
        "super-secret-signing-key-123456",
        algorithm="HS256",
        headers={"x-custom-hdr": "ok"},
    )
    report = analyze_jwt_token(
        valid_token,
        verification_key="super-secret-signing-key-123456",
        expected_issuer="https://auth.example",
    )
    assert report.signature_valid is True
    assert report.findings == []

    unsigned_token = jwt.encode({"sub": "admin"}, "", algorithm="none")
    bad_report = analyze_jwt_token(unsigned_token)
    assert any("alg=none" in f.title for f in bad_report.findings)


def test_android_and_ios_static_analyzers() -> None:
    manifest = """<?xml version="1.0" encoding="utf-8"?>
    <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.test.app">
        <uses-permission android:name="android.permission.READ_SMS"/>
        <application android:debuggable="true" android:allowBackup="true">
            <activity android:name=".ExportedActivity" android:exported="true"/>
        </application>
    </manifest>"""
    android_findings = analyze_android_manifest_xml(manifest)
    titles = {f["title"] for f in android_findings}
    assert "Android Application Debuggable Enabled" in titles
    assert "Android Application Backup Allowed" in titles

    plist_bytes = plistlib.dumps({"NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True}})
    ios_findings = analyze_ios_info_plist(plist_bytes)
    assert any("ATS" in f["title"] for f in ios_findings)


def test_thick_client_pe_elf_and_electron_static(tmp_path: Path) -> None:
    # Minimal synthetic PE header missing ASLR/DEP/CFG/Authenticode
    pe_buf = bytearray(512)
    pe_buf[0:2] = b"MZ"
    struct.pack_into("<I", pe_buf, 0x3C, 0x80)
    pe_buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", pe_buf, 0x80 + 24, 0x010B)  # PE32
    struct.pack_into("<H", pe_buf, 0x80 + 24 + 70, 0x0000)  # DllCharacteristics = 0
    pe_file = tmp_path / "sample.exe"
    pe_file.write_bytes(bytes(pe_buf))
    pe_findings = inspect_pe_headers(pe_file)
    assert len(pe_findings) >= 3

    # Minimal synthetic ELF ET_EXEC
    elf_buf = bytearray(64)
    elf_buf[0:4] = b"\x7fELF"
    struct.pack_into("<H", elf_buf, 16, 2)
    elf_file = tmp_path / "sample_elf"
    elf_file.write_bytes(bytes(elf_buf))
    assert len(inspect_elf_headers(elf_file)) == 1

    js_file = tmp_path / "main.js"
    js_file.write_text("new BrowserWindow({ webPreferences: { nodeIntegration: true, contextIsolation: false } })")
    elec_findings = inspect_electron_or_configs(js_file)
    assert len(elec_findings) == 2


def test_correlation_dedup_and_no_auto_confirm(db_session: Session) -> None:
    proj = AssessmentOrchestrator.create_project(db_session, name="Intel Test", client_name="Acme")
    AssessmentOrchestrator.add_scope_rule(db_session, project_id=proj.id, rule_type="include", pattern_type="domain", pattern="app.acme.test")
    tgt = AssessmentOrchestrator.add_target(db_session, project_id=proj.id, name="Web", asset_type="web", uri_or_identifier="https://app.acme.test")
    assess = AssessmentOrchestrator.create_assessment(
        db_session,
        project_id=proj.id,
        target_id=tgt.id,
        name="Correlation Run",
        assessment_type="web",
        profile="standard",
        high_impact_authorized=False,
        authorization_reference=None,
        actor_id=None,
        actor_roles=frozenset({"admin"}),
    )

    intel = VulnerabilityIntelligenceEngine(db_session)
    raw = [
        {
            "title": "Reflected XSS",
            "description": "Unencoded input",
            "severity": "high",
            "url_or_component": "https://app.acme.test/search",
            "parameter": "q",
            "cwe": "CWE-79",
            "validation_status": "confirmed",  # Attempt auto-confirm without explicit verification
        }
    ]
    first = intel.ingest_records(
        project_id=proj.id,
        assessment_id=assess.id,
        target_id=tgt.id,
        scan_job_id=None,
        default_asset="https://app.acme.test",
        scanner_name="nuclei",
        raw_records=raw,
    )
    assert len(first) == 1
    assert first[0].validation_status == "potential"  # Never auto-promoted to confirmed

    # Second distinct scanner finds identical issue -> deduplicated and corroborated
    second = intel.ingest_records(
        project_id=proj.id,
        assessment_id=assess.id,
        target_id=tgt.id,
        scan_job_id=None,
        default_asset="https://app.acme.test",
        scanner_name="dalfox",
        raw_records=raw,
    )
    assert len(second) == 1
    assert second[0].id == first[0].id
    assert set(second[0].corroborated_by) == {"nuclei", "dalfox"}
    assert second[0].validation_status == "likely"


def test_burp_xml_and_rest_parsers_and_proxy_helper() -> None:
    from core.proxy_support import resolve_effective_proxy
    from scanner_adapters.burp_parser import parse_burp_rest_issues, parse_burp_xml_issues

    xml_sample = b"""<issues>
      <issue>
        <name>Reflected Cross Site Scripting</name>
        <host>http://demo.vulnsentinel.test:8080</host>
        <path>/search</path>
        <severity>High</severity>
        <confidence>Certain</confidence>
        <issueDetail>Reflected XSS in q parameter</issueDetail>
        <requestresponse>
          <request base64="false">GET /search?q=test HTTP/1.1</request>
          <response base64="false">HTTP/1.1 200 OK</response>
        </requestresponse>
      </issue>
    </issues>"""
    xml_records = parse_burp_xml_issues(xml_sample)
    assert len(xml_records) == 1
    assert xml_records[0]["scanner_source"] == "burp"
    assert xml_records[0]["severity"] == "high"
    assert xml_records[0]["url_or_component"] == "http://demo.vulnsentinel.test:8080/search"

    rest_records = parse_burp_rest_issues(
        {"issue_events": [{"issue": {"name": "Cookie Without HttpOnly", "severity": "medium", "origin": "http://demo.vulnsentinel.test:8080", "path": "/"}}]},
        "http://demo.vulnsentinel.test:8080",
    )
    assert len(rest_records) == 1
    assert rest_records[0]["title"] == "Cookie Without HttpOnly"
    assert resolve_effective_proxy("http://zap:8090") == "http://zap:8090"
