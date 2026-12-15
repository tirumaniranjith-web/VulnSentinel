"""Unit tests for ScopePolicy, high-impact scan authorization, and security primitives."""

import pytest

from authentication.security import create_access_token, decode_access_token, hash_password, verify_password
from core.authorization import AuthorizationRequest, validate_scan_authorization
from core.exceptions import AuthorizationRequiredError, PermissionDeniedError, ScopeViolationError
from core.scope import ScopePolicy, ScopeRuleSpec
from vulnerability_engine.schema import compute_finding_fingerprint


def test_scope_policy_fail_closed_when_empty() -> None:
    policy = ScopePolicy([])
    with pytest.raises(ScopeViolationError):
        policy.assert_in_scope("https://example.com")


def test_scope_policy_include_and_exclude_precedence() -> None:
    policy = ScopePolicy(
        [
            ScopeRuleSpec("include", "domain", "*.example.com"),
            ScopeRuleSpec("exclude", "domain", "admin.example.com"),
        ]
    )
    policy.assert_in_scope("https://app.example.com/login")

    with pytest.raises(ScopeViolationError):
        policy.assert_in_scope("https://admin.example.com/")

    with pytest.raises(ScopeViolationError):
        policy.assert_in_scope("https://unrelated.org/")


def test_scope_policy_blocks_loopback_and_private_ips_by_default() -> None:
    policy = ScopePolicy([ScopeRuleSpec("include", "cidr", "127.0.0.0/8")])
    with pytest.raises(ScopeViolationError):
        policy.assert_in_scope("http://127.0.0.1:8080")


def test_deep_scan_requires_authorization_and_lead_or_admin_role() -> None:
    with pytest.raises(AuthorizationRequiredError):
        validate_scan_authorization(
            AuthorizationRequest(
                profile="deep",
                high_impact_authorized=False,
                authorization_reference=None,
                actor_roles=frozenset({"admin"}),
            )
        )

    with pytest.raises(PermissionDeniedError):
        validate_scan_authorization(
            AuthorizationRequest(
                profile="deep",
                high_impact_authorized=True,
                authorization_reference="ROE-2026-01",
                actor_roles=frozenset({"assessor"}),
            )
        )

    validate_scan_authorization(
        AuthorizationRequest(
            profile="deep",
            high_impact_authorized=True,
            authorization_reference="ROE-2026-01",
            actor_roles=frozenset({"lead_assessor"}),
        )
    )


def test_password_hashing_and_jwt_roundtrip() -> None:
    hashed = hash_password("StrongPass!234")
    assert verify_password("StrongPass!234", hashed) is True
    assert verify_password("WrongPass!234", hashed) is False

    token = create_access_token("user-123", roles=["admin"], permissions=["projects:read"])
    claims = decode_access_token(token)
    assert claims["sub"] == "user-123"
    assert claims["roles"] == ["admin"]


def test_finding_fingerprint_is_deterministic() -> None:
    fp1 = compute_finding_fingerprint(
        title="Reflected XSS",
        affected_asset="https://app.example.com",
        url_or_component="/search",
        http_method="get",
        parameter="q",
        cwe_id="cwe-79",
    )
    fp2 = compute_finding_fingerprint(
        title=" reflected xss ",
        affected_asset="https://app.example.com",
        url_or_component="/search",
        http_method="GET",
        parameter="q",
        cwe_id="CWE-79",
    )
    assert fp1 == fp2


def test_scanner_adapter_validate_context_invocation(tmp_path) -> None:
    from uuid import uuid4
    from scanner_adapters.web_tools import WapitiAdapter
    from scanner_adapters.base import ScanContext

    adapter = WapitiAdapter()
    ctx = ScanContext(
        assessment_id=uuid4(),
        scan_job_id=uuid4(),
        project_id=uuid4(),
        target_identifier="https://app.example.com",
        asset_type="web",
        profile="quick",
        scope_policy=ScopePolicy([ScopeRuleSpec("include", "domain", "app.example.com")]),
        actor_roles=frozenset({"assessor"}),
        work_dir=tmp_path,
    )
    adapter.validate_context(ctx)
