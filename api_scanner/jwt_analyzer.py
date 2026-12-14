"""Cryptographic and claims validation for JWT security assessment."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import jwt


@dataclass(slots=True)
class JwtValidationFinding:
    title: str
    severity: str
    cwe: str
    description: str
    confidence: float


@dataclass(slots=True)
class JwtAuditReport:
    header: dict[str, Any]
    claims: dict[str, Any]
    signature_valid: bool | None
    findings: list[JwtValidationFinding] = field(default_factory=list)


def analyze_jwt_token(
    token: str,
    *,
    verification_key: str | None = None,
    expected_issuer: str | None = None,
    expected_audience: str | None = None,
) -> JwtAuditReport:
    """Validate JWT cryptographic signature, algorithm, expiration, and issuer.

    Never classifies a token as vulnerable solely because of custom headers or claims.
    """
    header = jwt.get_unverified_header(token)
    claims = jwt.decode(token, options={"verify_signature": False})
    findings: list[JwtValidationFinding] = []

    alg = str(header.get("alg", "")).lower()
    if alg == "none" or not alg:
        findings.append(
            JwtValidationFinding(
                title="JWT Unsigned ('alg=none') Token Accepted",
                severity="critical",
                cwe="CWE-347",
                description="Token uses unsecured 'none' algorithm, allowing signature bypass if accepted.",
                confidence=90.0,
            )
        )

    if "exp" not in claims:
        findings.append(
            JwtValidationFinding(
                title="JWT Missing Expiration ('exp') Claim",
                severity="medium",
                cwe="CWE-613",
                description="Token does not define an expiration timestamp ('exp'), extending session lifetime indefinitely.",
                confidence=85.0,
            )
        )
    else:
        exp_ts = float(claims["exp"])
        if exp_ts < datetime.now(timezone.utc).timestamp():
            findings.append(
                JwtValidationFinding(
                    title="Expired JWT Provided / Requires Replay Verification",
                    severity="informational",
                    cwe="CWE-613",
                    description="Token 'exp' is in the past; verify whether the target rejects expired tokens.",
                    confidence=80.0,
                )
            )

    if expected_issuer and claims.get("iss") != expected_issuer:
        findings.append(
            JwtValidationFinding(
                title="JWT Issuer ('iss') Mismatch",
                severity="medium",
                cwe="CWE-345",
                description=f"Token issuer '{claims.get('iss')}' does not match expected '{expected_issuer}'.",
                confidence=85.0,
            )
        )

    if expected_audience and claims.get("aud") != expected_audience:
        findings.append(
            JwtValidationFinding(
                title="JWT Audience ('aud') Mismatch",
                severity="medium",
                cwe="CWE-284",
                description="Token audience claim does not match expected target audience.",
                confidence=85.0,
            )
        )

    sig_valid: bool | None = None
    if verification_key and alg not in {"", "none"}:
        try:
            jwt.decode(
                token,
                verification_key,
                algorithms=[header["alg"]],
                options={"verify_exp": False, "verify_aud": False},
            )
            sig_valid = True
        except jwt.InvalidSignatureError:
            sig_valid = False
            findings.append(
                JwtValidationFinding(
                    title="JWT Signature Verification Failed",
                    severity="high",
                    cwe="CWE-347",
                    description="Token signature failed verification against the configured key.",
                    confidence=95.0,
                )
            )
        except jwt.PyJWTError:
            sig_valid = False

    return JwtAuditReport(header=header, claims=claims, signature_valid=sig_valid, findings=findings)
