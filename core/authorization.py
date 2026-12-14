"""Safe-by-default authorization enforcement for assessment profiles and high-impact tests."""

from dataclasses import dataclass
from typing import Literal

from core.exceptions import AuthorizationRequiredError, PermissionDeniedError

ScanProfile = Literal["quick", "standard", "deep"]

HIGH_IMPACT_PROFILES: frozenset[str] = frozenset({"deep"})
PRIVILEGED_AUTHORIZER_ROLES: frozenset[str] = frozenset({"admin", "lead_assessor"})


@dataclass(frozen=True, slots=True)
class AuthorizationRequest:
    """Captures profile and authorization metadata for an assessment."""

    profile: ScanProfile
    high_impact_authorized: bool
    authorization_reference: str | None
    actor_roles: frozenset[str]
    requires_high_impact_tool: bool = False


def validate_scan_authorization(req: AuthorizationRequest) -> None:
    """Enforce explicit authorization for destructive or high-impact scan profiles."""
    needs_auth = req.profile in HIGH_IMPACT_PROFILES or req.requires_high_impact_tool
    if not needs_auth:
        return

    if not req.high_impact_authorized:
        raise AuthorizationRequiredError(
            "High-impact or 'deep' scan profile requires explicit authorization "
            "(high_impact_authorized=True).",
            details={"profile": req.profile},
        )

    if not req.authorization_reference or not req.authorization_reference.strip():
        raise AuthorizationRequiredError(
            "An authorization_reference (e.g. Rules of Engagement / change ticket ID) "
            "is required for high-impact scans.",
            details={"profile": req.profile},
        )

    if not (req.actor_roles & PRIVILEGED_AUTHORIZER_ROLES):
        raise PermissionDeniedError(
            "Only users with 'admin' or 'lead_assessor' role may authorize high-impact scans.",
            details={"roles": sorted(req.actor_roles)},
        )
