"""Role-Based Access Control definitions and FastAPI dependency guards."""

from dataclasses import dataclass
from typing import Callable
from uuid import UUID

from fastapi import Depends
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from authentication.security import decode_access_token
from core.config import get_settings
from core.exceptions import AuthenticationError, PermissionDeniedError
from database.models import User, UserRole
from database.session import get_db

bearer_scheme = HTTPBearer(auto_error=False)

DEFAULT_ROLE_DEFINITIONS: dict[str, dict] = {
    "admin": {
        "description": "Full platform administrator with user, scanner, and authorization control.",
        "permissions": {
            "projects:read",
            "projects:write",
            "targets:write",
            "assessments:run",
            "assessments:authorize_high_impact",
            "findings:triage",
            "reports:generate",
            "users:manage",
            "system:admin",
        },
    },
    "lead_assessor": {
        "description": "Lead security engineer able to manage projects, scope, and authorize deep scans.",
        "permissions": {
            "projects:read",
            "projects:write",
            "targets:write",
            "assessments:run",
            "assessments:authorize_high_impact",
            "findings:triage",
            "reports:generate",
        },
    },
    "assessor": {
        "description": "Security analyst authorized to run standard scans and propose triage updates.",
        "permissions": {
            "projects:read",
            "targets:write",
            "assessments:run",
            "findings:triage",
            "reports:generate",
        },
    },
    "reviewer": {
        "description": "Senior reviewer who validates findings, marks false positives, and generates reports.",
        "permissions": {
            "projects:read",
            "findings:triage",
            "reports:generate",
        },
    },
    "viewer": {
        "description": "Read-only stakeholder able to view projects, findings, and reports.",
        "permissions": {
            "projects:read",
        },
    },
}


@dataclass(frozen=True, slots=True)
class Principal:
    """Authenticated user principal resolved from JWT and DB roles."""

    user_id: UUID
    username: str
    email: str
    is_superuser: bool
    roles: frozenset[str]
    permissions: frozenset[str]


def get_current_principal(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> Principal:
    """Authenticate Bearer JWT or resolve local admin principal when local_no_auth_mode is enabled."""
    settings = get_settings()
    if credentials is None:
        if settings.local_no_auth_mode:
            local_admin = db.scalar(
                select(User).where(User.username == settings.default_admin_username)
            )
            if local_admin is not None:
                return Principal(
                    user_id=local_admin.id,
                    username=local_admin.username,
                    email=local_admin.email,
                    is_superuser=True,
                    roles=frozenset({"admin"}),
                    permissions=frozenset(DEFAULT_ROLE_DEFINITIONS["admin"]["permissions"]),
                )
            return Principal(
                user_id=UUID("00000000-0000-0000-0000-000000000001"),
                username="local-admin",
                email="admin@vulnsentinel.local",
                is_superuser=True,
                roles=frozenset({"admin"}),
                permissions=frozenset(DEFAULT_ROLE_DEFINITIONS["admin"]["permissions"]),
            )
        raise AuthenticationError("Authentication credentials were not provided.")

    if credentials.scheme.lower() != "bearer":
        raise AuthenticationError("Authentication credentials were not provided.")

    payload = decode_access_token(credentials.credentials)
    sub = payload.get("sub")
    if not sub:
        raise AuthenticationError("Token subject claim is missing.")

    try:
        user_uuid = UUID(str(sub))
    except ValueError as exc:
        raise AuthenticationError("Invalid token subject identifier.") from exc

    stmt = (
        select(User)
        .options(selectinload(User.roles).selectinload(UserRole.role))
        .where(User.id == user_uuid)
    )
    user = db.scalar(stmt)
    if user is None or not user.is_active:
        raise AuthenticationError("User account is inactive or no longer exists.")

    roles: set[str] = set()
    permissions: set[str] = set()
    for user_role in user.roles:
        role = user_role.role
        roles.add(role.name)
        for perm in role.permissions.get("scopes", []):
            permissions.add(str(perm))

    if user.is_superuser:
        roles.add("admin")
        permissions.update(DEFAULT_ROLE_DEFINITIONS["admin"]["permissions"])

    return Principal(
        user_id=user.id,
        username=user.username,
        email=user.email,
        is_superuser=user.is_superuser,
        roles=frozenset(roles),
        permissions=frozenset(permissions),
    )


def require_permission(permission: str) -> Callable[[Principal], Principal]:
    """Return a FastAPI dependency enforcing that the caller holds a permission."""

    def _guard(principal: Principal = Depends(get_current_principal)) -> Principal:
        if principal.is_superuser or permission in principal.permissions:
            return principal
        raise PermissionDeniedError(
            f"Missing required permission '{permission}'.",
            details={"required_permission": permission},
        )

    return _guard
