"""User authentication, registration, and audit logging services."""

from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from authentication.rbac import DEFAULT_ROLE_DEFINITIONS
from authentication.security import create_access_token, hash_password, verify_password
from core.exceptions import AuthenticationError, ConflictError, ResourceNotFoundError
from database.base import utc_now
from database.models import AuditLog, Role, User, UserRole


def record_audit_log(
    db: Session,
    *,
    actor_id: UUID | None,
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    ip_address: str | None = None,
    details: dict | None = None,
) -> AuditLog:
    """Persist an immutable audit log event."""
    entry = AuditLog(
        actor_id=actor_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        ip_address=ip_address,
        details=details or {},
    )
    db.add(entry)
    return entry


def authenticate_user(db: Session, username_or_email: str, password: str) -> tuple[User, str]:
    """Validate credentials and issue a signed JWT access token."""
    stmt = (
        select(User)
        .options(selectinload(User.roles).selectinload(UserRole.role))
        .where(
            (User.username == username_or_email) | (User.email == username_or_email)
        )
    )
    user = db.scalar(stmt)
    if user is None or not verify_password(password, user.password_hash):
        raise AuthenticationError("Invalid username/email or password.")
    if not user.is_active:
        raise AuthenticationError("User account is disabled.")

    user.last_login_at = utc_now()

    roles: set[str] = set()
    permissions: set[str] = set()
    for user_role in user.roles:
        roles.add(user_role.role.name)
        permissions.update(user_role.role.permissions.get("scopes", []))

    if user.is_superuser:
        roles.add("admin")
        permissions.update(DEFAULT_ROLE_DEFINITIONS["admin"]["permissions"])

    token = create_access_token(
        str(user.id),
        roles=sorted(roles),
        permissions=sorted(permissions),
    )
    record_audit_log(
        db,
        actor_id=user.id,
        action="auth.login",
        resource_type="user",
        resource_id=str(user.id),
        details={"username": user.username},
    )
    db.commit()
    return user, token


def create_user(
    db: Session,
    *,
    email: str,
    username: str,
    password: str,
    full_name: str | None = None,
    role_names: list[str] | None = None,
    is_superuser: bool = False,
    actor_id: UUID | None = None,
) -> User:
    """Create a new user with validated RBAC role assignments."""
    existing = db.scalar(select(User).where((User.email == email) | (User.username == username)))
    if existing is not None:
        raise ConflictError("A user with this email or username already exists.")

    requested_roles = role_names or ["viewer"]
    roles = list(db.scalars(select(Role).where(Role.name.in_(requested_roles))))
    if len(roles) != len(set(requested_roles)):
        found = {r.name for r in roles}
        missing = sorted(set(requested_roles) - found)
        raise ResourceNotFoundError(f"Unknown role(s): {', '.join(missing)}")

    user = User(
        email=email,
        username=username,
        full_name=full_name,
        password_hash=hash_password(password),
        is_active=True,
        is_superuser=is_superuser,
    )
    db.add(user)
    db.flush()

    for role in roles:
        db.add(UserRole(user_id=user.id, role_id=role.id))

    record_audit_log(
        db,
        actor_id=actor_id,
        action="user.create",
        resource_type="user",
        resource_id=str(user.id),
        details={"username": username, "roles": requested_roles},
    )
    db.commit()
    db.refresh(user)
    return user
