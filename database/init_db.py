"""Database schema initialization and RBAC role/admin seeding."""

from sqlalchemy import select
from sqlalchemy.orm import Session

from authentication.rbac import DEFAULT_ROLE_DEFINITIONS
from authentication.security import hash_password
from core.config import get_settings
from core.logging import get_logger
from database.base import Base
from database.models import Role, User, UserRole
from database.session import SessionLocal, engine

logger = get_logger(__name__)


def seed_roles_and_admin(db: Session) -> None:
    """Ensure built-in RBAC roles and the configured bootstrap admin user exist."""
    role_map: dict[str, Role] = {}
    for role_name, role_def in DEFAULT_ROLE_DEFINITIONS.items():
        existing_role = db.scalar(select(Role).where(Role.name == role_name))
        if existing_role is None:
            existing_role = Role(
                name=role_name,
                description=role_def["description"],
                permissions={"scopes": sorted(role_def["permissions"])},
            )
            db.add(existing_role)
            db.flush()
        role_map[role_name] = existing_role

    settings = get_settings()
    admin_user = db.scalar(select(User).where(User.username == settings.default_admin_username))
    if admin_user is None:
        admin_user = User(
            email=settings.default_admin_email,
            username=settings.default_admin_username,
            full_name="VulnSentinel Administrator",
            password_hash=hash_password(settings.default_admin_password),
            is_active=True,
            is_superuser=True,
        )
        db.add(admin_user)
        db.flush()
        db.add(UserRole(user_id=admin_user.id, role_id=role_map["admin"].id))
        logger.info("Seeded bootstrap admin user", extra={"username": admin_user.username})

    db.commit()


def init_database() -> None:
    """Create tables if needed and seed default RBAC roles."""
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        seed_roles_and_admin(db)
