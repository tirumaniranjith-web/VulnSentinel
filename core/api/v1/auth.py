"""Authentication, current user, and RBAC user management endpoints."""

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from authentication.rbac import Principal, get_current_principal, require_permission
from authentication.service import authenticate_user, create_user
from core.api.v1.schemas import LoginRequest, TokenResponse, UserCreateRequest, UserResponse
from database.models import Role, User, UserRole
from database.session import get_db

router = APIRouter(prefix="/auth", tags=["authentication"])


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)) -> TokenResponse:
    """Authenticate with username/email and password to receive a Bearer JWT."""
    _, token = authenticate_user(db, payload.username, payload.password)
    return TokenResponse(access_token=token)


@router.get("/me")
def get_me(principal: Principal = Depends(get_current_principal)) -> dict:
    """Return current authenticated user identity, roles, and permissions."""
    return {
        "user_id": str(principal.user_id),
        "username": principal.username,
        "email": principal.email,
        "is_superuser": principal.is_superuser,
        "roles": sorted(principal.roles),
        "permissions": sorted(principal.permissions),
    }


@router.get("/roles")
def list_roles(
    _: Principal = Depends(require_permission("projects:read")),
    db: Session = Depends(get_db),
) -> list[dict]:
    """List defined RBAC roles."""
    roles = db.scalars(select(Role).order_by(Role.name)).all()
    return [
        {
            "id": str(r.id),
            "name": r.name,
            "description": r.description,
            "permissions": r.permissions.get("scopes", []),
        }
        for r in roles
    ]


@router.get("/users", response_model=list[UserResponse])
def list_users(
    _: Principal = Depends(require_permission("users:manage")),
    db: Session = Depends(get_db),
) -> list[UserResponse]:
    """List all users with assigned roles (admin permission required)."""
    users = db.scalars(
        select(User).options(selectinload(User.roles).selectinload(UserRole.role)).order_by(User.created_at)
    ).all()
    return [
        UserResponse(
            id=u.id,
            email=u.email,
            username=u.username,
            full_name=u.full_name,
            is_active=u.is_active,
            is_superuser=u.is_superuser,
            roles=sorted(ur.role.name for ur in u.roles),
            created_at=u.created_at,
        )
        for u in users
    ]


@router.post("/users", response_model=UserResponse, status_code=201)
def register_user(
    payload: UserCreateRequest,
    principal: Principal = Depends(require_permission("users:manage")),
    db: Session = Depends(get_db),
) -> UserResponse:
    """Create a new user with explicit RBAC roles."""
    user = create_user(
        db,
        email=payload.email,
        username=payload.username,
        password=payload.password,
        full_name=payload.full_name,
        role_names=payload.roles,
        actor_id=principal.user_id,
    )
    loaded = db.scalar(
        select(User).options(selectinload(User.roles).selectinload(UserRole.role)).where(User.id == user.id)
    )
    assert loaded is not None
    return UserResponse(
        id=loaded.id,
        email=loaded.email,
        username=loaded.username,
        full_name=loaded.full_name,
        is_active=loaded.is_active,
        is_superuser=loaded.is_superuser,
        roles=sorted(ur.role.name for ur in loaded.roles),
        created_at=loaded.created_at,
    )
