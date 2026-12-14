"""Admin, RBAC role updates, audit logs, attack surface, schedules, and integrations."""

from uuid import UUID

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from authentication.rbac import Principal, require_permission
from authentication.service import record_audit_log
from core.exceptions import ResourceNotFoundError
from database.models import (
    AttackSurfaceAsset,
    AuditLog,
    IntegrationConfig,
    Role,
    ScheduledAssessment,
    User,
    UserRole,
)
from database.session import get_db

router = APIRouter(prefix="/platform", tags=["platform"])


class UserRolesUpdateRequest(BaseModel):
    roles: list[str]


class IntegrationCreateRequest(BaseModel):
    project_id: UUID | None = None
    provider: str
    name: str
    endpoint_url: str
    config: dict = {}


class ScheduleCreateRequest(BaseModel):
    project_id: UUID
    target_id: UUID
    name: str
    assessment_type: str
    profile: str = "standard"
    cron_expression: str


@router.put("/users/{user_id}/roles")
def update_user_roles(
    user_id: UUID,
    payload: UserRolesUpdateRequest,
    principal: Principal = Depends(require_permission("users:manage")),
    db: Session = Depends(get_db),
) -> dict:
    user = db.get(User, user_id)
    if user is None:
        raise ResourceNotFoundError(f"User '{user_id}' not found.")
    roles = list(db.scalars(select(Role).where(Role.name.in_(payload.roles))))
    if len(roles) != len(set(payload.roles)):
        raise ResourceNotFoundError("One or more specified roles do not exist.")
    db.query(UserRole).filter(UserRole.user_id == user_id).delete()
    for role in roles:
        db.add(UserRole(user_id=user_id, role_id=role.id))
    record_audit_log(
        db,
        actor_id=principal.user_id,
        action="user.roles_update",
        resource_type="user",
        resource_id=str(user_id),
        details={"roles": payload.roles},
    )
    db.commit()
    return {"user_id": str(user_id), "roles": sorted(r.name for r in roles)}


@router.get("/audit-logs")
def list_audit_logs(
    limit: int = Query(50, ge=1, le=200),
    _: Principal = Depends(require_permission("system:admin")),
    db: Session = Depends(get_db),
) -> list[dict]:
    logs = db.scalars(select(AuditLog).order_by(AuditLog.created_at.desc()).limit(limit))
    return [
        {
            "id": str(l.id),
            "actor_id": str(l.actor_id) if l.actor_id else None,
            "action": l.action,
            "resource_type": l.resource_type,
            "resource_id": l.resource_id,
            "details": l.details,
            "created_at": l.created_at.isoformat(),
        }
        for l in logs
    ]


@router.get("/attack-surface")
def list_attack_surface(
    project_id: UUID | None = Query(None),
    _: Principal = Depends(require_permission("projects:read")),
    db: Session = Depends(get_db),
) -> list[dict]:
    stmt = select(AttackSurfaceAsset).order_by(AttackSurfaceAsset.created_at.desc())
    if project_id:
        stmt = stmt.where(AttackSurfaceAsset.project_id == project_id)
    return [
        {
            "id": str(a.id),
            "project_id": str(a.project_id),
            "asset_kind": a.asset_kind,
            "identifier": a.identifier,
            "technologies": a.technologies,
            "metadata": a.metadata_json,
        }
        for a in db.scalars(stmt)
    ]


@router.get("/schedules")
def list_schedules(
    _: Principal = Depends(require_permission("projects:read")),
    db: Session = Depends(get_db),
) -> list[dict]:
    return [
        {
            "id": str(s.id),
            "project_id": str(s.project_id),
            "target_id": str(s.target_id),
            "name": s.name,
            "assessment_type": s.assessment_type,
            "profile": s.profile,
            "cron_expression": s.cron_expression,
            "is_enabled": s.is_enabled,
        }
        for s in db.scalars(select(ScheduledAssessment).order_by(ScheduledAssessment.created_at.desc()))
    ]


@router.post("/schedules", status_code=201)
def create_schedule(
    payload: ScheduleCreateRequest,
    principal: Principal = Depends(require_permission("assessments:run")),
    db: Session = Depends(get_db),
) -> dict:
    sched = ScheduledAssessment(
        project_id=payload.project_id,
        target_id=payload.target_id,
        name=payload.name,
        assessment_type=payload.assessment_type,
        profile=payload.profile,
        cron_expression=payload.cron_expression,
    )
    db.add(sched)
    record_audit_log(
        db,
        actor_id=principal.user_id,
        action="schedule.create",
        resource_type="scheduled_assessment",
        details={"name": payload.name, "cron": payload.cron_expression},
    )
    db.commit()
    db.refresh(sched)
    return {"id": str(sched.id), "name": sched.name, "cron_expression": sched.cron_expression}


@router.get("/integrations")
def list_integrations(
    _: Principal = Depends(require_permission("projects:read")),
    db: Session = Depends(get_db),
) -> list[dict]:
    return [
        {
            "id": str(i.id),
            "provider": i.provider,
            "name": i.name,
            "endpoint_url": i.endpoint_url,
            "is_active": i.is_active,
        }
        for i in db.scalars(select(IntegrationConfig).order_by(IntegrationConfig.created_at.desc()))
    ]


@router.post("/integrations", status_code=201)
def create_integration(
    payload: IntegrationCreateRequest,
    principal: Principal = Depends(require_permission("system:admin")),
    db: Session = Depends(get_db),
) -> dict:
    item = IntegrationConfig(
        project_id=payload.project_id,
        provider=payload.provider,
        name=payload.name,
        endpoint_url=payload.endpoint_url,
        config=payload.config,
    )
    db.add(item)
    record_audit_log(
        db,
        actor_id=principal.user_id,
        action="integration.create",
        resource_type="integration",
        details={"provider": payload.provider, "name": payload.name},
    )
    db.commit()
    db.refresh(item)
    return {"id": str(item.id), "provider": item.provider, "name": item.name}
