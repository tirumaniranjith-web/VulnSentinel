"""Projects, targets, and scope rule endpoints."""

from uuid import UUID

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from authentication.rbac import Principal, require_permission
from core.api.v1.schemas import (
    ProjectCreateRequest,
    ProjectResponse,
    ScopeRuleCreateRequest,
    ScopeRuleResponse,
    TargetCreateRequest,
    TargetResponse,
)
from core.exceptions import ResourceNotFoundError
from core.orchestrator import AssessmentOrchestrator
from database.models import Project, ScopeRule, Target
from database.session import get_db

router = APIRouter(prefix="/projects", tags=["projects"])


@router.get("", response_model=list[ProjectResponse])
def list_projects(
    _: Principal = Depends(require_permission("projects:read")),
    db: Session = Depends(get_db),
) -> list[Project]:
    """List all security assessment projects."""
    return list(db.scalars(select(Project).order_by(Project.created_at.desc())))


@router.post("", response_model=ProjectResponse, status_code=201)
def create_project(
    payload: ProjectCreateRequest,
    principal: Principal = Depends(require_permission("projects:write")),
    db: Session = Depends(get_db),
) -> Project:
    """Create a new assessment project."""
    return AssessmentOrchestrator.create_project(
        db,
        name=payload.name,
        client_name=payload.client_name,
        organization_name=payload.organization_name,
        description=payload.description,
        slug=payload.slug,
        actor_id=principal.user_id,
    )


@router.get("/{project_id}", response_model=ProjectResponse)
def get_project(
    project_id: UUID,
    _: Principal = Depends(require_permission("projects:read")),
    db: Session = Depends(get_db),
) -> Project:
    project = db.get(Project, project_id)
    if project is None:
        raise ResourceNotFoundError(f"Project '{project_id}' not found.")
    return project


@router.get("/{project_id}/scope-rules", response_model=list[ScopeRuleResponse])
def list_scope_rules(
    project_id: UUID,
    _: Principal = Depends(require_permission("projects:read")),
    db: Session = Depends(get_db),
) -> list[ScopeRule]:
    return list(db.scalars(select(ScopeRule).where(ScopeRule.project_id == project_id)))


@router.post("/{project_id}/scope-rules", response_model=ScopeRuleResponse, status_code=201)
def add_scope_rule(
    project_id: UUID,
    payload: ScopeRuleCreateRequest,
    principal: Principal = Depends(require_permission("projects:write")),
    db: Session = Depends(get_db),
) -> ScopeRule:
    return AssessmentOrchestrator.add_scope_rule(
        db,
        project_id=project_id,
        rule_type=payload.rule_type,
        pattern_type=payload.pattern_type,
        pattern=payload.pattern,
        notes=payload.notes,
        actor_id=principal.user_id,
    )


@router.get("/{project_id}/targets", response_model=list[TargetResponse])
def list_targets(
    project_id: UUID,
    _: Principal = Depends(require_permission("projects:read")),
    db: Session = Depends(get_db),
) -> list[Target]:
    return list(db.scalars(select(Target).where(Target.project_id == project_id)))


@router.post("/{project_id}/targets", response_model=TargetResponse, status_code=201)
def add_target(
    project_id: UUID,
    payload: TargetCreateRequest,
    principal: Principal = Depends(require_permission("targets:write")),
    db: Session = Depends(get_db),
) -> Target:
    return AssessmentOrchestrator.add_target(
        db,
        project_id=project_id,
        name=payload.name,
        asset_type=payload.asset_type,
        uri_or_identifier=payload.uri_or_identifier,
        metadata_json=payload.metadata,
        actor_id=principal.user_id,
    )
