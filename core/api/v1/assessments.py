"""Assessment lifecycle and scan execution endpoints backed by shared orchestrator."""

from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from authentication.rbac import Principal, require_permission
from authentication.service import record_audit_log
from core.api.v1.schemas import AssessmentCreateRequest, AssessmentResponse
from core.config import get_settings
from core.exceptions import ResourceNotFoundError
from core.local_runner import enqueue_local_assessment
from core.orchestrator import AssessmentOrchestrator
from database.base import utc_now
from database.models import Assessment, ScanJob, Target
from database.session import get_db

router = APIRouter(prefix="/assessments", tags=["assessments"])


class ExecuteAssessmentRequest(BaseModel):
    scanners: list[str] | None = None
    execute_async: bool = False
    options: dict[str, Any] = Field(default_factory=dict)


@router.get("/live")
def list_live_assessments(
    _: Principal = Depends(require_permission("projects:read")),
    db: Session = Depends(get_db),
) -> list[dict]:
    """Return active and recent assessments with per-tool live ScanJob status."""
    assessments = list(
        db.scalars(
            select(Assessment)
            .options(selectinload(Assessment.scan_jobs))
            .order_by(Assessment.created_at.desc())
            .limit(12)
        )
    )
    output: list[dict] = []
    for a in assessments:
        tgt = db.get(Target, a.target_id) if a.target_id else None
        output.append(
            {
                "id": str(a.id),
                "project_id": str(a.project_id),
                "target_id": str(a.target_id) if a.target_id else None,
                "target_identifier": tgt.uri_or_identifier if tgt else None,
                "name": a.name,
                "assessment_type": a.assessment_type,
                "profile": a.profile,
                "status": a.status,
                "progress_pct": a.progress_pct,
                "started_at": a.started_at.isoformat() if a.started_at else None,
                "completed_at": a.completed_at.isoformat() if a.completed_at else None,
                "scan_jobs": [
                    {
                        "id": str(j.id),
                        "scanner_name": j.scanner_name,
                        "status": j.status,
                        "exit_code": j.exit_code,
                        "error_message": j.error_message,
                        "metrics": j.metrics,
                        "started_at": j.started_at.isoformat() if j.started_at else None,
                        "completed_at": j.completed_at.isoformat() if j.completed_at else None,
                    }
                    for j in a.scan_jobs
                ],
            }
        )
    return output


@router.get("", response_model=list[AssessmentResponse])
def list_assessments(
    _: Principal = Depends(require_permission("projects:read")),
    db: Session = Depends(get_db),
) -> list[Assessment]:
    """List persisted assessments ordered by most recent first."""
    return list(db.scalars(select(Assessment).order_by(Assessment.created_at.desc())))


@router.get("/{assessment_id}")
def get_assessment_detail(
    assessment_id: UUID,
    _: Principal = Depends(require_permission("projects:read")),
    db: Session = Depends(get_db),
) -> dict:
    assessment = db.scalar(
        select(Assessment).options(selectinload(Assessment.scan_jobs)).where(Assessment.id == assessment_id)
    )
    if assessment is None:
        raise ResourceNotFoundError(f"Assessment '{assessment_id}' not found.")
    return {
        "id": str(assessment.id),
        "project_id": str(assessment.project_id),
        "target_id": str(assessment.target_id) if assessment.target_id else None,
        "name": assessment.name,
        "assessment_type": assessment.assessment_type,
        "profile": assessment.profile,
        "status": assessment.status,
        "high_impact_authorized": assessment.high_impact_authorized,
        "authorization_reference": assessment.authorization_reference,
        "progress_pct": assessment.progress_pct,
        "started_at": assessment.started_at.isoformat() if assessment.started_at else None,
        "completed_at": assessment.completed_at.isoformat() if assessment.completed_at else None,
        "created_at": assessment.created_at.isoformat(),
        "scan_jobs": [
            {
                "id": str(j.id),
                "scanner_name": j.scanner_name,
                "queue_name": j.queue_name,
                "status": j.status,
                "exit_code": j.exit_code,
                "error_message": j.error_message,
                "metrics": j.metrics,
                "started_at": j.started_at.isoformat() if j.started_at else None,
                "completed_at": j.completed_at.isoformat() if j.completed_at else None,
            }
            for j in assessment.scan_jobs
        ],
    }


@router.post("", response_model=AssessmentResponse, status_code=201)
def create_assessment(
    payload: AssessmentCreateRequest,
    principal: Principal = Depends(require_permission("assessments:run")),
    db: Session = Depends(get_db),
) -> Assessment:
    """Validate scope and authorization, then register a new assessment."""
    settings = get_settings()
    return AssessmentOrchestrator.create_assessment(
        db,
        project_id=payload.project_id,
        target_id=payload.target_id,
        name=payload.name,
        assessment_type=payload.assessment_type,
        profile=payload.profile,
        high_impact_authorized=payload.high_impact_authorized,
        authorization_reference=payload.authorization_reference,
        actor_id=principal.user_id,
        actor_roles=principal.roles,
        allow_private_networks=settings.allow_private_network_targets,
    )


@router.post("/{assessment_id}/execute")
def execute_assessment(
    assessment_id: UUID,
    payload: ExecuteAssessmentRequest,
    principal: Principal = Depends(require_permission("assessments:run")),
    db: Session = Depends(get_db),
) -> dict:
    """Execute or queue an assessment via the unified execution pipeline."""
    assessment = db.get(Assessment, assessment_id)
    if assessment is None:
        raise ResourceNotFoundError(f"Assessment '{assessment_id}' not found.")

    if payload.execute_async:
        settings = get_settings()
        assessment.status = "queued"
        db.commit()
        if settings.use_inprocess_runner:
            enqueue_local_assessment(
                assessment_id,
                actor_roles=principal.roles,
                selected_scanners=payload.scanners,
                options=payload.options,
            )
            return {"assessment_id": str(assessment_id), "status": "queued"}

        from core.celery_app import celery_app

        task = celery_app.send_task(
            "core.tasks.assessments.run_assessment",
            args=[str(assessment_id), payload.scanners, sorted(principal.roles), payload.options],
            queue=assessment.assessment_type if assessment.assessment_type in {"web", "api"} else "default",
        )
        record_audit_log(
            db,
            actor_id=principal.user_id,
            action="assessment.queue",
            resource_type="assessment",
            resource_id=str(assessment_id),
            details={"celery_task_id": task.id},
        )
        db.commit()
        return {"assessment_id": str(assessment_id), "status": "queued", "celery_task_id": task.id}

    result = AssessmentOrchestrator.execute_assessment_sync(
        db,
        assessment_id=assessment_id,
        actor_roles=principal.roles,
        selected_scanners=payload.scanners,
        options=payload.options,
    )
    return result


@router.post("/{assessment_id}/cancel")
def cancel_assessment(
    assessment_id: UUID,
    principal: Principal = Depends(require_permission("assessments:run")),
    db: Session = Depends(get_db),
) -> dict:
    assessment = db.get(Assessment, assessment_id)
    if assessment is None:
        raise ResourceNotFoundError(f"Assessment '{assessment_id}' not found.")
    assessment.status = "cancelled"
    assessment.completed_at = utc_now()
    for job in db.scalars(select(ScanJob).where(ScanJob.assessment_id == assessment_id)):
        if job.status in {"queued", "running"}:
            job.status = "cancelled"
            job.completed_at = utc_now()
    record_audit_log(
        db,
        actor_id=principal.user_id,
        action="assessment.cancel",
        resource_type="assessment",
        resource_id=str(assessment_id),
    )
    db.commit()
    return {"assessment_id": str(assessment_id), "status": assessment.status}
