"""Direct target URL & file-upload scan endpoints (no manual scope setup required)."""

import shutil
from pathlib import Path
from typing import Literal
from urllib.parse import urlparse
from uuid import uuid4

from fastapi import APIRouter, Depends, File, Form, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from authentication.rbac import Principal, require_permission
from core.config import get_settings
from core.exceptions import ValidationError
from core.local_runner import enqueue_local_assessment
from core.orchestrator import AssessmentOrchestrator, slugify_project_name
from database.models import Assessment, Finding, Project, ScopeRule, Target
from database.session import get_db

router = APIRouter(prefix="/targets", tags=["targets"])


class QuickScanRequest(BaseModel):
    target_identifier: str = Field(min_length=1)
    asset_type: Literal["web", "api"] = "web"
    name: str | None = None
    profile: Literal["quick", "standard", "deep"] = "standard"
    proxy_url: str | None = None
    spec_location: str | None = None
    auth_header: str | None = None
    high_impact_authorized: bool = False
    authorization_reference: str | None = None


def _auto_scope_pattern(identifier: str, asset_type: str) -> tuple[str, str]:
    if asset_type in {"web", "api"}:
        parsed = urlparse(identifier if "://" in identifier else f"http://{identifier}")
        if parsed.hostname:
            return "domain", parsed.hostname.lower()
        return "url_prefix", identifier
    return "package_id", identifier


def _ensure_project_and_target(
    db: Session,
    *,
    display_name: str,
    asset_type: str,
    identifier: str,
    actor_id,
) -> tuple[Project, Target]:
    existing_target = db.scalar(
        select(Target).where(Target.uri_or_identifier == identifier, Target.asset_type == asset_type)
    )
    if existing_target is not None:
        project = db.get(Project, existing_target.project_id)
        assert project is not None
        pattern_type, pattern = _auto_scope_pattern(identifier, asset_type)
        has_rule = db.scalar(
            select(ScopeRule).where(
                ScopeRule.project_id == project.id,
                ScopeRule.rule_type == "include",
                ScopeRule.pattern == pattern,
            )
        )
        if has_rule is None:
            AssessmentOrchestrator.add_scope_rule(
                db,
                project_id=project.id,
                rule_type="include",
                pattern_type=pattern_type,
                pattern=pattern,
                actor_id=actor_id,
            )
        return project, existing_target

    slug_base = slugify_project_name(display_name)[:160]
    slug = f"{slug_base}-{str(uuid4())[:6]}"
    project = AssessmentOrchestrator.create_project(
        db,
        name=display_name,
        client_name=display_name,
        slug=slug,
        actor_id=actor_id,
    )
    pattern_type, pattern = _auto_scope_pattern(identifier, asset_type)
    AssessmentOrchestrator.add_scope_rule(
        db,
        project_id=project.id,
        rule_type="include",
        pattern_type=pattern_type,
        pattern=pattern,
        actor_id=actor_id,
    )
    target = AssessmentOrchestrator.add_target(
        db,
        project_id=project.id,
        name=display_name,
        asset_type=asset_type,
        uri_or_identifier=identifier,
        actor_id=actor_id,
    )
    return project, target


@router.get("")
def list_all_targets(
    _: Principal = Depends(require_permission("projects:read")),
    db: Session = Depends(get_db),
) -> list[dict]:
    """List all registered targets with finding counts and latest assessment status."""
    targets = list(db.scalars(select(Target).order_by(Target.created_at.desc())))
    results: list[dict] = []
    for t in targets:
        finding_count = db.scalar(
            select(func.count()).select_from(Finding).where(Finding.target_id == t.id)
        ) or 0
        latest_assess = db.scalar(
            select(Assessment).where(Assessment.target_id == t.id).order_by(Assessment.created_at.desc())
        )
        results.append(
            {
                "id": str(t.id),
                "project_id": str(t.project_id),
                "name": t.name,
                "asset_type": t.asset_type,
                "uri_or_identifier": t.uri_or_identifier,
                "finding_count": finding_count,
                "latest_assessment_id": str(latest_assess.id) if latest_assess else None,
                "latest_assessment_status": latest_assess.status if latest_assess else "never_scanned",
                "created_at": t.created_at.isoformat(),
            }
        )
    return results


@router.post("/quick-scan", status_code=201)
def quick_url_scan(
    payload: QuickScanRequest,
    principal: Principal = Depends(require_permission("assessments:run")),
    db: Session = Depends(get_db),
) -> dict:
    """Create target directly from URL and launch all applicable tools automatically."""
    settings = get_settings()
    raw_target = payload.target_identifier.strip()
    if payload.asset_type in {"web", "api"} and "://" not in raw_target:
        raw_target = f"https://{raw_target}"

    parsed = urlparse(raw_target)
    display_name = payload.name or parsed.netloc or raw_target

    project, target = _ensure_project_and_target(
        db,
        display_name=display_name,
        asset_type=payload.asset_type,
        identifier=raw_target,
        actor_id=principal.user_id,
    )

    auth_ref = payload.authorization_reference
    high_auth = payload.high_impact_authorized
    if payload.profile == "deep" and not high_auth:
        high_auth = True
        auth_ref = auth_ref or "LOCAL-WORKBENCH-AUTH"

    assessment = AssessmentOrchestrator.create_assessment(
        db,
        project_id=project.id,
        target_id=target.id,
        name=f"{payload.asset_type.upper()} Scan - {display_name}",
        assessment_type=payload.asset_type,
        profile=payload.profile,
        high_impact_authorized=high_auth,
        authorization_reference=auth_ref,
        actor_id=principal.user_id,
        actor_roles=principal.roles,
        allow_private_networks=settings.allow_private_network_targets,
    )
    assessment.status = "queued"
    db.commit()

    options: dict = {}
    if payload.proxy_url:
        options["proxy_url"] = payload.proxy_url.strip()
    if payload.spec_location:
        options["spec_location"] = payload.spec_location.strip()
    if payload.auth_header:
        options["headers"] = {"Authorization": payload.auth_header.strip()}

    if settings.use_inprocess_runner:
        enqueue_local_assessment(
            assessment.id,
            actor_roles=principal.roles,
            selected_scanners=None,
            options=options,
        )
    else:
        from core.celery_app import celery_app

        celery_app.send_task(
            "core.tasks.assessments.run_assessment",
            args=[str(assessment.id), None, sorted(principal.roles), options],
            queue=payload.asset_type,
        )

    return {
        "project_id": str(project.id),
        "target_id": str(target.id),
        "assessment_id": str(assessment.id),
        "target": raw_target,
        "status": "queued",
    }


@router.post("/upload-scan", status_code=201)
async def upload_binary_or_spec_and_scan(
    asset_type: Literal["api", "android", "ios", "thick_client"] = Form(...),
    file: UploadFile = File(...),
    base_url: str | None = Form(None),
    profile: Literal["quick", "standard", "deep"] = Form("standard"),
    principal: Principal = Depends(require_permission("assessments:run")),
    db: Session = Depends(get_db),
) -> dict:
    """Upload APK/AAB/IPA/EXE/DLL/MSI or API spec file and automatically run all tools."""
    settings = get_settings()
    settings.ensure_directories()

    safe_filename = Path(file.filename or "uploaded_artifact").name
    if not safe_filename:
        raise ValidationError("Uploaded file must have a valid filename.")

    upload_dir = settings.upload_storage_dir.resolve() / str(uuid4())
    upload_dir.mkdir(parents=True, exist_ok=True)
    dest_path = upload_dir / safe_filename
    with dest_path.open("wb") as out_fh:
        shutil.copyfileobj(file.file, out_fh)

    target_identifier = (base_url.strip() if base_url else "") or str(dest_path)
    display_name = safe_filename if asset_type != "api" else (base_url or safe_filename)

    project, target = _ensure_project_and_target(
        db,
        display_name=display_name,
        asset_type=asset_type,
        identifier=target_identifier,
        actor_id=principal.user_id,
    )

    assessment = AssessmentOrchestrator.create_assessment(
        db,
        project_id=project.id,
        target_id=target.id,
        name=f"{asset_type.upper()} Scan - {display_name}",
        assessment_type=asset_type,
        profile=profile,
        high_impact_authorized=False,
        authorization_reference=None,
        actor_id=principal.user_id,
        actor_roles=principal.roles,
        allow_private_networks=settings.allow_private_network_targets,
    )
    assessment.status = "queued"
    db.commit()

    options = {"spec_location": str(dest_path)} if asset_type == "api" else {}
    if settings.use_inprocess_runner:
        enqueue_local_assessment(
            assessment.id,
            actor_roles=principal.roles,
            selected_scanners=None,
            options=options,
        )
    else:
        from core.celery_app import celery_app

        celery_app.send_task(
            "core.tasks.assessments.run_assessment",
            args=[str(assessment.id), None, sorted(principal.roles), options],
            queue="api" if asset_type == "api" else "default",
        )

    return {
        "project_id": str(project.id),
        "target_id": str(target.id),
        "assessment_id": str(assessment.id),
        "uploaded_file": str(dest_path),
        "status": "queued",
    }
