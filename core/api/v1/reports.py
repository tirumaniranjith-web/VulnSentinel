"""CERT-In-style VAPT reporting generation and download endpoints."""

import hashlib
from pathlib import Path
from uuid import UUID

from fastapi import APIRouter, Depends
from fastapi.responses import FileResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from authentication.rbac import Principal, require_permission
from authentication.service import record_audit_log
from core.config import get_settings
from core.exceptions import ResourceNotFoundError
from database.base import utc_now
from database.models import Project, Report
from database.session import get_db
from reporting.contracts import ReportConfig
from reporting.generator import CertInStyleReportGenerator

router = APIRouter(prefix="/reports", tags=["reports"])


@router.get("")
def list_reports(
    _: Principal = Depends(require_permission("projects:read")),
    db: Session = Depends(get_db),
) -> list[dict]:
    reports = db.scalars(select(Report).order_by(Report.created_at.desc()))
    return [
        {
            "id": str(r.id),
            "project_id": str(r.project_id),
            "assessment_id": str(r.assessment_id) if r.assessment_id else None,
            "template_type": r.template_type,
            "format": r.format,
            "title": r.title,
            "status": r.status,
            "sha256_digest": r.sha256_digest,
            "created_at": r.created_at.isoformat(),
            "completed_at": r.completed_at.isoformat() if r.completed_at else None,
        }
        for r in reports
    ]


@router.post("/generate", status_code=201)
def generate_report(
    payload: ReportConfig,
    principal: Principal = Depends(require_permission("reports:generate")),
    db: Session = Depends(get_db),
) -> dict:
    project = db.get(Project, payload.project_id)
    if project is None:
        raise ResourceNotFoundError(f"Project '{payload.project_id}' not found.")

    settings = get_settings()
    settings.ensure_directories()

    report_row = Report(
        project_id=payload.project_id,
        assessment_id=payload.assessment_id,
        template_type=payload.template_type,
        format=payload.format,
        title=f"{payload.client_name} - {payload.template_type.replace('_', ' ').title()}",
        config=payload.model_dump(mode="json"),
        status="generating",
        generated_by=principal.user_id,
    )
    db.add(report_row)
    db.flush()

    generator = CertInStyleReportGenerator(db)
    output_path = generator.render(payload, settings.report_storage_dir)
    digest = hashlib.sha256(output_path.read_bytes()).hexdigest()

    report_row.file_path = str(output_path)
    report_row.sha256_digest = digest
    report_row.status = "completed"
    report_row.completed_at = utc_now()

    record_audit_log(
        db,
        actor_id=principal.user_id,
        action="report.generate",
        resource_type="report",
        resource_id=str(report_row.id),
        details={"format": payload.format, "template": payload.template_type},
    )
    db.commit()
    db.refresh(report_row)

    return {
        "id": str(report_row.id),
        "title": report_row.title,
        "format": report_row.format,
        "status": report_row.status,
        "file_path": report_row.file_path,
        "sha256_digest": report_row.sha256_digest,
    }


@router.get("/{report_id}/download")
def download_report(
    report_id: UUID,
    _: Principal = Depends(require_permission("projects:read")),
    db: Session = Depends(get_db),
) -> FileResponse:
    report = db.get(Report, report_id)
    if report is None or not report.file_path:
        raise ResourceNotFoundError(f"Report '{report_id}' not found.")
    path = Path(report.file_path)
    if not path.is_file():
        raise ResourceNotFoundError("Generated report file is missing from storage.")

    media_types = {
        "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "pdf": "application/pdf",
        "json": "application/json",
        "csv": "text/csv",
    }
    return FileResponse(
        path=path,
        media_type=media_types.get(report.format, "application/octet-stream"),
        filename=path.name,
    )
