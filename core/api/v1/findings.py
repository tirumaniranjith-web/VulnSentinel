"""Vulnerability findings, triage, retest, comments, and deep-dive endpoints."""

from uuid import UUID

from fastapi import APIRouter, Depends, File, Form, Query, UploadFile
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from authentication.rbac import Principal, require_permission
from authentication.service import record_audit_log
from core.exceptions import ResourceNotFoundError
from database.base import utc_now
from database.models import Assessment, EvidenceArtifact, Finding, FindingComment, FindingRetest
from database.session import get_db
from evidence_engine.store import EvidenceStore
from scanner_adapters.burp_parser import parse_burp_xml_issues
from vulnerability_engine.engine import VulnerabilityIntelligenceEngine
from vulnerability_engine.schema import RetestStatus, ValidationStatus

router = APIRouter(prefix="/findings", tags=["findings"])


class FindingStatusUpdate(BaseModel):
    validation_status: ValidationStatus
    notes: str | None = None


class FindingRetestCreate(BaseModel):
    new_status: RetestStatus
    notes: str | None = None


class FindingCommentCreate(BaseModel):
    body: str


class FindingAssignRequest(BaseModel):
    assigned_to: UUID | None = None


def _serialize_finding(f: Finding, include_details: bool = False) -> dict:
    payload = {
        "id": str(f.id),
        "project_id": str(f.project_id),
        "assessment_id": str(f.assessment_id),
        "title": f.title,
        "affected_asset": f.affected_asset,
        "url_or_component": f.url_or_component,
        "http_method": f.http_method,
        "parameter": f.parameter,
        "scanner_source": f.scanner_source,
        "severity": f.severity,
        "confidence": float(f.confidence),
        "validation_status": f.validation_status,
        "retest_status": f.retest_status,
        "cvss_v4_score": float(f.cvss_v4_score) if f.cvss_v4_score is not None else None,
        "cvss_v3_score": float(f.cvss_v3_score) if f.cvss_v3_score is not None else None,
        "cvss_vector": f.cvss_vector,
        "epss_score": float(f.epss_score) if f.epss_score is not None else None,
        "cwe_id": f.cwe_id,
        "cve_id": f.cve_id,
        "owasp_category": f.owasp_category,
        "analysis_mode": f.analysis_mode,
        "corroborated_by": f.corroborated_by,
        "assigned_to": str(f.assigned_to) if f.assigned_to else None,
        "detected_at": f.detected_at.isoformat(),
    }
    if include_details:
        payload.update(
            {
                "description": f.description,
                "reproduction_steps": f.reproduction_steps,
                "actual_result": f.actual_result,
                "expected_result": f.expected_result,
                "technical_impact": f.technical_impact,
                "business_impact": f.business_impact,
                "remediation": f.remediation,
                "references": f.references,
                "evidence_artifacts": [
                    {
                        "id": str(e.id),
                        "artifact_type": e.artifact_type,
                        "storage_path": e.storage_path,
                        "sha256_digest": e.sha256_digest,
                        "mime_type": e.mime_type,
                        "size_bytes": e.size_bytes,
                        "redacted": e.redacted,
                        "metadata": e.metadata_json,
                        "created_at": e.created_at.isoformat(),
                    }
                    for e in f.evidence_artifacts
                ],
                "comments": [
                    {
                        "id": str(c.id),
                        "author_id": str(c.author_id) if c.author_id else None,
                        "body": c.body,
                        "created_at": c.created_at.isoformat(),
                    }
                    for c in f.comments
                ],
            }
        )
    return payload


@router.get("")
def list_findings(
    project_id: UUID | None = Query(None),
    target_id: UUID | None = Query(None),
    assessment_id: UUID | None = Query(None),
    severity: str | None = Query(None),
    validation_status: str | None = Query(None),
    _: Principal = Depends(require_permission("projects:read")),
    db: Session = Depends(get_db),
) -> list[dict]:
    stmt = select(Finding).order_by(Finding.detected_at.desc())
    if project_id:
        stmt = stmt.where(Finding.project_id == project_id)
    if target_id:
        stmt = stmt.where(Finding.target_id == target_id)
    if assessment_id:
        stmt = stmt.where(Finding.assessment_id == assessment_id)
    if severity:
        stmt = stmt.where(Finding.severity == severity)
    if validation_status:
        stmt = stmt.where(Finding.validation_status == validation_status)
    return [_serialize_finding(f) for f in db.scalars(stmt)]


@router.get("/{finding_id}")
def get_finding_deep_dive(
    finding_id: UUID,
    _: Principal = Depends(require_permission("projects:read")),
    db: Session = Depends(get_db),
) -> dict:
    finding = db.scalar(
        select(Finding)
        .options(selectinload(Finding.evidence_artifacts), selectinload(Finding.comments))
        .where(Finding.id == finding_id)
    )
    if finding is None:
        raise ResourceNotFoundError(f"Finding '{finding_id}' not found.")
    retests = [
        {
            "id": str(r.id),
            "previous_status": r.previous_status,
            "new_status": r.new_status,
            "notes": r.notes,
            "tested_at": r.tested_at.isoformat(),
        }
        for r in db.scalars(
            select(FindingRetest).where(FindingRetest.finding_id == finding_id).order_by(FindingRetest.tested_at.desc())
        )
    ]
    data = _serialize_finding(finding, include_details=True)
    data["retests"] = retests
    return data


@router.patch("/{finding_id}/status")
def update_finding_status(
    finding_id: UUID,
    payload: FindingStatusUpdate,
    principal: Principal = Depends(require_permission("findings:triage")),
    db: Session = Depends(get_db),
) -> dict:
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise ResourceNotFoundError(f"Finding '{finding_id}' not found.")
    old_status = finding.validation_status
    finding.validation_status = payload.validation_status
    record_audit_log(
        db,
        actor_id=principal.user_id,
        action="finding.status_update",
        resource_type="finding",
        resource_id=str(finding_id),
        details={"old_status": old_status, "new_status": payload.validation_status, "notes": payload.notes},
    )
    db.commit()
    db.refresh(finding)
    return _serialize_finding(finding)


@router.post("/{finding_id}/retest")
def record_finding_retest(
    finding_id: UUID,
    payload: FindingRetestCreate,
    principal: Principal = Depends(require_permission("findings:triage")),
    db: Session = Depends(get_db),
) -> dict:
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise ResourceNotFoundError(f"Finding '{finding_id}' not found.")
    previous = finding.retest_status
    finding.retest_status = payload.new_status
    retest = FindingRetest(
        finding_id=finding_id,
        tested_by=principal.user_id,
        previous_status=previous,
        new_status=payload.new_status,
        notes=payload.notes,
        tested_at=utc_now(),
    )
    db.add(retest)
    record_audit_log(
        db,
        actor_id=principal.user_id,
        action="finding.retest",
        resource_type="finding",
        resource_id=str(finding_id),
        details={"previous": previous, "new_status": payload.new_status},
    )
    db.commit()
    return {"finding_id": str(finding_id), "retest_status": finding.retest_status}


@router.post("/{finding_id}/comments", status_code=201)
def add_finding_comment(
    finding_id: UUID,
    payload: FindingCommentCreate,
    principal: Principal = Depends(require_permission("findings:triage")),
    db: Session = Depends(get_db),
) -> dict:
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise ResourceNotFoundError(f"Finding '{finding_id}' not found.")
    comment = FindingComment(finding_id=finding_id, author_id=principal.user_id, body=payload.body.strip())
    db.add(comment)
    db.commit()
    db.refresh(comment)
    return {"id": str(comment.id), "body": comment.body, "created_at": comment.created_at.isoformat()}


@router.patch("/{finding_id}/assign")
def assign_finding(
    finding_id: UUID,
    payload: FindingAssignRequest,
    principal: Principal = Depends(require_permission("findings:triage")),
    db: Session = Depends(get_db),
) -> dict:
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise ResourceNotFoundError(f"Finding '{finding_id}' not found.")
    finding.assigned_to = payload.assigned_to
    record_audit_log(
        db,
        actor_id=principal.user_id,
        action="finding.assign",
        resource_type="finding",
        resource_id=str(finding_id),
        details={"assigned_to": str(payload.assigned_to) if payload.assigned_to else None},
    )
    db.commit()
    return {"finding_id": str(finding_id), "assigned_to": str(finding.assigned_to) if finding.assigned_to else None}


@router.post("/import/burp-xml", status_code=201)
async def import_burp_xml(
    project_id: UUID = Form(...),
    assessment_id: UUID = Form(...),
    file: UploadFile = File(...),
    principal: Principal = Depends(require_permission("assessments:run")),
    db: Session = Depends(get_db),
) -> dict:
    """Import exported Burp Suite Pro XML issues into Vulnerability Intelligence for correlation."""
    assessment = db.get(Assessment, assessment_id)
    if assessment is None or assessment.project_id != project_id:
        raise ResourceNotFoundError("Assessment not found under specified project.")

    xml_bytes = await file.read()
    raw_records = parse_burp_xml_issues(xml_bytes)
    intel = VulnerabilityIntelligenceEngine(db)
    persisted = intel.ingest_records(
        project_id=project_id,
        assessment_id=assessment_id,
        target_id=assessment.target_id,
        scan_job_id=None,
        default_asset="burp-xml-import",
        scanner_name="burp",
        raw_records=raw_records,
        evidence_bytes=xml_bytes,
        evidence_filename=file.filename or "burp_export.xml",
    )
    record_audit_log(
        db,
        actor_id=principal.user_id,
        action="finding.import_burp_xml",
        resource_type="assessment",
        resource_id=str(assessment_id),
        details={"imported_count": len(persisted)},
    )
    db.commit()
    return {"imported_findings": len(persisted), "scanner_source": "burp"}


@router.post("/{finding_id}/screenshots", status_code=201)
async def upload_finding_screenshot(
    finding_id: UUID,
    file: UploadFile = File(...),
    principal: Principal = Depends(require_permission("findings:triage")),
    db: Session = Depends(get_db),
) -> dict:
    """Attach a PoC screenshot (PNG/JPG/WEBP) to a finding for inclusion in reports."""
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise ResourceNotFoundError(f"Finding '{finding_id}' not found.")

    content = await file.read()
    store = EvidenceStore()
    filename = file.filename or "poc_screenshot.png"
    path, digest, size = store.write_bytes(
        project_id=finding.project_id,
        assessment_id=finding.assessment_id,
        filename=filename,
        content=content,
    )
    artifact = EvidenceArtifact(
        finding_id=finding.id,
        scan_job_id=finding.scan_job_id,
        artifact_type="screenshot",
        storage_path=str(path),
        sha256_digest=digest,
        mime_type=file.content_type or "image/png",
        size_bytes=size,
    )
    db.add(artifact)
    record_audit_log(
        db,
        actor_id=principal.user_id,
        action="finding.screenshot_upload",
        resource_type="finding",
        resource_id=str(finding_id),
        details={"filename": filename, "sha256": digest},
    )
    db.commit()
    db.refresh(artifact)
    return {"id": str(artifact.id), "artifact_type": "screenshot", "sha256_digest": digest}
