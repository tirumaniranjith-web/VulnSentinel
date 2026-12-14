"""Evidence repository listing and safe artifact retrieval endpoints."""

from pathlib import Path
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from fastapi.responses import FileResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from authentication.rbac import Principal, require_permission
from core.exceptions import ResourceNotFoundError
from database.models import EvidenceArtifact
from database.session import get_db

router = APIRouter(prefix="/evidence", tags=["evidence"])


@router.get("")
def list_evidence(
    finding_id: UUID | None = Query(None),
    _: Principal = Depends(require_permission("projects:read")),
    db: Session = Depends(get_db),
) -> list[dict]:
    stmt = select(EvidenceArtifact).order_by(EvidenceArtifact.created_at.desc())
    if finding_id:
        stmt = stmt.where(EvidenceArtifact.finding_id == finding_id)
    return [
        {
            "id": str(e.id),
            "finding_id": str(e.finding_id),
            "scan_job_id": str(e.scan_job_id) if e.scan_job_id else None,
            "artifact_type": e.artifact_type,
            "storage_path": e.storage_path,
            "sha256_digest": e.sha256_digest,
            "mime_type": e.mime_type,
            "size_bytes": e.size_bytes,
            "redacted": e.redacted,
            "metadata": e.metadata_json,
            "created_at": e.created_at.isoformat(),
        }
        for e in db.scalars(stmt)
    ]


@router.get("/{artifact_id}/download")
def download_evidence(
    artifact_id: UUID,
    _: Principal = Depends(require_permission("projects:read")),
    db: Session = Depends(get_db),
) -> FileResponse:
    artifact = db.get(EvidenceArtifact, artifact_id)
    if artifact is None:
        raise ResourceNotFoundError(f"Evidence artifact '{artifact_id}' not found.")
    path = Path(artifact.storage_path)
    if not path.is_file():
        raise ResourceNotFoundError("Evidence artifact file is missing from storage.")
    return FileResponse(
        path=path,
        media_type=artifact.mime_type or "application/octet-stream",
        filename=path.name,
    )
