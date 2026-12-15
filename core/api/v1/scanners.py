"""Scanner registry and live tool availability endpoints."""

from dataclasses import asdict

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from authentication.rbac import Principal, require_permission
from core.api.v1.schemas import ScannerStatusResponse
from database.models import ScannerTool
from database.session import get_db
from scanner_adapters.registry import get_scanner_registry

router = APIRouter(prefix="/scanners", tags=["scanners"])


@router.get("/status", response_model=list[ScannerStatusResponse])
def get_scanner_status(
    _: Principal = Depends(require_permission("projects:read")),
) -> list[ScannerStatusResponse]:
    """Probe all registered external security tools and return real availability."""
    statuses = get_scanner_registry().probe_all()
    return [ScannerStatusResponse(**asdict(item)) for item in statuses]


@router.post("/sync", response_model=list[ScannerStatusResponse])
def sync_scanner_inventory(
    _: Principal = Depends(require_permission("system:admin")),
    db: Session = Depends(get_db),
) -> list[ScannerStatusResponse]:
    """Probe all registered tools and persist availability snapshot into scanner_tools."""
    statuses = get_scanner_registry().probe_all(use_cache=False)
    for item in statuses:
        existing = db.scalar(select(ScannerTool).where(ScannerTool.name == item.name))
        if existing is None:
            existing = ScannerTool(
                name=item.name,
                category=item.category,
                execution_mode=item.execution_mode,
                binary_or_image=item.binary_or_image,
            )
            db.add(existing)
        existing.category = item.category
        existing.execution_mode = item.execution_mode
        existing.binary_or_image = item.binary_or_image
        existing.version = item.version
        existing.is_available = item.available
        existing.last_checked_at = item.checked_at
        existing.health_details = {"status": item.status, "message": item.message}

    db.commit()
    return [ScannerStatusResponse(**asdict(item)) for item in statuses]
