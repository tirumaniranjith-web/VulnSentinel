"""API v1 router aggregator."""

from fastapi import APIRouter

from core.api.v1 import (
    assessments,
    auth,
    dashboard,
    evidence,
    findings,
    health,
    projects,
    reports,
    scanners,
    settings_admin,
    targets_scan,
)

api_v1_router = APIRouter(prefix="/api/v1")
api_v1_router.include_router(health.router)
api_v1_router.include_router(dashboard.router)
api_v1_router.include_router(auth.router)
api_v1_router.include_router(projects.router)
api_v1_router.include_router(targets_scan.router)
api_v1_router.include_router(assessments.router)
api_v1_router.include_router(scanners.router)
api_v1_router.include_router(findings.router)
api_v1_router.include_router(evidence.router)
api_v1_router.include_router(reports.router)
api_v1_router.include_router(settings_admin.router)
