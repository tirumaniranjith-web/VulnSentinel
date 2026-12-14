"""Live dashboard metrics and operational telemetry endpoints."""

from collections import defaultdict
from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from authentication.rbac import Principal, require_permission
from database.models import Assessment, Finding, Project, ScanJob
from database.session import get_db

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/summary")
def get_dashboard_summary(
    _: Principal = Depends(require_permission("projects:read")),
    db: Session = Depends(get_db),
) -> dict:
    """Return real-time operational metrics derived strictly from PostgreSQL."""
    total_projects = db.scalar(select(func.count()).select_from(Project)) or 0
    total_assessments = db.scalar(select(func.count()).select_from(Assessment)) or 0
    total_findings = db.scalar(select(func.count()).select_from(Finding)) or 0

    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
    for sev, count in db.execute(select(Finding.severity, func.count()).group_by(Finding.severity)):
        if sev in severity_counts:
            severity_counts[sev] = count

    validation_counts = {
        "confirmed": 0,
        "likely": 0,
        "potential": 0,
        "informational": 0,
        "false_positive": 0,
        "needs_manual_review": 0,
    }
    for status, count in db.execute(
        select(Finding.validation_status, func.count()).group_by(Finding.validation_status)
    ):
        if status in validation_counts:
            validation_counts[status] = count

    retest_counts = {
        "not_retested": 0,
        "still_vulnerable": 0,
        "remediated": 0,
        "partially_remediated": 0,
    }
    for rstatus, count in db.execute(
        select(Finding.retest_status, func.count()).group_by(Finding.retest_status)
    ):
        if rstatus in retest_counts:
            retest_counts[rstatus] = count

    assessment_distribution: dict[str, int] = defaultdict(int)
    for atype, count in db.execute(
        select(Assessment.assessment_type, func.count()).group_by(Assessment.assessment_type)
    ):
        assessment_distribution[atype] = count

    recent_assessments = [
        {
            "id": str(a.id),
            "name": a.name,
            "assessment_type": a.assessment_type,
            "profile": a.profile,
            "status": a.status,
            "progress_pct": a.progress_pct,
            "created_at": a.created_at.isoformat(),
        }
        for a in db.scalars(select(Assessment).order_by(Assessment.created_at.desc()).limit(10))
    ]

    failed_jobs = [
        {
            "id": str(j.id),
            "assessment_id": str(j.assessment_id),
            "scanner_name": j.scanner_name,
            "exit_code": j.exit_code,
            "error_message": j.error_message,
            "created_at": j.created_at.isoformat(),
        }
        for j in db.scalars(
            select(ScanJob).where(ScanJob.status == "failed").order_by(ScanJob.created_at.desc()).limit(10)
        )
    ]

    trend_map: dict[str, int] = defaultdict(int)
    for detected_at in db.scalars(select(Finding.detected_at)):
        day_key = detected_at.date().isoformat()
        trend_map[day_key] += 1
    trends = [{"date": day, "count": trend_map[day]} for day in sorted(trend_map.keys())[-30:]]

    return {
        "totals": {
            "projects": total_projects,
            "assessments": total_assessments,
            "findings": total_findings,
        },
        "severity_breakdown": severity_counts,
        "validation_breakdown": validation_counts,
        "confirmed_vs_potential": {
            "confirmed": validation_counts["confirmed"],
            "potential": validation_counts["potential"] + validation_counts["likely"],
        },
        "assessment_distribution": dict(assessment_distribution),
        "remediation_progress": retest_counts,
        "recent_scan_activities": recent_assessments,
        "scanner_execution_failures": failed_jobs,
        "vulnerability_trends": trends,
    }
