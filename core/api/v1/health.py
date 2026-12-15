"""System health, readiness, and live operational metric endpoints."""

from fastapi import APIRouter, Depends
from redis import Redis
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from core.config import get_settings
from database.models import Assessment, Finding, Project, ScanJob, Target
from database.session import get_db
from scanner_adapters.docker_runner import DockerRunner
from scanner_adapters.registry import get_scanner_registry

router = APIRouter(prefix="/system", tags=["system"])


def check_database(db: Session) -> dict[str, str | bool]:
    try:
        db.execute(text("SELECT 1"))
        return {"healthy": True, "detail": "PostgreSQL/SQLAlchemy connection active"}
    except Exception as exc:
        return {"healthy": False, "detail": str(exc)}


def check_redis(redis_url: str) -> dict[str, str | bool]:
    try:
        client = Redis.from_url(redis_url, socket_connect_timeout=0.8, socket_timeout=0.8)
        ok = bool(client.ping())
        client.close()
        return {"healthy": ok, "detail": "Redis PING succeeded" if ok else "Redis PING failed"}
    except Exception as exc:
        return {"healthy": False, "detail": str(exc)}


@router.get("/health")
def system_health(db: Session = Depends(get_db)) -> dict:
    """Return real-time health of API, database, Redis, Docker, and live DB counts."""
    settings = get_settings()
    db_status = check_database(db)
    redis_status = check_redis(settings.redis_url)
    docker_ok, docker_msg = DockerRunner.is_daemon_available()

    counts = {
        "projects": 0,
        "targets": 0,
        "assessments": 0,
        "scan_jobs": 0,
        "findings": 0,
    }
    if db_status["healthy"]:
        counts = {
            "projects": db.scalar(select(func.count()).select_from(Project)) or 0,
            "targets": db.scalar(select(func.count()).select_from(Target)) or 0,
            "assessments": db.scalar(select(func.count()).select_from(Assessment)) or 0,
            "scan_jobs": db.scalar(select(func.count()).select_from(ScanJob)) or 0,
            "findings": db.scalar(select(func.count()).select_from(Finding)) or 0,
        }

    tools = get_scanner_registry().probe_all()
    ready_tools = sum(1 for t in tools if t.available)

    overall_status = "healthy" if db_status["healthy"] else "degraded"
    return {
        "service": settings.app_name,
        "version": settings.app_version,
        "environment": settings.app_env,
        "status": overall_status,
        "dependencies": {
            "database": db_status,
            "redis": redis_status,
            "docker": {"healthy": docker_ok, "detail": docker_msg},
        },
        "scanners": {
            "total": len(tools),
            "ready": ready_tools,
            "missing_or_unavailable": len(tools) - ready_tools,
        },
        "metrics": counts,
    }
