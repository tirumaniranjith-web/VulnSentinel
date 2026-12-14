"""Celery application configuration and queue routing for VulnSentinel."""

from celery import Celery

from core.config import get_settings

settings = get_settings()

celery_app = Celery(
    "vulnsentinel",
    broker=settings.celery_broker_url,
    backend=settings.celery_result_backend,
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    task_default_queue="default",
    task_routes={
        "core.tasks.web.*": {"queue": "web"},
        "core.tasks.api.*": {"queue": "api"},
        "core.tasks.mobile.*": {"queue": "mobile"},
        "core.tasks.thickclient.*": {"queue": "thickclient"},
    },
)


@celery_app.task(name="core.tasks.health.ping")
def worker_ping() -> dict[str, str]:
    """Lightweight worker health verification task."""
    return {"status": "pong"}


@celery_app.task(name="core.tasks.assessments.run_assessment")
def run_assessment_task(
    assessment_id: str,
    selected_scanners: list[str] | None = None,
    actor_roles: list[str] | None = None,
    options: dict | None = None,
) -> dict:
    """Celery worker entry point delegating to AssessmentOrchestrator."""
    from uuid import UUID
    from core.orchestrator import AssessmentOrchestrator
    from database.session import SessionLocal

    with SessionLocal() as db:
        return AssessmentOrchestrator.execute_assessment_sync(
            db,
            assessment_id=UUID(assessment_id),
            actor_roles=frozenset(actor_roles or ["assessor"]),
            selected_scanners=selected_scanners,
            options=options,
        )
