"""In-process background scan runner when running locally without Redis/Celery."""

from concurrent.futures import ThreadPoolExecutor
from uuid import UUID

from core.logging import get_logger
from database.base import utc_now
from database.models import Assessment
from database.session import SessionLocal

logger = get_logger(__name__)

_executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="vs-scan")


def _run_assessment_worker(
    assessment_id: UUID,
    actor_roles: frozenset[str],
    selected_scanners: list[str] | None,
    options: dict | None,
) -> None:
    from core.orchestrator import AssessmentOrchestrator

    with SessionLocal() as db:
        try:
            AssessmentOrchestrator.execute_assessment_sync(
                db,
                assessment_id=assessment_id,
                actor_roles=actor_roles,
                selected_scanners=selected_scanners,
                options=options,
            )
        except Exception as exc:
            logger.exception("Background assessment failed", extra={"assessment_id": str(assessment_id)})
            assess = db.get(Assessment, assessment_id)
            if assess is not None:
                assess.status = "failed"
                assess.progress_pct = 100
                assess.completed_at = utc_now()
                db.commit()


def enqueue_local_assessment(
    assessment_id: UUID,
    *,
    actor_roles: frozenset[str],
    selected_scanners: list[str] | None = None,
    options: dict | None = None,
) -> None:
    """Dispatch an assessment asynchronously on the local thread pool."""
    _executor.submit(_run_assessment_worker, assessment_id, actor_roles, selected_scanners, options)
