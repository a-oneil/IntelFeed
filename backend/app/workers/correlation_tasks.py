"""The correlation pipeline stage.

detect_correlation_events lives here, apart from the automation engine's
tasks: it persists correlation events (KEV additions, convergence, shared
infrastructure and the rest of app/intelligence/correlation_events.py) and
is part of the entry pipeline, not of automation. Flows consume the
resulting ``correlation.<type>`` outbox events from the stream.
"""

import logging
import random
import time as _time

from app.core.metrics import CELERY_TASK_DURATION_SECONDS, CELERY_TASKS_TOTAL, CORRELATION_EVENTS_TOTAL
from app.workers.celery_app import celery_app
from app.workers.db import run_async, worker_session
from app.workers.pipeline_logging import pipeline_stage

logger = logging.getLogger(__name__)


@celery_app.task(
    name="app.workers.correlation_tasks.detect_correlation_events",
    bind=True,
    max_retries=2,
    soft_time_limit=120,
    time_limit=180,
)
@pipeline_stage("correlation")
def detect_correlation_events(self, entry_id: str):
    """Detect correlation events for an entry after autolink/extraction have completed."""
    start = _time.monotonic()
    try:
        run_async(_detect_correlation_events(entry_id))
        CELERY_TASKS_TOTAL.labels(task_name="detect_correlation_events", status="success").inc()
    except Exception as exc:
        CELERY_TASKS_TOTAL.labels(task_name="detect_correlation_events", status="retry").inc()
        logger.error(f"Error detecting correlation events for entry {entry_id}: {exc}")
        raise self.retry(exc=exc, countdown=min(300, 2**self.request.retries * 10 + random.uniform(0, 10)))
    finally:
        CELERY_TASK_DURATION_SECONDS.labels(task_name="detect_correlation_events").observe(_time.monotonic() - start)


async def _detect_correlation_events(entry_id: str):
    import uuid

    from app.intelligence.correlation_events import correlate_new_entities

    async with worker_session() as db:
        events = await correlate_new_entities(db, uuid.UUID(entry_id))
        await db.commit()

        for event in events:
            CORRELATION_EVENTS_TOTAL.labels(event_type=event.event_type).inc()
            # The old rule engine keeps firing until the cut-over commit
            # removes it along with this dispatch.
            from app.workers.automation_tasks import run_correlation_automations

            run_correlation_automations.delay(event.to_dict())
            logger.info(f"Correlation event: {event.event_type} for entry {entry_id}")

        if not events:
            logger.debug(f"No correlation events for entry {entry_id}")
