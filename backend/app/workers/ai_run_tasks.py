"""Gateway runs on the ai queue.

One task per POST /api/ai/runs row. Routed to the ``ai`` queue in
celery_app.task_routes, so the single-concurrency AI worker paces these
with every other model call.
"""

import logging
import time

from app.core.metrics import CELERY_TASK_DURATION_SECONDS, CELERY_TASKS_TOTAL
from app.workers.celery_app import celery_app
from app.workers.db import run_async, worker_session

logger = logging.getLogger(__name__)


@celery_app.task(
    name="app.workers.ai_run_tasks.execute_ai_run",
    bind=True,
    max_retries=0,
    soft_time_limit=900,
    time_limit=960,
)
def execute_ai_run(self, run_id: str):
    """Execute one gateway run; the row carries the outcome, not the task state."""
    start = time.monotonic()
    try:
        run_async(_execute(run_id))
        CELERY_TASKS_TOTAL.labels(task_name="execute_ai_run", status="success").inc()
    except Exception:
        CELERY_TASKS_TOTAL.labels(task_name="execute_ai_run", status="error").inc()
        raise
    finally:
        CELERY_TASK_DURATION_SECONDS.labels(task_name="execute_ai_run").observe(time.monotonic() - start)


async def _execute(run_id: str):
    import uuid

    from app.models.ai_run import AIRun
    from app.services.ai_runs import execute_run

    async with worker_session() as db:
        run = await db.get(AIRun, uuid.UUID(run_id))
        if run is None:
            logger.warning("ai run %s not found", run_id)
            return
        if run.status not in ("queued", "running"):
            return
        await execute_run(db, run)
