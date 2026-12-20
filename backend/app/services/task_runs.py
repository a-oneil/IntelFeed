"""Requested runs: background work queued by the API, a tool or a flow.

``queue_task`` queues a Celery task under an id it chooses and marks that
id in Redis first. The worker's run tracking (app/workers/task_tracking.py)
reads the mark: a marked run is recorded in ``job_runs`` even when the task
is not a scheduled job, and on success it emits ``job.completed`` with the
task's counts, so whoever started it (a flow, the UI) can match the
``task_id`` it got back. Scheduled runs carry no mark, so beat never floods
the event stream.

A run a flow's call queued also records the flow and the call's event
depth in its mark. ``job.completed`` and ``job.failed`` carry both. The
flow's own trigger still receives them (they are the result it asked for),
and a flow that queues work on every result, or a chain of flows that queue
work for each other, stops at the depth limit (app/models/outbox_event.py).
"""

import json
import uuid

from app.models.outbox_event import current_flow_depth, current_flow_id

#: Redis key prefix for a requested run's mark. The value is JSON:
#: {"by": user id or null}, plus {"flow": tab id, "depth": n} for a flow's call.
MARK_PREFIX = "job_run:requested:"
#: How long a mark waits for its run: long enough for a deep AI queue.
MARK_TTL_SECONDS = 3 * 24 * 3600


async def queue_task(
    task,
    *,
    args: list | tuple | None = None,
    kwargs: dict | None = None,
    queue: str | None = None,
    user_id: uuid.UUID | str | None = None,
) -> str:
    """Queue ``task`` (a Celery task, or its registered name) and return its id."""
    from app.services.redis_client import get_redis

    task_id = str(uuid.uuid4())
    mark: dict = {"by": str(user_id) if user_id else None}
    flow_id = current_flow_id()
    if flow_id:
        mark["flow"] = flow_id
        mark["depth"] = current_flow_depth()
    try:
        r = await get_redis()
        await r.set(MARK_PREFIX + task_id, json.dumps(mark), ex=MARK_TTL_SECONDS)
    except Exception:  # a missing mark loses the event, never the work
        pass
    options: dict = {"task_id": task_id}
    if queue:
        options["queue"] = queue
    if isinstance(task, str):
        from app.workers.celery_app import celery_app

        celery_app.send_task(task, args=list(args or []), kwargs=kwargs or None, **options)
    else:
        task.apply_async(args=list(args or []), kwargs=kwargs or None, **options)
    return task_id
