"""Celery signal handlers that persist job_runs rows for scheduled (registry)
tasks and for requested runs: runs the API, a tool or a flow queued through
app/services/task_runs.queue_task.

Scheduled jobs are always recorded. The requestable tasks below are recorded
only when the run was requested (its id carries a mark in Redis), so a feed
fetch the dispatcher queues leaves no row. Per-entry pipeline tasks would
produce ~100k rows/day and are covered by entry_pipeline_runs instead.
A failure emits ``job.failed``; a requested run that succeeds emits
``job.completed`` with its counts. Both carry the flow and event depth of
the call that requested the run, when a flow did. Every handler swallows its own errors:
run tracking must never break a task.

Wired by importing this module in celery_app.py.
"""

import logging
import time
from datetime import UTC, datetime

from celery.signals import task_failure, task_postrun, task_prerun, task_retry

from app.services.outbox import emit_event
from app.workers.job_registry import JOB_REGISTRY

logger = logging.getLogger(__name__)

# task path -> registry job key
KNOWN_JOB_TASKS: dict[str, str] = {job["task"]: key for key, job in JOB_REGISTRY.items()}

#: Tasks that are not scheduled jobs but can be requested (by the API, a tool
#: or a flow): task path -> the job name their runs are recorded under.
REQUESTABLE_TASKS: dict[str, str] = {
    "app.workers.entity_maintenance_tasks.review_duplicate_entities": "review-duplicates",
    "app.workers.maintenance.generate_threat_briefs": "generate-threat-briefs",
    "app.workers.daily_summary_tasks.generate_daily_summaries": "generate-daily-summaries",
    "app.workers.entity_maintenance_tasks.kickoff_name_normalization_ai": "propose-name-fixes",
    "app.workers.entity_maintenance_tasks.ai_enrich_gap_batch": "enrich-gap",
    "app.workers.intel_feed_tasks.rescan_all_feeds_extraction": "rescan-all-extraction",
    "app.workers.intel_feed_tasks.rescan_recent_entries": "autolink-rescan",
    "app.workers.intel_feed_tasks.backfill_paragraph_indices": "backfill-proximity",
    "app.workers.intel_feed_tasks.revalidate_autolinks": "autolink-revalidate",
    "app.workers.intel_feed_tasks.reset_correlation_engine": "reset-correlation",
    "app.workers.intel_feed_tasks.bulk_extract_intelligence": "bulk-extract",
    "app.workers.intel_feed_tasks.rebuild_search_index": "rebuild-search-index",
    "app.workers.intel_feed_tasks.sync_entity_indexes": "sync-entity-indexes",
    "app.workers.feed_tasks.fetch_feed": "fetch-feed",
    "app.workers.feed_tasks.full_sync_github_feed": "full-sync-feed",
    "app.workers.proposal_apply_tasks.bulk_apply_proposals": "bulk-apply-proposals",
}

_STARTED_ATTR = "_intelfeed_job_run_started"

_mark_client = None


def _request_mark(task_id: str | None) -> dict | None:
    """The mark queue_task left for this run, or None (a scheduled run)."""
    global _mark_client
    if not task_id:
        return None
    try:
        import json

        import redis as _redis

        from app.config import settings
        from app.services.task_runs import MARK_PREFIX

        if _mark_client is None:
            _mark_client = _redis.from_url(settings.redis_url, decode_responses=True, socket_timeout=2)
        raw = _mark_client.get(MARK_PREFIX + task_id)
        return json.loads(raw) if raw else None
    except Exception:
        logger.debug("requested-run mark lookup failed", exc_info=True)
        return None


def _clear_mark(task_id: str | None) -> None:
    try:
        if task_id and _mark_client is not None:
            from app.services.task_runs import MARK_PREFIX

            _mark_client.delete(MARK_PREFIX + task_id)
    except Exception:
        logger.debug("requested-run mark clear failed", exc_info=True)


def _tracked(task_name: str) -> bool:
    return task_name in KNOWN_JOB_TASKS or task_name in REQUESTABLE_TASKS


def _clip(value, depth: int = 0):
    """JSON-safe, size-bounded rendering of task args/results for JobRun.detail."""
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return value if len(value) <= 200 else value[:200] + "…"
    if isinstance(value, dict) and depth < 2:
        clipped = {str(k)[:60]: _clip(v, depth + 1) for k, v in list(value.items())[:20]}
        if len(value) > 20:
            clipped["…"] = f"+{len(value) - 20} more keys"
        return clipped
    if isinstance(value, (list, tuple, set)) and depth < 2:
        items = list(value)
        clipped = [_clip(v, depth + 1) for v in items[:10]]
        if len(items) > 10:
            clipped.append(f"… +{len(items) - 10} more")
        return clipped
    return str(value)[:200]


#: The three counts an enrichment source's job reports — ``fetched`` (records
#: or answers the source returned), ``changed`` (answers that differed from what
#: was stored) and ``written`` (entities whose columns or links changed) — and,
#: for a job that doesn't name one, the stat it reports under another name. A
#: job declared with ``counts=False`` in its manifest reports none of them.
COUNT_KEYS: dict[str, tuple[str, ...]] = {
    "fetched": (
        "fetched",
        "total_scores",
        "records",
        "rows",
        "catalog",
        "cards",
        "looked_up",
        "listed",
        "modules_seen",
        "clusters",
        "parsed",
        "scanned",
        "checked",
        "attempted",
    ),
    "changed": ("changed", "updated", "cves_updated", "score_changes"),
    "written": ("written", "updated", "cves_updated", "alias_rows", "ranked", "mapped", "enriched"),
}


def job_counts(task_name: str, result):
    """A source job's result with ``fetched``, ``changed`` and ``written`` first
    (None when the job reports nothing like it), so every enrichment job's
    job_runs.detail reads the same; other jobs' results pass through."""
    job = JOB_REGISTRY.get(KNOWN_JOB_TASKS.get(task_name, ""), {})
    if (
        not job.get("source")
        or job.get("counts") is False
        or not isinstance(result, dict)
        or result.get("skipped") == "source disabled"
    ):
        return result
    counts = {
        key: next(
            (result[k] for k in aliases if isinstance(result.get(k), int) and not isinstance(result.get(k), bool)),
            None,
        )
        for key, aliases in COUNT_KEYS.items()
    }
    if None in counts.values() and "stopped" not in result:
        logger.warning("%s reported no %s count", task_name, ", ".join(k for k, v in counts.items() if v is None))
    return {**counts, **{k: v for k, v in result.items() if k not in counts}}


def _task_detail(args, kwargs, retval, task_name: str = "") -> dict | None:
    """Clipped {"args", "kwargs", "result"} — what the job ran against and what it did."""
    detail: dict = {}
    try:
        if args:
            detail["args"] = _clip(list(args))
        if kwargs:
            detail["kwargs"] = _clip(dict(kwargs))
        if retval is not None:
            detail["result"] = _clip(job_counts(task_name, retval))
    except Exception:
        logger.debug("job_run detail capture failed", exc_info=True)
    return detail or None


def _int_counts(result, cap: int) -> dict[str, int]:
    """The integer values of a task's result dict, at most ``cap`` of them."""
    if not isinstance(result, dict):
        return {}
    counts = {k: v for k, v in result.items() if isinstance(v, int) and not isinstance(v, bool)}
    return dict(list(counts.items())[:cap])


def _flow_cause(mark: dict | None) -> dict:
    """emit_event arguments naming the flow whose call requested this run, if one did."""
    if not mark or not mark.get("flow"):
        return {}
    depth = mark.get("depth")
    return {"caused_by_flow": str(mark["flow"]), "depth": depth if isinstance(depth, int) else 1}


def _record_run(
    task_name: str,
    task_id: str | None,
    status: str,
    started: float | None,
    error: str | None,
    detail: dict | None = None,
    mark: dict | None = None,
) -> None:
    from app.models.job_run import JobRun
    from app.workers.db import run_async, worker_session

    now = datetime.now(UTC)
    duration_ms = int((time.monotonic() - started) * 1000) if started else None

    job_key = KNOWN_JOB_TASKS.get(task_name) or REQUESTABLE_TASKS.get(task_name) or task_name
    result = (detail or {}).get("result")

    async def _write():
        async with worker_session() as db:
            db.add(
                JobRun(
                    task_name=task_name,
                    job_key=job_key[:60],
                    celery_task_id=task_id,
                    status=status,
                    started_at=now,  # approximate; duration_ms carries the precise timing
                    finished_at=now,
                    duration_ms=duration_ms,
                    error=(error or None) and str(error)[:4000],
                    detail=detail,
                )
            )
            if status == "error":
                await emit_event(
                    db,
                    "job.failed",
                    subject_type="job",
                    subject_id=job_key,
                    audience="admin",
                    payload={
                        "task_id": task_id,
                        "job": job_key,
                        "task_name": task_name,
                        "by": (mark or {}).get("by"),
                        "error": (str(error) if error else "")[:300],
                    },
                    **_flow_cause(mark),
                )
            elif status == "success" and mark is not None:
                # A requested run: say it finished, with the counts the task
                # returned, under the id the requester got back.
                await emit_event(
                    db,
                    "job.completed",
                    subject_type="job",
                    subject_id=job_key,
                    audience="admin",
                    payload={
                        "task_id": task_id,
                        "job": job_key,
                        "task_name": task_name,
                        "by": mark.get("by"),
                        "duration_ms": duration_ms,
                        # A task's own outcome word (ok, disabled, provider_paused…), when it reports one.
                        "result": result.get("status")
                        if isinstance(result, dict) and isinstance(result.get("status"), str)
                        else None,
                        "counts": _int_counts(result, 16),
                    },
                    **_flow_cause(mark),
                )
            if status == "success" and JOB_REGISTRY.get(job_key, {}).get("source"):
                # Every enrichment source's job reports a finished run as
                # source.synced, with the counts the job returned.
                await emit_event(
                    db,
                    "source.synced",
                    subject_type="source",
                    subject_id=job_key,
                    audience="admin",
                    payload={"source": job_key, "counts": _int_counts(result, 12)},
                )
            await db.commit()

    run_async(_write())


@task_prerun.connect
def _job_run_prerun(task_id=None, task=None, **_kwargs):
    try:
        if task is not None and _tracked(task.name):
            setattr(task.request, _STARTED_ATTR, time.monotonic())
    except Exception:
        logger.debug("job_run prerun tracking failed", exc_info=True)


@task_postrun.connect
def _job_run_postrun(task_id=None, task=None, state=None, args=None, kwargs=None, retval=None, **_kwargs):
    try:
        if task is None or not _tracked(task.name):
            return
        started = getattr(task.request, _STARTED_ATTR, None)
        # FAILURE is recorded by the task_failure handler (it has the exception)
        if state == "FAILURE":
            return
        mark = _request_mark(task_id)
        if task.name not in KNOWN_JOB_TASKS and mark is None:
            return  # a requestable task nobody requested (the dispatcher's fetches)
        status = "success" if state == "SUCCESS" else (state or "success").lower()
        if (
            mark is None
            and status == "success"
            and not retval
            and not JOB_REGISTRY[KNOWN_JOB_TASKS[task.name]].get("record_idle", True)
        ):
            return
        _record_run(
            task.name, task_id, status, started, None, detail=_task_detail(args, kwargs, retval, task.name), mark=mark
        )
        # A retry keeps the task id, so the mark stays until the run ends.
        if state == "SUCCESS":
            _clear_mark(task_id)
    except Exception:
        logger.debug("job_run postrun tracking failed", exc_info=True)


@task_failure.connect
def _job_run_failure(task_id=None, exception=None, sender=None, args=None, kwargs=None, **_kwargs):
    try:
        if sender is None or not _tracked(sender.name):
            return
        mark = _request_mark(task_id)
        if sender.name not in KNOWN_JOB_TASKS and mark is None:
            return
        started = getattr(sender.request, _STARTED_ATTR, None)
        _record_run(
            sender.name, task_id, "error", started, repr(exception), detail=_task_detail(args, kwargs, None), mark=mark
        )
        _clear_mark(task_id)
    except Exception:
        logger.debug("job_run failure tracking failed", exc_info=True)


@task_retry.connect
def _job_run_retry(request=None, reason=None, sender=None, **_kwargs):
    try:
        if sender is None or sender.name not in KNOWN_JOB_TASKS:
            return
        _record_run(sender.name, getattr(request, "id", None), "retry", None, repr(reason))
    except Exception:
        logger.debug("job_run retry tracking failed", exc_info=True)
