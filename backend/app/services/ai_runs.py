"""The model gateway: queue any Prompts-tab prompt on the ai queue.

POST /api/ai/runs validates up front: it refuses a run it cannot start
instead of queueing one that will fail. It then writes an AIRun row and
sends one Celery task to the ``ai`` queue, whose single-concurrency worker
paces every model call. There are no ad-hoc prompts: ``task_name`` must
name a built-in or custom prompt from AI Configuration > Prompts, so every
prompt a flow runs is visible, versioned and assigned to a model in one
place.
"""

import uuid
from datetime import UTC, datetime, timedelta

import structlog
from sqlalchemy import delete, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.caller import Caller
from app.ai.untrusted import fence_article
from app.models.ai_run import AIRun
from app.models.entry import Entry

logger = structlog.get_logger("app.ai_runs")

RUN_TASK = "app.workers.ai_run_tasks.execute_ai_run"

# Batch caps: enough for a morning briefing, not a backfill. Bigger jobs
# belong to the pipeline, not the gateway.
MAX_BATCH_ENTRIES = 200
BATCH_CONTENT_CHARS = 3000

# A run past these ages has no worker left to finish it. The task's hard
# time limit is 16 minutes, so 30 minutes of "running" means the worker
# was killed mid-run. A run still "queued" after a day lost its task (the
# queue was purged).
STALE_RUNNING_AFTER = timedelta(minutes=30)
STALE_QUEUED_AFTER = timedelta(days=1)


class GatewayRefused(Exception):
    """The run cannot be queued; ``code`` names why."""

    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(message)


async def start_run(
    db: AsyncSession,
    *,
    user_id: uuid.UUID,
    task_name: str,
    variables: dict | None,
    entry_id: uuid.UUID | None,
    entry_ids: list[uuid.UUID] | None,
    fold_threads: bool,
    force: bool,
    flow_id: str | None,
) -> AIRun:
    """Validate, store and queue one run. Raises GatewayRefused when it can't run."""
    from app.ai import engine as ai_engine
    from app.services.engine_switch import is_stopped_async

    if await is_stopped_async():
        raise GatewayRefused("engine_stopped", "The engine is stopped; runs would sit in the queue")

    caller = Caller.automation(user_id) if flow_id else Caller.user(user_id)
    try:
        resolved = await ai_engine.resolve_assignment(db, caller, task_name, allowance=False)
    except Exception as e:  # e.g. UserKeyRequired: the worker could not run it either
        raise GatewayRefused("not_available", str(e))
    if resolved is None:
        raise GatewayRefused("not_configured", f"No model is assigned to the task '{task_name}'")

    if entry_ids and len(entry_ids) > MAX_BATCH_ENTRIES:
        raise GatewayRefused("too_many_entries", f"At most {MAX_BATCH_ENTRIES} entries per run")

    run = AIRun(
        user_id=user_id,
        task_name=task_name,
        variables=_fence_caller_variables(variables or {}),
        entry_id=entry_id,
        entry_ids=[str(e) for e in entry_ids] if entry_ids else None,
        fold_threads=fold_threads,
        force=force,
        flow_id=flow_id,
    )
    db.add(run)
    await db.commit()
    await db.refresh(run)

    from app.workers.celery_app import celery_app

    celery_app.send_task(RUN_TASK, kwargs={"run_id": str(run.id)}, queue="ai")
    return run


def _fence_caller_variables(variables: dict) -> dict:
    """Wrap caller-supplied text so prompts can tell it from instructions.

    Only top-level string values are fenced; the entry variables the worker
    builds keep the exact shape the Prompts-tab templates were written for.
    """
    out = {}
    for key, value in variables.items():
        if isinstance(value, str) and value.strip():
            out[key] = fence_article(value, source="caller")
        else:
            out[key] = value
    return out


def entry_app_url(entry_id) -> str:
    """The article's page in the app: absolute when ``public_base_url`` is set, else a path."""
    from app.config import settings

    base = (settings.public_base_url or "").rstrip("/")
    return f"{base}/?entry={entry_id}" if base else f"/?entry={entry_id}"


def thread_app_url(slug: str) -> str:
    """A story thread in the reader (threads have no page of their own)."""
    from app.config import settings

    return f"{(settings.public_base_url or '').rstrip('/')}/?thread={slug}"


# Pages that are not at /workbench/<type>/<id>.
_SUBJECT_PATHS = {"detection_rule": "rule", "intel_report": "report"}


def subject_app_url(subject_type: str, subject_id) -> str:
    """The page of an entity, rule, report or article: absolute when ``public_base_url`` is set, else a path."""
    if subject_type == "entry":
        return entry_app_url(subject_id)
    from app.config import settings

    base = (settings.public_base_url or "").rstrip("/")
    return f"{base}/workbench/{_SUBJECT_PATHS.get(subject_type, subject_type)}/{subject_id}"


def _entry_values(entry: Entry, *, content_cap: int | None = None) -> dict:
    text = entry.content_text or ""
    if content_cap:
        text = text[:content_cap]
    return {
        "id": str(entry.id),
        "title": entry.title or "Untitled",
        "content_text": text,
        "content_html": entry.content_html,
        "summary": entry.summary,
        "author": entry.author,
        "url": entry.url,
        "app_url": entry_app_url(entry.id),
        "published_at": str(entry.published_at) if entry.published_at else "",
    }


async def build_entry_variables(db: AsyncSession, run: AIRun) -> dict:
    """The entry/entries variables for a run, in the shape prompts expect.

    Single entry: ``{"entry": {...}}``. A batch folds to one article per
    story (unless the run opts out) and passes ``entries`` plus counts.
    """
    if run.entry_ids:
        ids = [uuid.UUID(str(e)) for e in run.entry_ids]
        entries = list((await db.execute(select(Entry).where(Entry.id.in_(ids)))).scalars().all())
        entries.sort(key=lambda e: ids.index(e.id))
        total_articles = len(entries)
        coverage: dict = {}
        if run.fold_threads:
            from app.intelligence.story_threads import fold_by_thread

            entries, coverage = await fold_by_thread(db, entries)
        from app.models.feed import Feed

        feed_ids = {e.feed_id for e in entries}
        feed_titles = dict((await db.execute(select(Feed.id, Feed.title).where(Feed.id.in_(feed_ids)))).all())
        dicts = []
        for e in entries:
            story = coverage.get(e.id, {})
            values = _entry_values(e, content_cap=BATCH_CONTENT_CHARS)
            values.update(
                {
                    "feed_title": feed_titles.get(e.feed_id) or "",
                    "thread_title": story.get("thread_title", ""),
                    "outlet_count": story.get("outlet_count", 0),
                    "also_reported_by": story.get("also_reported_by", 0),
                }
            )
            dicts.append(values)
        return {
            "entries": dicts,
            "entry_count": len(dicts),
            "article_count": total_articles,
            "entry": dicts[0] if dicts else {},
        }
    if run.entry_id:
        entry = await db.get(Entry, run.entry_id)
        if entry is None:
            raise GatewayRefused("entry_not_found", f"Entry {run.entry_id} not found")
        return {"entry": _entry_values(entry)}
    return {}


async def execute_run(db: AsyncSession, run: AIRun) -> None:
    """Run one queued row to completion (the ai-queue worker's body)."""
    from app.ai.engine import run_task
    from app.services.outbox import emit_event

    run_id = run.id
    run.status = "running"
    run.started_at = datetime.now(UTC)
    db.add(run)
    await db.commit()

    caller = Caller.automation(run.user_id) if run.flow_id else Caller.user(run.user_id)
    try:
        variables = dict(run.variables or {})
        variables.update(await build_entry_variables(db, run))
        result = await run_task(
            db=db,
            user_id=run.user_id,
            task_name=run.task_name,
            variables=variables,
            entry_id=run.entry_id,
            force=run.force,
            caller=caller,
        )
        if result is None:
            run.status = "failed"
            run.error = f"No model is assigned to the task '{run.task_name}'"
        elif isinstance(result, dict) and result.get("_error") and "_extraction_status" not in result:
            run.status = "failed"
            run.error = str(result.get("_error"))[:2000]
            run.result = result
        else:
            run.status = "completed"
            run.result = result if isinstance(result, dict) else {"text": result}
    except GatewayRefused as e:
        run.status = "failed"
        run.error = str(e)
    except Exception as e:
        logger.warning("ai run failed", run_id=str(run_id), exc_info=True)
        # A database error leaves the session in a failed transaction. Roll
        # back and re-load the row so the failure can be written.
        await db.rollback()
        await db.refresh(run)
        run.result = None
        run.status = "failed"
        run.error = str(e)[:2000]
    run.completed_at = datetime.now(UTC)
    db.add(run)
    await emit_event(
        db,
        "ai_run.completed",
        subject_type="ai_run",
        subject_id=str(run.id),
        audience="owner",
        owner_user_id=run.user_id,
        payload={"task_name": run.task_name, "status": run.status, "flow_id": run.flow_id},
    )
    await db.commit()

    if run.flow_id:
        from app.services.automation_activity import record_activity

        duration = None
        if run.started_at and run.completed_at:
            duration = int((run.completed_at - run.started_at).total_seconds() * 1000)
        await record_activity(
            flow_id=run.flow_id,
            owner_user_id=run.user_id,
            kind="ai_run",
            name=run.task_name,
            status="error" if run.status == "failed" else "success",
            error=run.error,
            duration_ms=duration,
            entry_id=run.entry_id,
        )


async def fail_stale_runs(db: AsyncSession, now: datetime) -> int:
    """Mark runs no worker will finish as failed, so a caller polling them gets an end.

    The caller commits.
    """
    result = await db.execute(
        update(AIRun)
        .where(
            or_(
                (AIRun.status == "running") & (AIRun.started_at < now - STALE_RUNNING_AFTER),
                (AIRun.status == "queued") & (AIRun.created_at < now - STALE_QUEUED_AFTER),
            )
        )
        .values(status="failed", error="The AI worker stopped before this run finished.", completed_at=now)
    )
    return result.rowcount or 0


async def prune_finished_runs(db: AsyncSession, cutoff: datetime) -> int:
    """Delete completed and failed runs created before ``cutoff``. The caller commits."""
    result = await db.execute(delete(AIRun).where(AIRun.status.in_(("completed", "failed")), AIRun.created_at < cutoff))
    return result.rowcount or 0
