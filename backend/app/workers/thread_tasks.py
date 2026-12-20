"""Story thread sweeper and narrator.

``rebuild_story_threads`` is pure SQL over pgvector and runs on the default
queue. ``narrate_story_threads`` calls a model and is routed to the serialized
``ai`` worker in celery_app's task_routes.
"""

import logging
import time

import redis
from sqlalchemy import text

from app.config import settings
from app.core.metrics import CELERY_TASK_DURATION_SECONDS, CELERY_TASKS_TOTAL
from app.services.outbox import emit_event
from app.services.system_settings import warm_settings_cache
from app.workers.celery_app import celery_app
from app.workers.db import run_async, worker_session

logger = logging.getLogger(__name__)


# One story pass at a time. The full sweep and the quick pass would otherwise
# race to add the same article (story_thread_entries.entry_id is unique) and the
# loser's whole transaction would roll back. Longer than the full sweep's hard
# time limit, so a killed worker's lock expires on its own.
LOCK_KEY = "story_threads:pass_lock"
LOCK_TTL_SECONDS = 1300
# The full sweep waits this long for a quick pass to finish; a quick pass takes
# seconds.
FULL_SWEEP_LOCK_WAIT_SECONDS = 120
# Never-checked entries one quick pass takes. A normal 15-minute embedding
# sweep produces 10–30; a backlog past this is left to the next pass.
QUICK_PASS_LIMIT = 200


def _acquire(r, wait_seconds: float) -> bool:
    deadline = time.monotonic() + wait_seconds
    while True:
        if r.set(LOCK_KEY, "1", nx=True, ex=LOCK_TTL_SECONDS):
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(2)


def _locked_pass(task_name: str, wait_seconds: float, run) -> dict:
    r = redis.from_url(settings.redis_url)
    if not _acquire(r, wait_seconds):
        r.close()
        return {"status": "locked"}
    start = time.monotonic()
    try:
        stats = run_async(run())
        logger.info("%s: %s", task_name, stats)
        CELERY_TASKS_TOTAL.labels(task_name=task_name, status="success").inc()
        return stats
    except Exception:
        CELERY_TASKS_TOTAL.labels(task_name=task_name, status="error").inc()
        logger.exception("%s failed", task_name)
        raise
    finally:
        CELERY_TASK_DURATION_SECONDS.labels(task_name=task_name).observe(time.monotonic() - start)
        try:
            r.delete(LOCK_KEY)
            r.close()
        except Exception:
            pass


@celery_app.task(name="app.workers.thread_tasks.rebuild_story_threads", soft_time_limit=1200, time_limit=1260)
def rebuild_story_threads(limit: int | None = None):
    """Attach new articles to the stories they continue; start threads for new stories."""
    return _locked_pass("rebuild_story_threads", FULL_SWEEP_LOCK_WAIT_SECONDS, lambda: _rebuild_story_threads(limit))


@celery_app.task(name="app.workers.thread_tasks.thread_new_entries", soft_time_limit=300, time_limit=330)
def thread_new_entries():
    """The quick pass: only entries no pass has checked yet. Queued by the embedding sweep.

    The full sweep re-offers every unthreaded article from the last week and
    takes minutes, so it runs every two hours; on its own it leaves a new article
    about a running story standing alone in the Priority Queue for up to that
    long. This pass looks at the new arrivals alone, in seconds. Skipped while a
    full sweep holds the lock: that sweep takes never-checked entries first.
    """
    return _locked_pass("thread_new_entries", 0, lambda: _rebuild_story_threads(QUICK_PASS_LIMIT, new_only=True))


async def _rebuild_story_threads(limit: int | None = None, new_only: bool = False) -> dict:
    from app.intelligence.story_threads import assign_entries
    from app.services.thread_narrative import ensure_spine

    async with worker_session() as db:
        await warm_settings_cache(db)
        if new_only and not settings.get("embeddings_enabled"):
            return {"status": "disabled"}
        stats = await assign_entries(
            db, limit=int(limit or settings.get("thread_sweep_limit") or 1500), new_only=new_only
        )
        # Hand the changed threads to the scorer. Popped rather than returned:
        # the id list is internal, and job_runs records this dict verbatim.
        changed = stats.pop("touched_thread_ids", [])
        # Every thread renders from its beat rows, so a thread without any does
        # not show. This writes a non-AI spine right away; the nightly narration
        # pass replaces it with an AI-written one.
        stale = (
            (
                await db.execute(
                    text(
                        """
                    SELECT t.id FROM story_threads t
                    LEFT JOIN story_thread_beats b ON b.thread_id = t.id
                    WHERE t.narrative_hash IS NULL OR b.id IS NULL
                    GROUP BY t.id
                    LIMIT 200
                    """
                    )
                )
            )
            .scalars()
            .all()
        )
        for thread_id in stale:
            await ensure_spine(db, thread_id, allow_ai=False)
        stats["spined"] = len(stale)
        # Membership just moved, so "confirmed by another outlet" may have too.
        from app.services.info_rating import sync_corroboration

        stats["info_ratings_changed"] = await sync_corroboration(db)
        await db.commit()

    # Outside the session: the rescore reads committed membership.
    if changed:
        from app.workers.signal_tasks import dispatch_thread_rescore

        dispatch_thread_rescore(changed)
        stats["rescore_threads"] = len(changed)
    return stats


@celery_app.task(name="app.workers.thread_tasks.narrate_story_threads", soft_time_limit=1800, time_limit=1860)
def narrate_story_threads(limit: int | None = None):
    """Write the AI spine for threads that changed since the last narration."""
    start = time.monotonic()
    try:
        stats = run_async(_narrate_story_threads(limit))
        logger.info("Story thread narration: %s", stats)
        CELERY_TASKS_TOTAL.labels(task_name="narrate_story_threads", status="success").inc()
        return stats
    except Exception:
        CELERY_TASKS_TOTAL.labels(task_name="narrate_story_threads", status="error").inc()
        logger.exception("Story thread narration failed")
        raise
    finally:
        CELERY_TASK_DURATION_SECONDS.labels(task_name="narrate_story_threads").observe(time.monotonic() - start)


# The nightly pass stops starting new timelines this long into its run. One
# timeline can take minutes on a single-GPU host, and a task killed at its time
# limit loses the run's record along with whatever it was writing.
NARRATE_BUDGET_SECONDS = 1500

# Stories that went quiet this recently still get their timeline written or
# brought up to date, after every open story has had its turn: otherwise a
# story's last days never reach its timeline.
NARRATE_DORMANT_DAYS = 30


async def _narrate_story_threads(limit: int | None = None) -> dict:
    from app.services.thread_narrative import MEMBER_HASH_SQL, ensure_spine

    stats: dict[str, int] = {}
    started = time.monotonic()
    async with worker_session() as db:
        await warm_settings_cache(db)
        cap = int(limit or settings.get("thread_narrate_limit") or 10)
        # Threads whose written timeline is missing or was written from a
        # different set of articles (re-reports aside: see member_hash).
        # Open stories first, and among them the ones with the strongest
        # article the timeline has not seen, so a story that just gained a
        # major report is written tonight even on a busy night. Stories with
        # nothing new (a timeline written under an older SPINE_VERSION) follow,
        # most recently active first.
        rows = (
            (
                await db.execute(
                    text(
                        f"""
                    SELECT t.id FROM story_threads t
                    LEFT JOIN LATERAL (
                        SELECT bool_or(b.is_ai) AS has_ai
                        FROM story_thread_beats b WHERE b.thread_id = t.id
                    ) b ON true
                    LEFT JOIN LATERAL (
                        SELECT {MEMBER_HASH_SQL} AS member_hash,
                               MAX(e.priority_raw) FILTER (
                                   WHERE ste.role <> 'echo'
                                     AND (t.narrated_at IS NULL OR ste.added_at > t.narrated_at)
                               ) AS new_raw
                        FROM story_thread_entries ste
                        JOIN entries e ON e.id = ste.entry_id
                        WHERE ste.thread_id = t.id
                    ) m ON true
                    WHERE (
                            t.status = 'open'
                         OR (t.status = 'dormant' AND t.last_seen >= now() - make_interval(days => :dormant_days))
                      )
                      AND m.member_hash IS NOT NULL
                      AND (
                            COALESCE(b.has_ai, false) IS NOT TRUE
                         OR t.narrative_hash IS DISTINCT FROM m.member_hash
                      )
                    ORDER BY (t.status = 'open') DESC, m.new_raw DESC NULLS LAST,
                             t.last_seen DESC NULLS LAST, t.entry_count DESC
                    LIMIT :candidates
                    """  # noqa: S608 — MEMBER_HASH_SQL is a module constant
                    ),
                    # Read past the cap: a candidate that turns out to need no
                    # model call does not use up one of tonight's timelines.
                    {"candidates": cap * 3, "dormant_days": NARRATE_DORMANT_DAYS},
                )
            )
            .scalars()
            .all()
        )
        attempts = 0
        for thread_id in rows:
            if attempts >= cap:
                break
            if time.monotonic() - started > NARRATE_BUDGET_SECONDS:
                stats["out_of_time"] = 1
                break
            try:
                result = await ensure_spine(db, thread_id, allow_ai=True)
            except Exception:
                logger.exception("Spine generation failed for thread %s", thread_id)
                stats["errored"] = stats.get("errored", 0) + 1
                attempts += 1
                continue
            key = result.get("status", "skipped")
            stats[key] = stats.get(key, 0) + 1
            if key == "narrated":
                await emit_event(
                    db,
                    "thread.narrated",
                    subject_type="thread",
                    subject_id=thread_id,
                    audience="all",
                )
                # ensure_spine committed its own work before returning, so
                # this event needs a commit of its own or the last thread's
                # is dropped when the session closes.
                await db.commit()
            # Only a pass that called the model counts against the cap.
            if key in {"narrated", "heuristic", "failed"}:
                attempts += 1
    return stats
