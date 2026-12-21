import logging as _logging

from celery import Celery
from celery.signals import after_setup_task_logger

from app.config import settings
from app.core.logging import setup_logging
from app.workers.job_registry import build_beat_schedule

# Configure structlog + file handlers BEFORE Celery touches logging.
setup_logging()

celery_app = Celery(
    "intelfeed",
    # Every task honors the engine switch (app/workers/engine_gate.py).
    task_cls="app.workers.engine_gate:GatedTask",
    broker=settings.redis_url,
    backend=settings.redis_url,
    include=[
        "app.workers.feed_tasks",
        "app.workers.maintenance",
        "app.workers.ai_run_tasks",
        "app.workers.correlation_tasks",
        "app.workers.intel_feed_tasks",
        "app.workers.saved_search_tasks",
        "app.workers.enrichment_tasks",
        "app.workers.enrichment_dispatch_tasks",
        "app.workers.report_tasks",
        "app.workers.hunt_pack_tasks",
        "app.workers.telegram_link_tasks",
        "app.workers.translation_tasks",
        "app.workers.telegram_backfill_tasks",
        "app.workers.entity_maintenance_tasks",
        "app.workers.daily_summary_tasks",
        "app.workers.cli_signin_tasks",
        "app.workers.cli_tasks",
        "app.workers.signal_tasks",
        "app.workers.ai_batch_tasks",
        "app.workers.adjudication_tasks",
        "app.workers.relationship_sweep_tasks",
        "app.workers.tts_tasks",
        "app.workers.ingest_tasks",
        "app.workers.embedding_tasks",
        "app.workers.thread_tasks",
        "app.workers.proposal_apply_tasks",
    ],
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    # Cap result-backend retention (default is 24h). Task results share the same
    # Redis as the broker/copilot streams; a long TTL let them accumulate until
    # Redis hit maxmemory and rejected all writes ("OOM command not allowed").
    result_expires=3600,
    timezone="UTC",
    enable_utc=True,
    beat_schedule=build_beat_schedule(),
    beat_scheduler="app.workers.engine_gate:EngineScheduler",
    # Prevent Celery from replacing the root logger we just configured.
    worker_hijack_root_logger=False,
    task_default_queue="celery",
    task_routes={
        # The "ai" queue is served only by celery-worker-ai at --concurrency=1:
        # AI calls run one at a time whatever the provider. That paces a single
        # Ollama GPU, and it is the only worker that holds the CLI sign-ins.
        # One-pass entry analysis is the heaviest generative task in the app
        # (150-300s per entry on Ollama). Left on the default queue it fills
        # both of that worker's slots and starves poll_due_feeds, which stops
        # ingest outright.
        "app.workers.ai_batch_tasks.run_entry_analysis_task": {"queue": "ai"},
        # Gateway runs (POST /api/ai/runs): any Prompts-tab prompt, queued by
        # people and automation flows alike.
        "app.workers.ai_run_tasks.execute_ai_run": {"queue": "ai"},
        # The post-analysis review is one more generative call per entry;
        # same worker, same serialization, never alongside the analysis.
        "app.workers.adjudication_tasks.adjudicate_entry_task": {"queue": "ai"},
        "app.workers.adjudication_tasks.backfill_entry_adjudications": {"queue": "ai"},
        "app.workers.entity_maintenance_tasks.refresh_actor_profile": {"queue": "ai"},
        "app.workers.entity_maintenance_tasks.process_name_normalization_batch": {"queue": "ai"},
        "app.workers.entity_maintenance_tasks.ai_enrich_gap_batch": {"queue": "ai"},
        "app.workers.entity_maintenance_tasks.review_duplicate_entities": {"queue": "ai"},
        "app.workers.relationship_sweep_tasks.sweep_relationships": {"queue": "ai"},
        # Thread spines are generative; the sweeper that builds the threads
        # themselves is pure SQL and stays on the default queue.
        "app.workers.thread_tasks.narrate_story_threads": {"queue": "ai"},
        # Written products: each one calls run_task, so it waits its turn on the
        # AI worker instead of holding a default-worker slot for minutes.
        "app.workers.maintenance.generate_threat_briefs": {"queue": "ai"},
        "app.workers.daily_summary_tasks.generate_daily_summaries": {"queue": "ai"},
        "app.workers.report_tasks.generate_full_report": {"queue": "ai"},
        # Hunt packs: drafted on an analyst's request, who may leave the page while it runs.
        "app.workers.hunt_pack_tasks.draft_hunt_pack": {"queue": "ai"},
        # CLI work someone is waiting on: calls from outside the AI worker
        # (app.ai.providers.remote_cli), the provider Test, and sign-in. Only
        # celery-worker-ai has the CLIs and their sign-ins; this queue takes
        # turns with "ai" there instead of waiting behind the article backlog.
        "app.workers.cli_tasks.*": {"queue": "ai_interactive"},
        "app.workers.cli_signin_tasks.*": {"queue": "ai_interactive"},
        # The enrichment dispatcher has its own small worker
        # (celery-worker-enrichment, concurrency 1): a tick waiting on a slow
        # or throttled source never holds a default-worker slot, and ticks
        # never overlap.
        "app.workers.enrichment_dispatch_tasks.dispatch_enrichment_jobs": {"queue": "enrichment"},
        # Read-aloud synthesis has its own queue, served by celery-worker-tts at
        # concurrency 1: on Kokoro one long article is minutes of CPU, and on
        # the default queue it would hold a slot that feed fetching needs.
        "app.workers.tts_tasks.synthesize_tts": {"queue": "tts"},
    },
)


from app.workers.engine_gate import EngineSwitchStep  # noqa: E402

celery_app.steps["consumer"].add(EngineSwitchStep)


@after_setup_task_logger.connect
def _clean_task_logger(logger, **kwargs):
    """Strip Celery's plain-text handler from the task logger."""
    logger.handlers.clear()
    logger.propagate = True
    # Also clean any other celery loggers that got handlers added.
    for name in ("celery", "celery.task", "celery.worker", "celery.beat", "celery.redirected", "celery.app.trace"):
        cel = _logging.getLogger(name)
        cel.handlers.clear()
        cel.propagate = True


# Register job_runs signal handlers (import has side effects on purpose)
from app.workers import task_tracking  # noqa: E402, F401
