"""Job schedule registry — all scheduled tasks with metadata and default schedules.

`settings_keys` lists the system settings that tune a job. The Jobs view renders
them inline on the job row, so a knob is reachable from the thing it controls
instead of only from whichever Engine panel happens to own its group. Every key
must exist in `CONFIGURABLE_KEYS` (guarded by tests/test_job_registry.py).
"""

from __future__ import annotations

import json
import logging
from typing import Any

import redis
from celery.schedules import crontab

from app.config import settings
from app.enrichment.registry import enrichment_jobs

logger = logging.getLogger(__name__)

REDIS_KEY = "intelfeed:job_schedule_overrides"

CATEGORY_LABELS = {
    "feeds": "Feed Polling",
    "intelligence": "Intelligence",
    "maintenance": "Maintenance",
    "enrichment": "Enrichment",
    "automation": "Automation",
    "saved_searches": "Saved Searches",
    "content": "Content Generation",
}

CATEGORY_ORDER = [
    "feeds",
    "intelligence",
    "enrichment",
    "maintenance",
    "automation",
    "saved_searches",
    "content",
]

JOB_REGISTRY: dict[str, dict[str, Any]] = {
    # --- Feed Polling ---
    "poll-feeds": {
        "settings_keys": [
            "default_feed_fetch_interval",
            "user_agent",
        ],
        "task": "app.workers.feed_tasks.poll_due_feeds",
        "description": "Check for feeds due for polling and dispatch fetch tasks",
        "category": "feeds",
        "default_schedule": {"type": "interval", "seconds": 60},
    },
    "check-feed-health": {
        "task": "app.workers.feed_tasks.check_feed_health",
        "description": "Detect stale feeds and persistent fetch errors; pause feeds dead on 4xx past the window",
        "category": "feeds",
        "settings_keys": ["feed_auto_pause_days"],
        "default_schedule": {"type": "crontab", "minute": "30", "hour": "*/6"},
    },
    # --- Intelligence ---
    "refresh-autolinker-vocabulary": {
        "task": "app.workers.intel_feed_tasks.refresh_autolinker_vocabulary",
        "description": "Rebuild Aho-Corasick automaton for entity matching",
        "category": "intelligence",
        "default_schedule": {"type": "crontab", "minute": "*/30"},
    },
    "learn-cve-nicknames": {
        "settings_keys": ["cve_nickname_learning_enabled", "cve_nickname_min_feeds"],
        "task": "app.workers.intel_feed_tasks.learn_cve_nicknames",
        "description": (
            "Add the vulnerability nicknames several feeds agree on (e.g. Log4Shell) to their CVEs "
            "and link the articles that use the name"
        ),
        "category": "intelligence",
        "default_schedule": {"type": "crontab", "minute": "40"},
    },
    "rebuild-entity-profiles": {
        "task": "app.workers.intel_feed_tasks.rebuild_entity_profiles",
        "description": "Reconstruct entity correlation profiles",
        "category": "intelligence",
        "default_schedule": {"type": "crontab", "minute": "30", "hour": "3"},
    },
    "archive-correlation-events": {
        "task": "app.workers.intel_feed_tasks.archive_correlation_events",
        "description": "Archive old and processed correlation events",
        "category": "intelligence",
        "default_schedule": {"type": "crontab", "minute": "45", "hour": "4"},
    },
    "check-requirement-expiry": {
        "task": "app.workers.intel_feed_tasks.check_requirement_expiry_task",
        "description": "Check intelligence requirements for expiry",
        "category": "intelligence",
        "default_schedule": {"type": "crontab", "minute": "30", "hour": "0"},
    },
    "build-telegram-forward-relationships": {
        "task": "app.workers.intel_feed_tasks.build_telegram_forward_relationships",
        "description": "Derive actor-to-actor 'communicates_with' edges from Telegram forwards",
        "category": "intelligence",
        "default_schedule": {"type": "crontab", "minute": "20", "hour": "*/4"},
    },
    "embed-entries": {
        # Not embedding_provider_id: it holds a provider row id, which only the
        # picker on AI Configuration → Embeddings can show as a name.
        "settings_keys": [
            "embeddings_enabled",
            "embedding_model",
            "embedding_base_url",
            "embedding_request_dimensions",
            "embedding_batch_size",
            "embedding_backfill_limit",
        ],
        "task": "app.workers.embedding_tasks.embed_pending_entries",
        "description": (
            "Embed entries that have no current vector, newest first. Feeds Story Threads and "
            "'find articles like this one'. No-op until Entry Embeddings is switched on."
        ),
        "category": "intelligence",
        # Frequent and cheap: an idle run is one indexed query. Threads are only
        # as fresh as the embeddings behind them.
        "default_schedule": {"type": "interval", "seconds": 900},
    },
    "story-threads": {
        "settings_keys": [
            "thread_window_days",
            "thread_dormancy_days",
            "thread_gap_days",
            "thread_max_span_days",
            "thread_min_body_chars",
            "thread_join_similarity",
            "thread_join_similarity_no_entity",
            "thread_seed_similarity",
            "thread_duplicate_similarity",
            "thread_merge_similarity",
            "thread_merge_similarity_shared_entity",
            "thread_sweep_limit",
            "thread_min_entries",
            "thread_min_sources",
        ],
        "task": "app.workers.thread_tasks.rebuild_story_threads",
        "description": (
            "Group embedded entries into story threads: attach new articles to the story they "
            "continue, start threads for new stories, and group near-duplicate re-reports."
        ),
        "category": "intelligence",
        "default_schedule": {"type": "interval", "seconds": 7200},
    },
    "narrate-story-threads": {
        "settings_keys": ["thread_narrate_limit"],
        "task": "app.workers.thread_tasks.narrate_story_threads",
        "description": (
            "Write the AI timeline for threads that changed since the last run: title, summary and "
            "one update per wave of reporting. Without it, threads show a timeline built without AI."
        ),
        "category": "intelligence",
        "uses_ai": True,
        # After the nightly threat briefs, on the same serialized ai worker.
        "default_schedule": {"type": "crontab", "minute": "10", "hour": "6"},
    },
    "backfill-entity-assessments": {
        "settings_keys": [
            "assessment_backfill_batch_size",
            "assessment_backfill_min_articles",
            "assessment_backfill_retry_days",
            "assessment_refresh_enabled",
            "assessment_refresh_min_new_articles",
            "assessment_refresh_batch_size",
        ],
        "task": "app.workers.entity_maintenance_tasks.kickoff_assessment_backfill",
        "description": (
            "Draft AI assessments for entities that have linked reporting but no description yet "
            "(same output as the profile AI-refresh button; never overwrites text it did not "
            "write itself). Also re-writes its own assessments once enough new reporting has "
            "landed to make them stale. Skips CVEs, whose descriptions come from NVD."
        ),
        "category": "intelligence",
        "uses_ai": True,
        # Per-entity tasks queue serially on the ai worker, so the daily batch
        # paces itself.
        "default_schedule": {"type": "crontab", "minute": "45", "hour": "5"},
    },
    "review-relationships": {
        "settings_keys": [
            "relationship_sweep_mode",
            "relationship_sweep_batch_size",
            "relationship_sweep_min_age_hours",
            "relationship_sweep_retry_days",
            "relationship_sweep_min_confidence",
            "relationship_sweep_actions",
        ],
        "task": "app.workers.relationship_sweep_tasks.sweep_relationships",
        "description": (
            "Judge the relationships the per-article review left open, one at a time, with passages "
            "from up to four of their articles. In shadow mode the answers are only recorded. In apply "
            "mode a relationship an article states is kept, a wrong verb or direction is corrected, and "
            "one no article states is hidden. Waits while the AI queue is deep."
        ),
        "category": "intelligence",
        "uses_ai": True,
        "default_schedule": {"type": "interval", "seconds": 1800},
    },
    "review-duplicate-entities": {
        "settings_keys": [
            "merge_review_batch_size",
            "merge_review_pairs_per_call",
            "merge_review_min_similarity",
            "merge_review_min_confidence",
            "merge_review_retry_days",
        ],
        "task": "app.workers.entity_maintenance_tasks.review_duplicate_entities",
        "description": (
            "Send the catalog's most likely duplicate pairs of actors, malware and tools to the model "
            "(similar names, a shared alias, or the same articles) and file a Merge proposal on the "
            "Review tab for each pair it calls the same. Nothing is merged until a person applies it. "
            "A pair judged different is not asked again until the retry window passes."
        ),
        "category": "intelligence",
        "uses_ai": True,
        # After the assessment backfill, on the same serialized ai worker.
        "default_schedule": {"type": "crontab", "minute": "30", "hour": "6"},
    },
    "actor-profile-refresh": {
        "settings_keys": [
            "actor_refresh_top_n_per_run",
            "actor_refresh_min_age_days",
            "actor_refresh_activity_window_days",
            "actor_refresh_sample_n",
        ],
        "task": "app.workers.entity_maintenance_tasks.kickoff_actor_profile_refresh",
        "description": "Weekly AI refresh of the top-N most-active threat actor profile descriptions",
        "category": "intelligence",
        "uses_ai": True,
        "default_schedule": {
            "type": "crontab",
            "minute": "0",
            "hour": "3",
            "day_of_week": "1",
        },
    },
    # --- Maintenance ---
    "cleanup-expired-entries": {
        "task": "app.workers.maintenance.cleanup_expired_entries",
        "description": "Delete entries older than feed retention policy",
        "category": "maintenance",
        "default_schedule": {"type": "crontab", "minute": "5", "hour": "2"},
    },
    "retro-sight-observables": {
        "task": "app.workers.maintenance.retro_sight_observables",
        "description": "Find exact-string sightings of recently confirmed observables in earlier entries",
        "category": "maintenance",
        "default_schedule": {"type": "crontab", "minute": "40", "hour": "*/6"},
    },
    "decay-observable-confidence": {
        "settings_keys": ["observables_decay_enabled"],
        "task": "app.workers.maintenance.decay_observable_confidence",
        "description": "Nightly confidence decay and lifecycle transitions for the observables list",
        "category": "maintenance",
        "default_schedule": {"type": "crontab", "minute": "20", "hour": "2"},
    },
    "reconcile-observable-counters": {
        "task": "app.workers.maintenance.reconcile_observable_counters",
        "description": "Recount observable sighting/article counters from the junction (deletion cascades drift them)",
        "category": "maintenance",
        "default_schedule": {"type": "crontab", "minute": "50", "hour": "2"},
    },
    "resolve-cve-affected": {
        "task": "app.workers.maintenance.resolve_cve_affected",
        "description": "Re-resolve unmatched CVE affected-product CPE pairs against current entities",
        "category": "maintenance",
        "default_schedule": {"type": "crontab", "minute": "35", "hour": "3"},
    },
    "evict-image-cache": {
        "settings_keys": [
            "image_proxy_cache_ttl_days",
            "image_proxy_max_size_bytes",
        ],
        "task": "app.workers.maintenance.evict_image_cache",
        "description": "Delete cached images older than configured TTL",
        "category": "maintenance",
        "default_schedule": {"type": "crontab", "minute": "10", "hour": "4"},
    },
    "evict-tts-cache": {
        "settings_keys": [
            "tts_cache_ttl_days",
            "tts_cache_max_bytes",
        ],
        "task": "app.workers.maintenance.evict_tts_cache",
        "description": "Evict server-side read-aloud audio past TTL or over the size cap",
        "category": "maintenance",
        "default_schedule": {"type": "crontab", "minute": "15", "hour": "4"},
    },
    "cleanup-telegram-media": {
        "task": "app.workers.maintenance.cleanup_telegram_media",
        "description": "Prune Telegram-downloaded media files whose parent entry is gone",
        "category": "maintenance",
        "default_schedule": {
            "type": "crontab",
            "minute": "20",
            "hour": "4",
            "day_of_week": "0",
        },
    },
    "evict-old-telegram-media": {
        "settings_keys": ["telegram_media_ttl_days"],
        "task": "app.workers.maintenance.evict_old_telegram_media",
        "description": "Delete Telegram media files older than the configured TTL (entries/intel are kept)",
        "category": "maintenance",
        "default_schedule": {"type": "crontab", "minute": "25", "hour": "4"},
    },
    "evict-old-ingest-files": {
        "settings_keys": ["ingest_files_ttl_days"],
        "task": "app.workers.maintenance.evict_old_ingest_files",
        "description": "Delete manual-upload originals past the configured TTL (entries and intel are kept)",
        "category": "maintenance",
        "default_schedule": {"type": "crontab", "minute": "35", "hour": "4"},
    },
    "refresh-correlation-cache": {
        "settings_keys": ["correlation_cache_ttl_seconds"],
        "task": "app.workers.maintenance.refresh_correlation_cache",
        "description": "Pre-warm correlation cache for high-activity entities",
        "category": "maintenance",
        # Hourly: the cache lives `correlation_cache_ttl_seconds` (3600 s), so
        # warming it more often than hourly repeats the same work.
        "default_schedule": {"type": "crontab", "minute": "10"},
    },
    "sync-entity-search-indexes": {
        "task": "app.workers.maintenance.sync_entity_search_indexes",
        "description": "Sync intelligence entities to Meilisearch indexes",
        "category": "maintenance",
        "default_schedule": {"type": "crontab", "minute": "45", "hour": "*/4"},
    },
    "retry-failed-indexing": {
        "task": "app.workers.maintenance.retry_failed_indexing",
        "description": "Re-index entries that failed Meilisearch indexing",
        "category": "maintenance",
        "default_schedule": {"type": "crontab", "minute": "*/5"},
    },
    "reconcile-meilisearch": {
        "task": "app.workers.maintenance.reconcile_meilisearch",
        "description": "Detect and repair sync drift between PostgreSQL and Meilisearch",
        "category": "maintenance",
        "default_schedule": {"type": "crontab", "minute": "15", "hour": "7"},
    },
    "cleanup-orphaned-references": {
        "task": "app.workers.maintenance.cleanup_orphaned_references",
        "description": "Remove references to deleted entities",
        "category": "maintenance",
        "default_schedule": {"type": "crontab", "minute": "15", "hour": "3"},
    },
    "relationship-confidence-decay": {
        "settings_keys": ["relationship_recency_half_life_days"],
        "task": "app.workers.maintenance.decay_relationship_confidence",
        "description": "Demote stale co-occurrence relationships (no recent evidence) from probable to possible",
        "category": "maintenance",
        "default_schedule": {"type": "crontab", "minute": "45", "hour": "3", "day_of_week": "0"},
    },
    "retry-untranslated-entries": {
        "settings_keys": ["translation_default_target"],
        "task": "app.workers.translation_tasks.retry_untranslated_entries",
        "description": "Backfill translations missed while the LibreTranslate sidecar was off (auto-translate feeds)",
        "category": "maintenance",
        "default_schedule": {"type": "crontab", "minute": "*/30"},
    },
    "refresh-cli-sign-in-status": {
        "task": "app.workers.cli_signin_tasks.refresh_sign_in_status",
        "description": "Check each CLI provider's sign-in and when it expires",
        "category": "maintenance",
        "default_schedule": {"type": "crontab", "minute": "*/30"},
    },
    # --- Enrichment --- (each source's own jobs come from its manifest; see below)
    "enrichment-dispatch": {
        "task": "app.workers.enrichment_dispatch_tasks.dispatch_enrichment_jobs",
        "description": "Run due lookups from the enrichment job queue, by lane priority",
        "category": "enrichment",
        "default_schedule": {"type": "interval", "seconds": 30},
        # A tick that sat out a worker restart is stale (the next is 30s
        # behind it): drop it rather than run a backlog of ticks.
        "options": {"expires": 30},
        # It runs 2,880 times a day; a tick that found nothing due isn't a
        # run worth keeping in job_runs.
        "record_idle": False,
    },
    "enrichment-pause-sync": {
        "task": "app.workers.enrichment_dispatch_tasks.sync_enrichment_pause",
        "description": "Re-apply the enrichment pause flag in Redis from the database",
        "category": "enrichment",
        "default_schedule": {"type": "interval", "seconds": 60},
        "options": {"expires": 60},
        # Runs on the default worker, so a Redis that lost the pause flag is
        # corrected while the enrichment worker is down. Only a run that had
        # to restore the flag is kept in job_runs.
        "record_idle": False,
    },
    "backfill-rule-attack-mappings": {
        "settings_keys": ["rule_attack_backfill_limit"],
        "task": "app.workers.maintenance.backfill_rule_attack_mappings",
        "description": "Re-fetch GitHub-sourced rules to recover ATT&CK mappings, and derive tactics from techniques",
        "category": "maintenance",
        "default_schedule": {
            "type": "crontab",
            "minute": "30",
            "hour": "5",
            "day_of_week": "0",
        },
    },
    "rebuild-rule-coverage": {
        "task": "app.workers.maintenance.rebuild_rule_coverage",
        "description": "Re-resolve detection rules to the CVEs, techniques and actors they cover",
        "category": "maintenance",
        "default_schedule": {"type": "crontab", "minute": "50", "hour": "3"},
    },
    # Reads rule_coverage, so it is scheduled after the rebuild above rather
    # than alongside it.
    "rank-threat-board": {
        "task": "app.workers.maintenance.rank_threat_board",
        "description": "Recompute the Threats ranking and reopen handled threats that show a new technique",
        "category": "intelligence",
        "default_schedule": {"type": "crontab", "minute": "20", "hour": "4"},
    },
    "promote-watchlist-threats": {
        "task": "app.workers.maintenance.promote_watchlist_threats",
        "description": "Pin watched actors/malware with window activity onto the Threats board as tracked",
        "category": "intelligence",
        "default_schedule": {"type": "crontab", "minute": "30", "hour": "4"},
    },
    # Reads the reconciled board, so it runs after rank-threat-board.
    "generate-threat-briefs": {
        "settings_keys": ["threat_brief_limit"],
        "task": "app.workers.maintenance.generate_threat_briefs",
        "description": (
            "Write the two-sentence summary for each open Threats and vulnerability row from the articles in its window"
        ),
        "category": "intelligence",
        "uses_ai": True,
        "default_schedule": {"type": "crontab", "minute": "40", "hour": "4"},
    },
    "backfill-rule-data-sources": {
        "task": "app.workers.maintenance.backfill_rule_data_sources",
        "description": "Derive detection-rule data_sources from stored log sources for telemetry coverage",
        "category": "maintenance",
        "default_schedule": {
            "type": "crontab",
            "minute": "50",
            "hour": "4",
            "day_of_week": "0",
        },
    },
    "rollup-targeted-sectors": {
        "task": "app.workers.maintenance.rollup_targeted_sectors",
        "description": (
            "Derive actor/malware target-sector claims (with article evidence) from the victim sectors on "
            "their articles; rebuild the targeted_sectors cache"
        ),
        "category": "maintenance",
        "default_schedule": {
            "type": "crontab",
            "minute": "20",
            "hour": "4",
        },
    },
    "prune-automation-files": {
        "task": "app.workers.maintenance.prune_automation_files",
        "description": "Delete expired files produced by automation flows",
        "category": "maintenance",
        "settings_keys": ["automation_file_retention_days"],
        "default_schedule": {
            "type": "crontab",
            "minute": "50",
            "hour": "4",
        },
    },
    "prune-outbox-events": {
        "task": "app.workers.maintenance.prune_outbox_events",
        "description": "Delete event-stream rows older than the outbox retention window",
        "category": "maintenance",
        "settings_keys": ["outbox_retention_days"],
        "default_schedule": {
            "type": "crontab",
            "minute": "40",
            "hour": "4",
        },
    },
    # --- Automation ---
    "run-scheduled-automations": {
        "task": "app.workers.automation_tasks.run_scheduled_automations",
        "description": "Evaluate on_schedule automation rules",
        "category": "automation",
        "default_schedule": {"type": "interval", "seconds": 60},
    },
    # --- Saved Searches ---
    "refresh-saved-search-counts": {
        "task": "app.workers.saved_search_tasks.refresh_saved_search_counts",
        "description": "Refresh match counts and dispatch alerts for saved searches",
        "category": "saved_searches",
        # Each distinct query is one Meilisearch scan (up to 5,000 ids); the
        # counts cache outlives two runs, so a slow run never leaves the
        # sidebar computing them inline.
        "default_schedule": {"type": "crontab", "minute": "*/15"},
    },
    "sync-campaign-saved-searches": {
        "task": "app.workers.saved_search_tasks.sync_campaign_saved_searches",
        "description": "Auto-sync campaign saved searches and add matching entries",
        "category": "saved_searches",
        "default_schedule": {"type": "crontab", "minute": "*/5"},
    },
    "sync-campaign-sources": {
        "task": "app.workers.saved_search_tasks.sync_campaign_sources",
        "description": "Pull in articles for the entities and stories each campaign follows",
        "category": "saved_searches",
        "default_schedule": {"type": "crontab", "minute": "*/15"},
    },
    "ai-analysis-batch-submit": {
        "settings_keys": [
            "ai_one_pass_enabled",
            "ai_use_batches",
            "ai_daily_budget_usd",
            "ai_batch_max_requests",
            "ai_est_cost_per_request",
            "ai_analysis_relevance_threshold",
            "ai_analysis_content_max_chars",
        ],
        "task": "app.workers.ai_batch_tasks.submit_analysis_batches",
        "description": "Submit pending entries to the one-pass AI analysis batch (priority-ordered, budget-capped)",
        "category": "intelligence",
        "uses_ai": True,
        "default_schedule": {"type": "crontab", "minute": "*/30"},
    },
    "ai-analysis-batch-poll": {
        "task": "app.workers.ai_batch_tasks.poll_analysis_batches",
        "description": "Ingest completed AI analysis batches (results, entity links, costs)",
        "category": "intelligence",
        "default_schedule": {"type": "interval", "seconds": 600},
    },
    "signal-rate-recompute": {
        "settings_keys": ["signal_feedback_min_samples"],
        "task": "app.workers.signal_tasks.recompute_signal_rates",
        "description": "Recompute 30-day signal firing rates (IDF weights) and re-scale priority scores to 0–10",
        "category": "intelligence",
        "default_schedule": {"type": "crontab", "minute": "20", "hour": "4"},
    },
    "signal-personal-weight-fit": {
        "settings_keys": [
            "radar_personalization_enabled",
            "radar_personalization_min_samples",
            "radar_personalization_window_days",
        ],
        "task": "app.workers.signal_tasks.fit_user_signal_weights",
        "description": "Fit per-analyst Radar signal weights from each user's own thumbs",
        "category": "intelligence",
        "default_schedule": {"type": "crontab", "minute": "35", "hour": "4"},
    },
    "signal-rescore-recent": {
        "settings_keys": [
            "signal_engine_shadow",
            "signal_engine_surface",
        ],
        "task": "app.workers.signal_tasks.rescore_recent_entries",
        "description": "Re-score recent entries so KEV/EPSS changes propagate to priority scores",
        "category": "intelligence",
        "default_schedule": {"type": "crontab", "minute": "35", "hour": "*/6"},
    },
    "signal-rescore-all": {
        "settings_keys": [
            "signal_engine_shadow",
            "signal_engine_surface",
        ],
        "task": "app.workers.signal_tasks.rescore_all_entries",
        "description": "Full rescore of every scored entry. Repairs stored signals and explanations (run on demand)",
        "category": "intelligence",
        # Manual-only: disabled in beat by default so a corpus-wide sweep never
        # fires automatically. Use the Run now button. The schedule is only a
        # placeholder for when an admin explicitly enables + reschedules it.
        "enabled_by_default": False,
        "default_schedule": {"type": "crontab", "minute": "0", "hour": "3", "day_of_week": "0"},
    },
    # --- Content Generation ---
    "generate-reddit-digest": {
        "settings_keys": [
            "reddit_digest_min_entries",
            "reddit_digest_max_entries",
        ],
        "task": "app.workers.reddit_digest_tasks.generate_reddit_digest",
        "description": "Generate the daily AI digest of top Reddit security posts",
        "category": "content",
        "uses_ai": True,
        "default_schedule": {"type": "crontab", "minute": "0", "hour": "7"},
    },
    "generate-daily-summaries": {
        "settings_keys": ["narrative_themes_enabled"],
        "task": "app.workers.daily_summary_tasks.generate_daily_summaries",
        "description": (
            "Pre-generate yesterday's shared Triage daily-divider summary (all users), then record "
            "the briefing's own `### Theme` grouping of the day's articles (re-reads the cached "
            "markdown; no extra AI call)"
        ),
        "category": "content",
        "uses_ai": True,
        "default_schedule": {"type": "crontab", "minute": "0", "hour": "6"},
    },
    # Not a source's job: it prunes every source's rows.
    "prune-entity-context": {
        "task": "app.workers.maintenance.prune_entity_context",
        "description": "Delete expired enrichment context rows and orphaned relation claims",
        "category": "maintenance",
        "default_schedule": {"type": "crontab", "minute": "45", "hour": "2"},
    },
    "prune-engine-tables": {
        "settings_keys": ["engine_run_retention_days"],
        "task": "app.workers.maintenance.prune_engine_tables",
        "description": (
            "Delete engine bookkeeping rows past the Engine Run Retention window (job runs, pipeline runs, "
            "AI request rows)"
        ),
        "category": "maintenance",
        "default_schedule": {"type": "crontab", "minute": "40", "hour": "2"},
    },
}


# Every enrichment source's scheduled jobs, from its manifest. Each entry names
# its ``source``; the job skips while that source is switched off.
JOB_REGISTRY.update(enrichment_jobs())


def schedule_to_human(sched: dict[str, Any]) -> str:
    """Convert a schedule dict to a human-readable string."""
    if sched["type"] == "interval":
        seconds = sched["seconds"]
        if seconds < 60:
            return f"Every {int(seconds)} seconds"
        if seconds < 3600:
            mins = int(seconds / 60)
            return f"Every {mins} minute{'s' if mins != 1 else ''}"
        hours = int(seconds / 3600)
        return f"Every {hours} hour{'s' if hours != 1 else ''}"

    if sched["type"] == "crontab":
        minute = str(sched.get("minute", "*"))
        hour = str(sched.get("hour", "*"))
        dow = str(sched.get("day_of_week", "*"))

        if minute.startswith("*/"):
            return f"Every {minute[2:]} minutes"

        if hour.startswith("*/"):
            return f"Every {hour[2:]} hours at :{minute.zfill(2)}"

        if dow != "*":
            day_names = {
                "0": "Sunday",
                "1": "Monday",
                "2": "Tuesday",
                "3": "Wednesday",
                "4": "Thursday",
                "5": "Friday",
                "6": "Saturday",
            }
            day = day_names.get(str(dow), dow)
            h = int(hour) if hour != "*" else 0
            m = int(minute) if minute != "*" else 0
            period = "AM" if h < 12 else "PM"
            display_h = h % 12 or 12
            return f"Weekly on {day} at {display_h}:{str(m).zfill(2)} {period}"

        if hour != "*":
            h = int(hour)
            m = int(minute) if minute != "*" else 0
            period = "AM" if h < 12 else "PM"
            display_h = h % 12 or 12
            return f"Daily at {display_h}:{str(m).zfill(2)} {period}"

        return f"Cron: {minute} {hour} * * {dow}"

    return str(sched)


def schedule_dict_to_celery(sched: dict[str, Any]):
    """Convert a schedule dict to a celery schedule object."""
    if sched["type"] == "interval":
        return float(sched["seconds"])
    if sched["type"] == "crontab":
        kwargs = {k: v for k, v in sched.items() if k != "type"}
        return crontab(**kwargs)
    raise ValueError(f"Unknown schedule type: {sched['type']}")


def read_overrides_from_redis() -> dict[str, Any]:
    """Read job schedule overrides from Redis."""
    try:
        r = redis.from_url(settings.redis_url, decode_responses=True)
        raw = r.get(REDIS_KEY)
        if raw:
            return json.loads(raw)
    except Exception as e:
        logger.warning("Failed to read job schedule overrides from Redis: %s", e)
    return {}


def write_overrides_to_redis(overrides: dict[str, Any]) -> None:
    """Write job schedule overrides to Redis."""
    try:
        r = redis.from_url(settings.redis_url, decode_responses=True)
        r.set(REDIS_KEY, json.dumps(overrides))
    except Exception as e:
        logger.warning("Failed to write job schedule overrides to Redis: %s", e)


def build_beat_schedule(overrides: dict[str, Any] | None = None) -> dict:
    """Build the celery beat schedule, applying any overrides."""
    if overrides is None:
        overrides = read_overrides_from_redis()

    schedule = {}
    for name, job in JOB_REGISTRY.items():
        override = overrides.get(name, {})

        enabled = override.get("enabled", job.get("enabled_by_default", True))
        if not enabled:
            continue

        sched = override.get("schedule") or job["default_schedule"]
        schedule[name] = {
            "task": job["task"],
            "schedule": schedule_dict_to_celery(sched),
        }
        if job.get("options"):
            schedule[name]["options"] = job["options"]

    return schedule
