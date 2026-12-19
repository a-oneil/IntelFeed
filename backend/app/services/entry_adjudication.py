"""Adjudicate stage: the post-analysis AI review of one entry's output.

After the one-pass ``entry_analysis`` payload has been fanned out to rows
(``store_entry_analysis``), this module decides whether the entry gets a
second, smaller AI call that re-reads the article next to a manifest of
everything that was written to it — entity links of every source, entities
minted by this entry (with their nearest catalog names pre-fetched),
pending-tier promotions, held matches the analysis rejected, relationship
claims, AI observables — and answers one question per item: is this right?

Three pieces, all entry-scoped:

- ``enqueue_adjudication`` — the gates (mode → plan → echo → trigger → score
  floor → hourly budget), recorded on ``ai_analysis_requests``.
- ``build_manifest`` — the review items and the rendered prompt block. The
  reviewer runs on a single prompt with no tools, so every catalog fact it
  needs (nearest existing names, article counts, the one-pass verdicts) is
  looked up here and printed on the item line.
- ``apply_verdicts`` — shadow files every verdict as a proposal in the two
  hygiene logs the Proposals lens already reads; apply acts on verdicts at or
  above ``adjudication_apply_min_confidence`` with the same audit rows the
  existing tools write, so the rows double as the undo record.

Design: docs/engine-settings.md "Adjudicate stage". Replaces the nightly link
validator, hygiene reviewer and merge engine, and folds in relationship
promotion and the stale sweep.
"""

from __future__ import annotations

import logging
import re
import uuid
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import delete as sa_delete
from sqlalchemy import func, or_, select
from sqlalchemy import update as sa_update
from sqlalchemy.ext.asyncio import AsyncSession

from app.entity_types import (
    COUNTRY,
    CVE,
    MALWARE,
    OBSERVABLE,
    PRODUCT,
    SECTOR,
    THREAT_ACTOR,
    TOOL,
    TTP,
    VENDOR,
)

logger = logging.getLogger(__name__)

TASK_NAME = "entry_adjudication"
# ai_results.target_type is varchar(20).
TARGET_TYPE = "entry_adjudicate"

MODES = ("off", "shadow", "apply")
TRIGGERS = ("all", "created")
CONFIDENCES = ("high", "medium", "low")
_CONF_RANK = {"low": 0, "medium": 1, "high": 2}
_EDGE_CONF_RANK = {"possible": 0, "probable": 1, "confirmed": 2}

VERDICTS = {"keep", "remove", "reclassify", "veto", "merge", "demote", "reverb", "drop", "link", "capture"}
# Which verdicts each item kind accepts. veto/merge are additionally gated on
# the item being minted by this entry (see _validate_verdicts).
VALID_FOR_KIND: dict[str, set[str]] = {
    "link": {"keep", "remove", "reclassify", "veto", "merge"},
    # reverb: the pair is related, but by another verb or the other way round
    "edge": {"keep", "demote", "reverb"},
    # capture only on a candidate (an item with `staged` set; see _validate_verdicts)
    "ioc": {"keep", "drop", "capture"},
    # A held match the analysis rejected: keep the reject, or link it.
    "held": {"keep", "link"},
}
# Verdicts that count toward the circuit breaker: the ones that take
# something away. A merge keeps the data under the catalog name the model
# was shown, so it is not counted.
DESTRUCTIVE = {"remove", "veto", "demote", "reverb", "drop"}
# Types a link can be reclassified between (the merge engine's convertible set).
RECLASSIFY_TYPES = {THREAT_ACTOR, MALWARE, VENDOR, PRODUCT, COUNTRY, TOOL}

# Positive-evidence override: payload lists that count as the analysis naming
# an entity by type. Actor/malware share one pool (the model routinely files
# ransomware brands under the other slot); vendor/product have no list.
_OVERRIDE_PAYLOAD_KEYS: dict[str, tuple[str, ...]] = {
    THREAT_ACTOR: ("threat_actors", "malware", "tools"),
    MALWARE: ("threat_actors", "malware", "tools"),
    TOOL: ("threat_actors", "malware", "tools"),
    COUNTRY: ("countries",),
}

# Maintenance-log actions this stage writes (shadow proposals and applied
# changes share the action code; `applied` tells them apart, like the merge
# engine's rows). api/hygiene.py registers them as proposal kinds.
ACTION_UNLINK = "adjudication_unlink"
# A remove that blames one alias files the alias proposal the Review queue
# already applies (the scan's row shape, kind="adjudicator").
ACTION_ALIAS = "alias_collision"
# Advisory: a link whose entity is filed under the wrong type. Applying it
# converts the entity (the merge engine's reclassify), never unlinks it.
ACTION_RECLASSIFY = "adjudication_reclassify"
ACTION_VETO = "adjudication_veto"
ACTION_MERGE = "adjudication_merge"
ACTION_EDGE_DEMOTE = "adjudication_edge_demote"
ACTION_IOC_DROP = "adjudication_ioc_drop"
# A candidate (a value the pattern scan spotted or the AI staged, never
# captured) the review says is an attacker indicator. Applying it creates the
# ledger row and this article's sighting; restoring it takes them back.
ACTION_IOC_CAPTURE = "adjudication_ioc_capture"
ACTION_ASSESSMENT = "adjudication_assessment"
# A held match the analysis rejected that the review says the article is
# about. Applying it creates the link; restoring it removes the link again.
ACTION_HELD_LINK = "adjudication_held_link"
# History, never a proposal: the audit line an analyst's Restore writes. It
# carries its own code so it cannot be mistaken for a fresh verdict — the
# action codes above persist from proposal through apply (only `applied`
# flips), so reusing one here would re-file the change that was just undone.
ACTION_RESTORED = "adjudication_restored"
# The stage's verdict codes: unapplied means "an analyst still has to decide".
ADJUDICATION_PROPOSAL_ACTIONS = {
    ACTION_UNLINK,
    ACTION_RECLASSIFY,
    ACTION_VETO,
    ACTION_MERGE,
    ACTION_EDGE_DEMOTE,
    ACTION_IOC_DROP,
    ACTION_IOC_CAPTURE,
    ACTION_ASSESSMENT,
    ACTION_HELD_LINK,
}
# Everything the stage writes, proposals and history alike — what `origin`
# filters on.
ADJUDICATION_ACTIONS = ADJUDICATION_PROPOSAL_ACTIONS | {ACTION_RESTORED}

# Redis keys
_HOUR_KEY = "intelfeed:adjudication:hour:{hour}"
_RATIOS_KEY = "intelfeed:adjudication:ratios"
_BREAKER_KEY = "intelfeed:adjudication:breaker_until"
_ROLLING_WINDOW = 50
# The rolling breaker needs a sample before a mean says anything.
_ROLLING_MIN_SAMPLES = 10
# Share of each hour's budget the backfill may use; live entries get the rest
# (and the whole budget when nothing is backfilling).
_BACKFILL_SHARE = 0.5
# A `pending` row older than this with no run is a lost task, not a queue.
STALE_PENDING_HOURS = 6
# The resweep only re-enqueues while the ai queue is this shallow. A deep
# queue means reviews are waiting their turn, not lost — re-queueing them
# (and walking never-reviewed history) on top of it is how the queue
# compounded to 8k tasks ahead of the entry analyses that share the worker.
RESWEEP_QUEUE_CEILING = 200
AI_QUEUE_NAME = "ai"
# Links an analyst restored this recently are never changed again by the
# stage (planning §4.3 "never touched"); the reviewer only sees the flag.
RESTORED_GUARD_DAYS = 90

# Manifest caps — a C2-list entry must not flood the prompt.
_MAX_LINKS = 60
_MAX_EDGES = 10
_MAX_IOCS = 25
_MAX_CANDIDATE_ITEMS = 20
_MAX_HELD = 15
# Relationship sources the reviewer may judge. Analyst edges (confirmed,
# created, rejected) and external-feed imports (MITRE) are settled by hand.
REVIEWABLE_EDGE_SOURCES = ("auto_extracted", "co_occurrence")
_MAX_CANDIDATES = 3
_SNIPPET_WINDOW = 160
_SNIPPET_MAX = 320
# This many link changes sharing one reason are voided (see _validate_verdicts).
_COPIED_REASON_MIN = 3

# Skip statuses written to ai_analysis_requests.adjudication_status.
SKIPPED_OFF = "skipped_off"
SKIPPED_PLAN = "skipped_plan"
SKIPPED_ECHO = "skipped_echo"
SKIPPED_NOTHING_NEW = "skipped_nothing_new"
SKIPPED_SCORE = "skipped_score"
SKIPPED_BUDGET = "skipped_budget"
# The provider is paused (quota); re-enqueued by the resweep like budget.
SKIPPED_PAUSED = "skipped_paused"
PENDING = "pending"
# Reviewed once, but the article has gained links or held-match rejects since
# (settle_held_on_analyzed_entries): the resweep queues it again.
RECHECK = "recheck"
COMPLETED = "completed"
FAILED = "failed"


# --------------------------------------------------------------------------- settings


def _num(value, default: float, cast=float):
    """A stored 0 is a value, not an absence — only None/"" fall back."""
    if value is None or value == "":
        return cast(default)
    try:
        return cast(value)
    except (TypeError, ValueError):
        return cast(default)


async def _settings(db: AsyncSession) -> dict:
    from app.services.system_settings import get_setting

    mode = str(await get_setting("adjudication_mode", db) or "off").lower()
    trigger = str(await get_setting("adjudication_trigger", db) or "all").lower()
    min_conf = str(await get_setting("adjudication_apply_min_confidence", db) or "high").lower()
    scope_raw = str(await get_setting("adjudication_scope", db) or "")
    return {
        "mode": mode if mode in MODES else "off",
        "trigger": trigger if trigger in TRIGGERS else "all",
        "max_per_hour": _num(await get_setting("adjudication_max_per_hour", db), 0, int),
        "min_score": _num(await get_setting("adjudication_min_priority_score", db), 0.0),
        "min_conf": min_conf if min_conf in CONFIDENCES else "high",
        "breaker_pct": _num(await get_setting("adjudication_circuit_breaker_pct", db), 0.5),
        "breaker_min_items": _num(await get_setting("adjudication_circuit_breaker_min_items", db), 5, int),
        # Distinct articles whose reviews must agree on the same target type
        # before a reclassify is applied in apply mode (1 = the first one).
        "reclassify_consensus": max(1, _num(await get_setting("adjudication_reclassify_consensus", db), 2, int)),
        "max_chars": _num(await get_setting("adjudication_content_max_chars", db), 8000, int),
        "scope": {s.strip() for s in scope_raw.split(",") if s.strip()}
        or {"links", "entities", "relationships", "observables"},
    }


# --------------------------------------------------------------------------- enqueue


async def _request_row(db: AsyncSession, entry_id: uuid.UUID):
    """The entry's ai_analysis_requests row, created when a manual analysis
    never made one (the batch path always has)."""
    from app.models.ai_analysis import AIAnalysisRequest

    row = (
        await db.execute(select(AIAnalysisRequest).where(AIAnalysisRequest.entry_id == entry_id))
    ).scalar_one_or_none()
    if row is None:
        row = AIAnalysisRequest(
            entry_id=entry_id,
            status="completed",
            custom_id=f"ea-{entry_id}",
            completed_at=datetime.now(UTC),
        )
        db.add(row)
        await db.flush()
    return row


async def _created_something(db: AsyncSession, entry_id: uuid.UUID, counts: dict | None) -> bool:
    """The `created` trigger: did the analysis mint an entity, assert a link
    or edge, promote or reject a pending match, or capture an observable?
    Counts come from store_entry_analysis when available; the DB is the
    fallback (the self-heal sweep has no counts)."""
    counts = counts or {}
    if any(
        counts.get(k)
        for k in (
            "relationships",
            "autolinks_promoted",
            "autolinks_rejected",
            "observables",
            "scripts",
            "host_observables",
        )
    ):
        return True

    from app.models.pending_autolink import PendingAutolinkMatch

    # A held match the analysis rejected that the review has not judged yet.
    if (
        await db.execute(
            select(PendingAutolinkMatch.id)
            .where(
                PendingAutolinkMatch.entry_id == entry_id,
                PendingAutolinkMatch.resolution == "rejected",
                PendingAutolinkMatch.reviewed_at.is_(None),
            )
            .limit(1)
        )
    ).scalar_one_or_none():
        return True

    from app.models.country import EntryCountry
    from app.models.entry_sector import EntrySector
    from app.models.malware_family import EntryMalware, MalwareFamily
    from app.models.threat_actor import EntryThreatActor, ThreatActor
    from app.models.tool import EntryTool, Tool
    from app.models.ttp import EntryTTP

    for model in (ThreatActor, MalwareFamily, Tool):
        if (
            await db.execute(select(model.id).where(model.created_from_entry_id == entry_id).limit(1))
        ).scalar_one_or_none():
            return True
    for jmodel in (EntryThreatActor, EntryMalware, EntryTool, EntryCountry, EntrySector):
        if (
            await db.execute(select(jmodel.entry_id).where(jmodel.entry_id == entry_id, jmodel.source == "ai").limit(1))
        ).scalar_one_or_none():
            return True
    # AI-asserted TTPs: no source column; the autolinker prefixes source_text.
    if (
        await db.execute(
            select(EntryTTP.entry_id)
            .where(
                EntryTTP.entry_id == entry_id,
                EntryTTP.source_text.isnot(None),
                ~EntryTTP.source_text.like("auto\\_link:%"),
            )
            .limit(1)
        )
    ).scalar_one_or_none():
        return True
    return False


async def breaker_paused_until() -> datetime | None:
    """When the rolling breaker has paused dispatch, the instant it lifts."""
    from app.services.redis_client import get_redis

    try:
        r = await get_redis()
        until = await r.get(_BREAKER_KEY)
        if until and float(until) > datetime.now(UTC).timestamp():
            return datetime.fromtimestamp(float(until), tz=UTC)
    except Exception:
        logger.debug("breaker lookup failed", exc_info=True)
    return None


async def _consume_hour_budget(max_per_hour: int, *, backfill: bool = False) -> str | None:
    """INCR the current hour's counter. Returns None when this entry fits,
    else why not: ``"budget"`` (hour is full) or ``"breaker"`` (the rolling
    breaker paused dispatch). Live entries may use the whole budget; the
    backfill only its share, so a backfill run can never starve the hour.

    ``max_per_hour <= 0`` means no ceiling at all: the AI worker's single slot
    is then the only thing pacing reviews. That is the right setting when the
    provider keeps up with ingest and nothing is metering the calls — but it
    also removes the backfill's share, so a history walk queues on the same
    worker as live reviews and as the one-pass analysis itself. Dispatch the
    backfill in batches (its own ``limit``) when the ceiling is off.
    """
    from app.services.redis_client import get_redis

    try:
        r = await get_redis()
        until = await r.get(_BREAKER_KEY)
        if until and float(until) > datetime.now(UTC).timestamp():
            return "breaker"
        if max_per_hour <= 0:
            return None
        key = _HOUR_KEY.format(hour=datetime.now(UTC).strftime("%Y%m%d%H"))
        cap = max(1, max_per_hour)
        if backfill:
            cap = max(1, int(cap * _BACKFILL_SHARE))
            if int(await r.get(key) or 0) >= cap:
                return "budget"
        n = await r.incr(key)
        if n == 1:
            await r.expire(key, 7200)
        return None if int(n) <= cap else "budget"
    except Exception:
        # Redis down: the AI worker is single-file anyway, so let it through.
        logger.debug("adjudication budget check failed; allowing", exc_info=True)
        return None


async def enqueue_adjudication(
    db: AsyncSession,
    entry_id: uuid.UUID,
    stored_counts: dict | None,
    parsed: dict | None,
    *,
    backfill: bool = False,
    recheck: bool = False,
    second_look: bool = False,
) -> str:
    """Decide whether the entry gets a review and record it. Returns the
    status written (``pending`` or a ``skipped_*``). The caller commits and,
    on ``pending``, calls ``dispatch_adjudication``. ``backfill`` entries only
    draw on their share of the hourly budget (live entries come first).

    ``recheck`` keeps the row's ``adjudication_recheck_since``, so the review
    judges only the held matches settled since then; it skips the `created`
    trigger, which those matches already meet. Any other enqueue is a full
    review and clears it. ``second_look`` (``owe_second_look``) is a full
    review that also skips the trigger: the article met it the first time."""
    from app.models.entry import Entry
    from app.models.feed import Feed
    from app.pipeline.plans import resolve_feed_plan

    cfg = await _settings(db)
    row = await _request_row(db, entry_id)
    if not recheck:
        row.adjudication_recheck_since = None

    async def _write(status: str) -> str:
        row.adjudication_status = status
        if status == PENDING:
            row.adjudication_queued_at = datetime.now(UTC)
        db.add(row)
        return status

    if cfg["mode"] == "off":
        return await _write(SKIPPED_OFF)

    entry = await db.get(Entry, entry_id)
    if entry is None:
        return await _write(FAILED)

    feed = await db.get(Feed, entry.feed_id)
    if feed is not None:
        plan = await resolve_feed_plan(db, feed)
        if plan is not None and not plan.get("adjudicate", {}).get("enabled", True):
            return await _write(SKIPPED_PLAN)

    if parsed and parsed.get("_reused_from"):
        return await _write(SKIPPED_ECHO)

    check_trigger = not (recheck or second_look)
    if check_trigger and cfg["trigger"] == "created" and not await _created_something(db, entry_id, stored_counts):
        return await _write(SKIPPED_NOTHING_NEW)

    if cfg["min_score"] > 0 and float(entry.priority_score or 0.0) < cfg["min_score"]:
        return await _write(SKIPPED_SCORE)

    why = await _consume_hour_budget(cfg["max_per_hour"], backfill=backfill)
    if why is not None:
        if why == "breaker":
            logger.info("adjudication dispatch paused by the rolling breaker; %s waits", entry_id)
        return await _write(SKIPPED_BUDGET)

    return await _write(PENDING)


async def entry_gets_edge_review(db: AsyncSession, entry_id: uuid.UUID) -> bool:
    """Whether a review will ever read this article's relationship claims:
    the stage is on and judges relationships, the feed's plan runs it, and
    the AI analysis it reviews will run. Co-occurrence draws no edge from an
    article that fails this: nobody would check its verb."""
    from app.models.entry import Entry
    from app.models.feed import Feed
    from app.pipeline.plans import resolve_feed_plan
    from app.services.ai_eligibility import entry_will_get_ai_analysis

    cfg = await _settings(db)
    if cfg["mode"] == "off" or "relationships" not in cfg["scope"]:
        return False
    feed = (
        await db.execute(select(Feed).join(Entry, Entry.feed_id == Feed.id).where(Entry.id == entry_id))
    ).scalar_one_or_none()
    if feed is not None:
        plan = await resolve_feed_plan(db, feed)
        if plan is not None and not plan.get("adjudicate", {}).get("enabled", True):
            return False
    return await entry_will_get_ai_analysis(db, entry_id)


def dispatch_adjudication(entry_id: uuid.UUID | str, countdown: int = 5) -> None:
    """Queue the review task on the ai queue. Call after the enqueue decision
    has been committed."""
    from app.workers.adjudication_tasks import adjudicate_entry_task

    try:
        adjudicate_entry_task.apply_async(args=[str(entry_id)], countdown=countdown)
    except Exception:
        logger.warning("adjudication dispatch failed for %s", entry_id, exc_info=True)


async def enqueue_and_dispatch(
    db: AsyncSession,
    entry_id: uuid.UUID,
    stored_counts: dict | None,
    parsed: dict | None,
    *,
    countdown: int = 5,
) -> str:
    """enqueue + dispatch for callers that commit immediately afterwards.

    The task starts after ``countdown`` seconds, by which time the caller's
    commit has landed. It re-checks only the master switch — every other gate
    was decided here (see ``adjudication_tasks``).
    """
    status = await enqueue_adjudication(db, entry_id, stored_counts, parsed)
    if status == PENDING:
        dispatch_adjudication(entry_id, countdown=countdown)
    return status


async def reopen_adjudication(db: AsyncSession, entry_id: uuid.UUID, since: datetime) -> None:
    """Owe an article a recheck: of the held matches settled at or after
    ``since`` (``settle_held_on_analyzed_entries``) and of the candidates no
    review has judged (``queue_candidate_reviews``). The resweep queues it,
    and the recheck judges only those.

    Left alone: an article whose full review is still to come (no decision
    yet), one with a review queued or running (it checks for late settles
    when it finishes), and one the feed's plan or an echo keeps out of
    review. An article whose request row was pruned gets a new one."""
    from app.models.ai_analysis import AIAnalysisRequest

    row = (
        await db.execute(select(AIAnalysisRequest).where(AIAnalysisRequest.entry_id == entry_id))
    ).scalar_one_or_none()
    if row is None:
        row = await _request_row(db, entry_id)
    elif row.adjudication_status in (None, PENDING, SKIPPED_PLAN, SKIPPED_ECHO):
        return
    if row.adjudication_status == RECHECK and row.adjudication_recheck_since is None:
        return  # a full second look is owed; it judges these too
    if row.adjudication_status == RECHECK and row.adjudication_recheck_since:
        since = min(since, row.adjudication_recheck_since)
    row.adjudication_status = RECHECK
    row.adjudication_recheck_since = since
    db.add(row)


def _unjudged_candidates(entry) -> list[dict]:
    """The entry's candidates no review has judged yet."""
    return [c for c in entry.observable_candidates or [] if isinstance(c, dict) and not c.get("reviewed")]


async def review_owed(db: AsyncSession, entry, since: datetime, scope: set[str]) -> bool:
    """True when the article holds something in ``scope`` the review has not
    judged: a held-match reject not yet reviewed or a held match linked at or
    after ``since`` (links), or a candidate not yet judged (observables)."""
    from app.models.pending_autolink import PendingAutolinkMatch

    if "observables" in scope and _unjudged_candidates(entry):
        return True
    if "links" not in scope:
        return False
    found = await db.scalar(
        select(PendingAutolinkMatch.id)
        .where(
            PendingAutolinkMatch.entry_id == entry.id,
            or_(
                (PendingAutolinkMatch.resolution == "rejected") & PendingAutolinkMatch.reviewed_at.is_(None),
                (PendingAutolinkMatch.resolution == "promoted") & (PendingAutolinkMatch.resolved_at >= since),
            ),
        )
        .limit(1)
    )
    return found is not None


# How far back the sweep looks for articles with candidates no review judged.
CANDIDATE_REVIEW_DAYS = 30


async def queue_candidate_reviews(db: AsyncSession, limit: int = 50) -> int:
    """Owe a recheck to reviewed articles that still carry candidates no
    review has judged: ones past an earlier review's cap, ones a re-scan added
    after the review, and articles reviewed before candidates were part of
    the review. Recent articles only (CANDIDATE_REVIEW_DAYS), at most
    ``limit`` per run, and none while the ai queue is deeper than
    RESWEEP_QUEUE_CEILING, so a backlog drains at the pace of the worker
    instead of all at once. Runs every 30 minutes from
    ``submit_analysis_batches``; returns the articles queued."""
    from datetime import timedelta

    from sqlalchemy import text as sql_text

    from app.models.ai_analysis import AIAnalysisRequest
    from app.models.entry import Entry

    cfg = await _settings(db)
    if cfg["mode"] == "off" or "observables" not in cfg["scope"]:
        return 0
    if await _ai_queue_depth() > RESWEEP_QUEUE_CEILING:
        return 0
    entry_ids = list(
        (
            await db.execute(
                select(Entry.id)
                .join(AIAnalysisRequest, AIAnalysisRequest.entry_id == Entry.id)
                .where(
                    AIAnalysisRequest.adjudication_status == COMPLETED,
                    Entry.fetched_at >= datetime.now(UTC) - timedelta(days=CANDIDATE_REVIEW_DAYS),
                    sql_text("jsonb_path_exists(entries.observable_candidates, '$[*] ? (!(exists(@.reviewed)))')"),
                )
                .order_by(Entry.fetched_at.desc())
                .limit(limit)
            )
        ).scalars()
    )
    since = datetime.now(UTC)
    for entry_id in entry_ids:
        await reopen_adjudication(db, entry_id, since)
    return len(entry_ids)


async def _ai_queue_depth() -> int:
    """Tasks waiting on the ai queue (the Celery broker's list). 0 when Redis
    is unreachable, so the sweep errs toward running."""
    from app.services.redis_client import get_redis

    try:
        r = await get_redis()
        return int(await r.llen(AI_QUEUE_NAME) or 0)
    except Exception:
        logger.debug("ai queue depth unavailable", exc_info=True)
        return 0


async def resweep_adjudications(db: AsyncSession, limit: int = 200) -> dict:
    """Self-heal, run from submit_analysis_batches (every 30 minutes — the
    budget it drains against is the hourly one). Re-enqueues,
    newest analysis first:

    - completed analyses whose review decision never landed (crash between
      the analysis commit and the enqueue);
    - rows waiting on budget or a paused provider (a new hour, a new try);
    - reviewed rows reopened for a recheck (``reopen_adjudication``);
    - ``pending`` rows queued longer than STALE_PENDING_HOURS with no run —
      a lost task (dispatch failure, worker crash, retries exhausted);
    - ``failed`` reviews (the model's answer did not parse, the provider
      errored), once.

    Newest first means live entries drain before backfilled history.

    Skipped entirely while the ai queue is deeper than RESWEEP_QUEUE_CEILING:
    nothing is lost in a deep queue, it is waiting, and the entry analyses
    behind it need the worker more than a history walk does."""
    from datetime import timedelta

    from app.models.ai_analysis import AIAnalysisRequest

    cfg = await _settings(db)
    if cfg["mode"] == "off":
        return {"swept": 0}
    depth = await _ai_queue_depth()
    if depth > RESWEEP_QUEUE_CEILING:
        logger.info("adjudication resweep deferred: ai queue %d deep", depth)
        return {"swept": 0, "deferred": depth}
    now = datetime.now(UTC)
    stale = now - timedelta(hours=2)
    lost = now - timedelta(hours=STALE_PENDING_HOURS)
    rows = (
        (
            await db.execute(
                select(AIAnalysisRequest)
                .where(
                    AIAnalysisRequest.status.in_(["completed", "reused_echo"]),
                    or_(
                        (AIAnalysisRequest.adjudication_status.is_(None)) & (AIAnalysisRequest.completed_at < stale),
                        AIAnalysisRequest.adjudication_status.in_([SKIPPED_BUDGET, SKIPPED_PAUSED, RECHECK]),
                        (AIAnalysisRequest.adjudication_status == PENDING)
                        & (AIAnalysisRequest.adjudication_queued_at < lost),
                        (AIAnalysisRequest.adjudication_status == FAILED)
                        & (AIAnalysisRequest.adjudication_retries < 1),
                    ),
                )
                .order_by(AIAnalysisRequest.completed_at.desc().nullslast())
                .limit(limit)
            )
        )
        .scalars()
        .all()
    )
    swept = 0
    for row in rows:
        if row.adjudication_status == FAILED:
            row.adjudication_retries = (row.adjudication_retries or 0) + 1
            db.add(row)
        _result, parsed = await _current_analysis(db, row.entry_id)
        if parsed is None:
            # Nothing to review against: the analysis was superseded or removed.
            row.adjudication_status = FAILED
            db.add(row)
            continue
        # A recheck is catch-up work, so it draws on the backfill's share.
        recheck = row.adjudication_recheck_since is not None
        look = row.adjudication_status == RECHECK and not recheck
        status = await enqueue_adjudication(
            db, row.entry_id, None, parsed, backfill=recheck or look, recheck=recheck, second_look=look
        )
        if status == PENDING:
            dispatch_adjudication(row.entry_id, countdown=30)
            swept += 1
        if status == SKIPPED_BUDGET:
            break  # the hour is full; the rest wait for the next sweep
    return {"swept": swept, "candidates": len(rows)}


async def queue_second_look_backlog(db: AsyncSession, limit: int = 5000) -> int:
    """Owe a second look to every reviewed article still holding the stage's
    pending verdicts (from before second looks existed, or a run the rolling
    breaker held). The resweep queues them, newest first, through the normal
    budget. Returns the articles marked."""
    from app.models.ai_analysis import AIAnalysisRequest
    from app.models.ai_result import AIResult
    from app.models.ai_task import AITask
    from app.models.entity_link_validation_log import EntityLinkValidationLog
    from app.models.entity_maintenance import EntityMaintenanceLog

    adjudicator_results = select(AIResult.id).where(
        AIResult.task_id == select(AITask.id).where(AITask.name == TASK_NAME).scalar_subquery()
    )
    ids = set(
        (
            await db.execute(
                select(EntityLinkValidationLog.entry_id).where(
                    EntityLinkValidationLog.action.in_(["shadow_remove", "needs_reclassification"]),
                    EntityLinkValidationLog.ai_result_id.in_(adjudicator_results),
                    EntityLinkValidationLog.entry_id.isnot(None),
                )
            )
        ).scalars()
    )
    for raw in (
        await db.execute(
            select(EntityMaintenanceLog.before["entry_id"].astext).where(
                EntityMaintenanceLog.applied.is_(False),
                EntityMaintenanceLog.action.in_(_LOOK_MAINT_ACTIONS),
                EntityMaintenanceLog.before["entry_id"].astext.isnot(None),
                or_(
                    EntityMaintenanceLog.action != ACTION_ALIAS,
                    EntityMaintenanceLog.after["kind"].astext == "adjudicator",
                ),
            )
        )
    ).scalars():
        try:
            ids.add(uuid.UUID(raw))
        except (TypeError, ValueError):
            continue
    if not ids:
        return 0
    rows = (
        (
            await db.execute(
                select(AIAnalysisRequest)
                .where(
                    AIAnalysisRequest.entry_id.in_(list(ids)),
                    AIAnalysisRequest.adjudication_status.in_([COMPLETED, RECHECK, FAILED]),
                )
                .limit(limit)
            )
        )
        .scalars()
        .all()
    )
    for row in rows:
        row.adjudication_status = RECHECK
        row.adjudication_recheck_since = None
        db.add(row)
    return len(rows)


async def select_backfill_entries(db: AsyncSession, limit: int = 500, since_days: int | None = None) -> list:
    """Entries with a current analysis that the stage has never decided on,
    newest first — the one-off walk through history and the old backlogs."""
    from datetime import timedelta

    from app.models.ai_analysis import AIAnalysisRequest
    from app.models.ai_result import AIResult
    from app.models.ai_task import AITask
    from app.models.entry import Entry

    analyzed = select(AIResult.target_id).where(
        AIResult.target_type == "entry",
        AIResult.is_current.is_(True),
        AIResult.task_id == select(AITask.id).where(AITask.name == "entry_analysis").scalar_subquery(),
    )
    q = (
        select(Entry.id)
        .outerjoin(AIAnalysisRequest, AIAnalysisRequest.entry_id == Entry.id)
        .where(
            Entry.id.in_(analyzed),
            or_(AIAnalysisRequest.id.is_(None), AIAnalysisRequest.adjudicated_at.is_(None)),
            or_(
                AIAnalysisRequest.adjudication_status.is_(None),
                AIAnalysisRequest.adjudication_status.notin_([PENDING, COMPLETED, FAILED, SKIPPED_ECHO]),
            ),
        )
    )
    if since_days:
        q = q.where(Entry.created_at >= datetime.now(UTC) - timedelta(days=since_days))
    q = q.order_by(Entry.created_at.desc()).limit(limit)
    return list((await db.execute(q)).scalars().all())


async def _current_analysis(db: AsyncSession, entry_id: uuid.UUID):
    from app.services.entry_analysis import _current_analysis_result

    result, _task = await _current_analysis_result(db, entry_id)
    if result is None or not isinstance(result.parsed_result, dict):
        return None, None
    return result, result.parsed_result


# --------------------------------------------------------------------------- manifest


@dataclass
class ReviewItem:
    item_id: str
    kind: str  # link | held | edge | ioc | assessment | note (rendered, never judged)
    line: str
    entity_type: str | None = None
    entity_id: uuid.UUID | None = None
    name: str = ""
    source: str | None = None
    minted_here: bool = False
    promoted: bool = False
    previously_restored: bool = False
    # Candidate merge targets: [{entity_type, entity_id, name, article_count}]
    candidates: list[dict] = field(default_factory=list)
    # Junction snapshot for restore / LinkRow construction.
    confidence: str | None = None
    matched_names: list[str] = field(default_factory=list)
    paragraph_indices: list[int] = field(default_factory=list)
    extracted_at: datetime | None = None
    # Other names a reason may use for this item: a TTP's technique id and
    # name, an edge's two endpoints (see _reason_names_item).
    forms: list[str] = field(default_factory=list)
    # the analysis's own quote for an AI link: what the context line searches for
    quote: str | None = None
    # ioc
    ioc_kind: str | None = None
    ioc_value: str | None = None
    observable_id: uuid.UUID | None = None
    # a candidate on the entry, not a ledger row: the snapshot is what a
    # capture creates the row from (a script's code included)
    staged: bool = False
    candidate: dict | None = None
    # edge: its id and (source type, verb, target type)
    edge_id: uuid.UUID | None = None
    edge_claim: tuple[str, str, str] | None = None
    # held: the pending_autolink_matches row
    held_id: uuid.UUID | None = None


# (junction model, entity model, fk attr, entity_type slug)
def _link_specs():
    from app.intelligence.link_validation_apply import JUNCTION_SPECS
    from app.models.entry_sector import EntrySector
    from app.models.sector import Sector
    from app.models.tool import EntryTool, Tool

    return [*JUNCTION_SPECS, (EntryTool, Tool, "tool_id", TOOL), (EntrySector, Sector, "sector_id", SECTOR)]


_ENDPOINT_MODELS: dict[str, tuple[str, str]] = {
    # entity_type → (module path, class name) — resolved lazily
    THREAT_ACTOR: ("app.models.threat_actor", "ThreatActor"),
    MALWARE: ("app.models.malware_family", "MalwareFamily"),
    TOOL: ("app.models.tool", "Tool"),
    COUNTRY: ("app.models.country", "Country"),
    VENDOR: ("app.models.vendor", "Vendor"),
    PRODUCT: ("app.models.product", "Product"),
    SECTOR: ("app.models.sector", "Sector"),
    CVE: ("app.models.cve", "CVE"),
    TTP: ("app.models.ttp", "TTP"),
    OBSERVABLE: ("app.models.observable", "Observable"),
}
# Pseudo entity types the stage's own log rows use for non-entity subjects.
LOG_TYPE_RELATIONSHIP = "relationship"
LOG_TYPE_ENTRY = "entry"


def _model_for(entity_type: str):
    import importlib

    spec = _ENDPOINT_MODELS.get(entity_type)
    if not spec:
        return None
    return getattr(importlib.import_module(spec[0]), spec[1])


def _display_name(obj) -> str:
    for attr in ("name", "cve_id", "technique_id", "value"):
        val = getattr(obj, attr, None)
        if val:
            return str(val)
    return "?"


async def _entity_label(db: AsyncSession, entity_type: str, entity_id: uuid.UUID) -> str:
    model = _model_for(entity_type)
    if model is None:
        return f"{entity_type}:{entity_id}"
    obj = await db.get(model, entity_id)
    return _display_name(obj) if obj is not None else f"{entity_type}:{entity_id}"


def _snippet(paragraph_map: dict[int, str], needles: list[str], indices: list[int], fallback_text: str) -> str:
    """Quoted context around the first match — from the autolinker's
    paragraph split when indices exist, else the first occurrence in the
    analysis text."""
    needles = [n for n in needles if n]
    texts = [paragraph_map.get(i) for i in indices[:2] if paragraph_map.get(i)]
    # The indexed paragraphs first (exact), then the whole analysis text as
    # the fallback when the indices are stale or missing.
    if fallback_text:
        texts.append(fallback_text)
    for text in texts:
        lowered = text.lower()
        pos = -1
        for needle in needles:
            pos = lowered.find(needle.lower())
            if pos != -1:
                break
        if pos == -1:
            continue
        start = max(0, pos - _SNIPPET_WINDOW // 2)
        piece = text[start : pos + _SNIPPET_WINDOW].strip().replace("\n", " ")
        if start > 0:
            piece = "…" + piece
        if pos + _SNIPPET_WINDOW < len(text):
            piece += "…"
        return piece[:_SNIPPET_MAX]
    return ""


# Defanged spellings of one character, for finding a value as the article
# prints it (evil[.]com, hxxps[://], user[@]mail).
_FANG_CLASSES = {
    ".": r"(?:\.|\\?\[\s?(?:\.|dot)\s?\\?\]|\((?:\.|dot)\)|\{(?:\.|dot)\})",
    ":": r"(?::|\[:\])",
    "@": r"(?:@|\[@\]|\(@\)|\[at\]|\(at\))",
}
_HEADING_RE = re.compile(r"(?m)^## (.+)$")
_ROW_MAX = 240


def _value_pattern(value: str) -> re.Pattern | None:
    """A case-insensitive pattern that finds ``value`` plain or defanged."""
    value = (value or "").strip()
    if len(value) < 3:
        return None
    parts: list[str] = []
    rest = value
    if rest[:4].lower() == "http":
        parts.append(r"h(?:tt|xx)p")
        rest = rest[4:]
    i = 0
    while i < len(rest):
        if rest.startswith("://", i):
            # 'hxxps[://]evil' brackets the whole separator, not just the colon
            parts.append(r"(?:\[://\]|\[:\]//|:(?:\[//\]|//))")
            i += 3
            continue
        ch = rest[i]
        parts.append(_FANG_CLASSES.get(ch) or (r"\s+" if ch.isspace() else re.escape(ch)))
        i += 1
    # A value is a whole token: 'abc' must not be found inside 'xabcx' when
    # it starts or ends on a word character.
    lead = r"(?<![\w.])" if value[0].isalnum() else ""
    tail = r"(?![\w])" if value[-1].isalnum() else ""
    return re.compile(lead + "".join(parts) + tail, re.IGNORECASE)


def _technique_pattern(technique_id: str) -> re.Pattern | None:
    """T1059 finds T1059 and its sub-techniques; T1059.001 only itself."""
    if not re.fullmatch(r"T\d{4}(?:\.\d{3})?", technique_id or "", re.IGNORECASE):
        return None
    return re.compile(rf"(?<![\w.]){re.escape(technique_id)}(?!\d)", re.IGNORECASE)


def _line_bounds(text: str, start: int, end: int) -> tuple[int, int]:
    ls = text.rfind("\n", 0, start) + 1
    le = text.find("\n", end)
    return ls, len(text) if le == -1 else le


def _heading_before(text: str, pos: int) -> str:
    """The nearest section heading above ``pos``: a rendered ``## `` line, or
    an indicator heading in plain text (``Indicators of Compromise:``)."""
    from app.services.analysis_window import IOC_HEADING_RE

    head = text[:pos]
    best_pos, best = -1, ""
    for m in _HEADING_RE.finditer(head):
        best_pos, best = m.start(), m.group(1)
    for m in IOC_HEADING_RE.finditer(head):
        if m.start() > best_pos:
            best_pos, best = m.start(), m.group(0)
    return best.strip().lstrip("#").strip()[:80]


def _table_header(text: str, line_start: int) -> str:
    """The first row of the table the line at ``line_start`` belongs to."""
    header = ""
    pos = line_start
    while pos > 0:
        prev_start = text.rfind("\n", 0, pos - 1) + 1
        prev = text[prev_start : pos - 1].strip()
        if " | " not in prev:
            break
        header, pos = prev, prev_start
    return header[:120]


def _clip(line: str, start: int, end: int) -> str:
    """``line`` cut to _ROW_MAX characters around [start, end)."""
    if len(line) <= _ROW_MAX:
        return line
    lo = max(0, min(start - _ROW_MAX // 3, len(line) - _ROW_MAX))
    piece = line[lo : lo + _ROW_MAX]
    return ("…" if lo else "") + piece + ("…" if lo + _ROW_MAX < len(line) else "")


def _locate(text: str, patterns: list[re.Pattern | None], *, structured_only: bool = False) -> str:
    """Where an item sits in the article, for the item line: the table row,
    list line or sentence holding it, its section heading and table header.

    The first literal occurrence is often the wrong one to judge by: an IoC
    table's hash also turns up in a "re-fang only in VirusTotal" note, a TTP
    in a file name before the report's ATT&CK table. So an occurrence in a
    table or list (and inside the indicator section) beats one in prose.
    ``structured_only`` returns nothing unless such a row was found."""
    from app.services.analysis_window import find_indicator_section

    if not text:
        return ""
    section = find_indicator_section(text)
    best: tuple[int, int, int, int, bool, str, str] | None = None
    for pattern in patterns:
        if pattern is None:
            continue
        for m in pattern.finditer(text):
            ls, le = _line_bounds(text, m.start(), m.end())
            raw = text[ls:le]
            line = raw.strip()
            lead = len(raw) - len(raw.lstrip())
            if " | " in line:  # html_to_analysis_text's cell separator
                shape = "table row"
            elif line.startswith("- "):
                shape = "list item"
            elif len(line) <= len(m.group(0)) + 40:
                shape = "line of its own"
            else:
                shape = ""
            in_section = bool(section and section[0] <= m.start() < section[1])
            rank = (0 if shape else 2) + (0 if in_section else 1)
            if best is None or rank < best[0]:
                best = (rank, ls, m.start() - ls - lead, m.end() - ls - lead, in_section, shape, line)
            if rank == 0:
                break
        if best is not None and best[0] == 0:
            break
    if best is None or (structured_only and not best[5]):
        return ""
    _, ls, s, e, in_section, shape, best_line = best
    where = shape or "sentence"
    heading = _heading_before(text, ls)
    if heading:
        where += f' under "{heading}"'
    if in_section:
        where += " (the article's indicator section)"
    where += f': "{_clip(best_line, s, e)}"'
    if shape == "table row":
        header = _table_header(text, ls)
        if header and header != best_line:
            where += f" · table header: {header}"
    return where


async def _nearest_candidates(db: AsyncSession, entity_type: str, entity, limit: int = _MAX_CANDIDATES) -> list[dict]:
    """The catalog neighbors a brand-new entity could be a duplicate of —
    the same matchers the creation gate runs, excluding the entity itself.
    The reviewer may only merge into one of these."""
    from app.intelligence.entity_dedup import find_entity_by_name_or_alias
    from app.intelligence.entity_resolution import (
        RESOLVED_MODELS,
        _cross_type_hits,
        _normalized_lookup,
        _trgm_candidates,
        normalize_entity_name,
    )

    model = RESOLVED_MODELS.get(entity_type)
    if model is None:
        return []
    name = entity.name or ""
    aliases = list(getattr(entity, "aliases", None) or [])
    seen: set[tuple[str, uuid.UUID]] = {(entity_type, entity.id)}
    found: list[tuple[str, uuid.UUID]] = []

    def _add(etype: str, eid) -> None:
        try:
            key = (etype, uuid.UUID(str(eid)))
        except ValueError:
            return
        if key not in seen:
            seen.add(key)
            found.append(key)

    try:
        exact = await find_entity_by_name_or_alias(db, model, name, aliases)
        if exact is not None:
            _add(entity_type, exact.id)
        norm = normalize_entity_name(name, entity_type)
        for form in {norm.norm_exact, norm.norm_stripped, norm.norm_codename_stripped or ""}:
            if form:
                for eid in await _normalized_lookup(db, entity_type, form):
                    _add(entity_type, eid)
        for cand in await _trgm_candidates(db, entity_type, norm.norm_exact):
            _add(entity_type, cand["entity_id"])
        for hit in await _cross_type_hits(db, entity_type, {norm.norm_exact, norm.norm_stripped}):
            _add(hit["entity_type"], hit["entity_id"])
    except Exception:
        logger.debug("candidate lookup failed for %s %s", entity_type, name, exc_info=True)

    out: list[dict] = []
    for etype, eid in found:
        cmodel = _model_for(etype)
        obj = await db.get(cmodel, eid) if cmodel else None
        if obj is None:
            continue
        out.append(
            {
                "entity_type": etype,
                "entity_id": str(eid),
                "name": _display_name(obj),
                "aliases": list(getattr(obj, "aliases", None) or [])[:5],
                "article_count": int(getattr(obj, "article_count", 0) or 0),
            }
        )
        if len(out) >= limit:
            break
    return out


def _age_days(ts: datetime | None) -> int | None:
    if not ts:
        return None
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=UTC)
    return max(0, (datetime.now(UTC) - ts).days)


async def _recently_restored(db: AsyncSession, entry_id: uuid.UUID) -> set[tuple[str, uuid.UUID]]:
    """Links on this entry an analyst restored within RESTORED_GUARD_DAYS, from
    the link log — the validator junction types (actor, malware, vendor,
    product, country), the only ones that record a restore per entry.

    The maintenance log cannot answer this: a restore there writes an
    ACTION_RESTORED audit line, which says the link was put back but not which
    link kind it was, and its subject may be an entity the restore re-created
    rather than a junction row. So tool / sector / TTP links and vetoes are not
    shielded; they are reviewed again like any other row.
    """
    from datetime import timedelta

    from app.models.entity_link_validation_log import EntityLinkValidationLog

    cutoff = datetime.now(UTC) - timedelta(days=RESTORED_GUARD_DAYS)
    return {
        (t, eid)
        for t, eid in (
            await db.execute(
                select(EntityLinkValidationLog.entity_type, EntityLinkValidationLog.entity_id).where(
                    EntityLinkValidationLog.entry_id == entry_id,
                    EntityLinkValidationLog.action == "restored",
                    EntityLinkValidationLog.created_at >= cutoff,
                )
            )
        ).all()
    }


def _review_priority(item: ReviewItem) -> int:
    """Sort key for the link cap: lowest is most worth a verdict."""
    if item.minted_here:
        return 0
    if item.promoted:
        return 1
    if item.source != "auto_link":
        return 2
    return 3


async def _link_items(
    db: AsyncSession,
    entry,
    scope: set[str],
    text: str,
    legacy_out: list | None = None,
    dropped: list | None = None,
) -> list[ReviewItem]:
    from app.intelligence.autolinker import split_into_paragraphs
    from app.models.entity_maintenance import EntityMaintenanceLog
    from app.models.pending_autolink import PendingAutolinkMatch
    from app.models.ttp import TTP as TTPModel
    from app.models.ttp import EntryTTP
    from app.services.sanitizer import entry_text_with_translation

    title, content_text = entry_text_with_translation(entry)
    paragraph_map = dict(split_into_paragraphs(title, entry.summary or "", content_text))
    dropped = dropped if dropped is not None else []

    promoted: dict[tuple[str, uuid.UUID], PendingAutolinkMatch] = {
        (r.entity_type, r.entity_id): r
        for r in (
            await db.execute(
                select(PendingAutolinkMatch).where(
                    PendingAutolinkMatch.entry_id == entry.id, PendingAutolinkMatch.resolution == "promoted"
                )
            )
        )
        .scalars()
        .all()
    }
    restored = await _recently_restored(db, entry.id)
    # `entities` is what buys the catalog lookup, and the lookup is what
    # makes veto and merge answerable — without it nothing is reviewed as new.
    # Without `links`, only the rows this article minted are reviewed at all.
    review_new = "entities" in scope
    established_too = "links" in scope

    items: list[ReviewItem] = []
    for jmodel, emodel, fk_attr, entity_type in _link_specs():
        fk_col = getattr(jmodel, fk_attr)
        rows = (
            await db.execute(
                select(jmodel, emodel).join(emodel, emodel.id == fk_col).where(jmodel.entry_id == entry.id)
            )
        ).all()
        for junction, entity in rows:
            minted = getattr(entity, "created_from_entry_id", None) == entry.id
            if not established_too and not minted:
                continue
            item = ReviewItem(
                item_id=f"link:{entity_type}:{entity.id}",
                kind="link",
                line="",
                entity_type=entity_type,
                entity_id=entity.id,
                name=entity.name,
                source=getattr(junction, "source", None),
                confidence=getattr(junction, "confidence", None),
                matched_names=list(getattr(junction, "matched_names", None) or []),
                paragraph_indices=list(getattr(junction, "paragraph_indices", None) or []),
                extracted_at=getattr(junction, "extracted_at", None),
                minted_here=minted and review_new,
                promoted=(entity_type, entity.id) in promoted,
                previously_restored=(entity_type, entity.id) in restored,
            )
            if item.minted_here:
                item.candidates = await _nearest_candidates(db, entity_type, entity)
            items.append(item)

    # AI-asserted TTPs: the junction has no source column; the autolinker
    # stamps source_text with an "auto_link:" prefix, the AI writes a quote.
    # No entity mints a TTP, so they ride on the `links` scope alone.
    ttp_rows = (
        (
            await db.execute(
                select(EntryTTP, TTPModel)
                .join(TTPModel, TTPModel.id == EntryTTP.ttp_id)
                .where(
                    EntryTTP.entry_id == entry.id,
                    EntryTTP.source_text.isnot(None),
                    ~EntryTTP.source_text.like("auto\\_link:%"),
                )
            )
        ).all()
        if established_too
        else []
    )
    for junction, ttp in ttp_rows:
        items.append(
            ReviewItem(
                item_id=f"link:{TTP}:{ttp.id}",
                kind="link",
                line="",
                entity_type=TTP,
                entity_id=ttp.id,
                name=f"{ttp.technique_id} {ttp.technique_name}",
                source="ai",
                confidence=junction.confidence,
                # the technique id, not the AI's quote: this list reaches the queue as the matched form
                matched_names=[ttp.technique_id],
                quote=junction.source_text or None,
                paragraph_indices=list(junction.paragraph_indices or []),
                extracted_at=junction.extracted_at,
                forms=[f for f in (ttp.technique_id, ttp.technique_name) if f],
            )
        )

    # Sorted before the cap, or the cap would trim whatever the list ends
    # with, which is always the AI TTPs. Judge the rows that only this review can judge:
    # entities it minted (the sole veto/merge candidates), then pending-tier
    # promotions, then anything the AI asserted, then the autolinker's bulk.
    if len(items) > _MAX_LINKS:
        items.sort(key=_review_priority)
        dropped.extend(items[_MAX_LINKS:])
        items = items[:_MAX_LINKS]
    link_rows, maint_rows = await _legacy_rows(db, entry, items)
    if legacy_out is not None:
        legacy_out.extend([*link_rows, *maint_rows])
    earlier = _legacy_suggestions(link_rows, maint_rows, items)
    minted_ids = [it.entity_id for it in items if it.minted_here and it.entity_id]
    resolver_rows: dict[uuid.UUID, dict] = {}
    if minted_ids:
        for eid, after in (
            await db.execute(
                select(EntityMaintenanceLog.entity_id, EntityMaintenanceLog.after).where(
                    EntityMaintenanceLog.action == "resolution_created",
                    EntityMaintenanceLog.entity_id.in_(minted_ids),
                )
            )
        ).all():
            if isinstance(after, dict):
                resolver_rows.setdefault(eid, after)
    for item in items:
        entity_model = _model_for(item.entity_type or "")
        entity = await db.get(entity_model, item.entity_id) if entity_model else None
        bits = [f"{item.name} ({item.entity_type})"]
        bits.append("autolinker" if item.source == "auto_link" else (item.source or "linked"))
        count = int(getattr(entity, "article_count", 0) or 0)
        bits.append(f"{count} article{'s' if count != 1 else ''}")
        age = _age_days(getattr(entity, "last_seen_at", None))
        if age is not None and age > 30:
            bits.append(f"last seen {age}d ago")
        if item.minted_here:
            bits.append("NEW, created by this article")
            if getattr(entity, "needs_review", False):
                bits.append("a creation gate flagged it")
        if item.promoted:
            bits.append("promoted from the pending tier (name is also a dictionary word)")
        if item.previously_restored:
            bits.append("an analyst restored this link recently — it will not be changed, flag it only")
        # The analysis links sectors (and sometimes other types) on meaning:
        # no surface form, so the first literal occurrence of the name is
        # often a "Related:" headline that says nothing about the link.
        inferred = item.source != "auto_link" and not item.matched_names
        if inferred:
            bits.append("inferred by the analysis (linked on meaning, not a name match)")
        line = f"{item.item_id}  " + " · ".join(bits)
        if item.minted_here:
            if item.candidates:
                near = "; ".join(
                    f"{c['name']} ({c['entity_type']}, {c['article_count']} articles)" for c in item.candidates
                )
                line += f"\n    nearest existing names: {near}"
            else:
                line += "\n    nearest existing names: none"
            resolver = resolver_rows.get(item.entity_id)  # type: ignore[arg-type]
            if resolver and resolver.get("norm_exact"):
                line += f"\n    resolver: created as '{resolver['norm_exact']}' — no catalog name matched at creation"
        pend = promoted.get((item.entity_type or "", item.entity_id))  # type: ignore[arg-type]
        if pend is not None:
            forms = ", ".join(dict.fromkeys(pend.matched_names or [])) or item.name
            line += f"\n    pending match: surface form(s) {forms} · autolinker confidence {pend.confidence or '?'}"
        aliases = list(getattr(entity, "aliases", None) or [])[:3]
        if aliases:
            line += f"\n    aliases: {', '.join(aliases)}"
        via = [f for f in dict.fromkeys(item.matched_names) if f and f.lower() != (item.name or "").lower()]
        if via and item.source == "auto_link":
            line += f"\n    matched as: {', '.join(via[:3])}"
        snippet = (
            ""
            if inferred and item.entity_type == SECTOR
            else _snippet(
                paragraph_map,
                [f for f in (item.quote, *item.matched_names) if f] or [item.name],
                item.paragraph_indices,
                text,
            )
        )
        if snippet:
            line += f'\n    context: "{snippet}"'
        if item.entity_type == TTP and item.forms:
            # A report's own ATT&CK table lists the technique by id; the
            # analysis's quote can sit anywhere (a file name, a heading).
            row = _locate(
                text,
                [_technique_pattern(item.forms[0]), *(_value_pattern(f) for f in item.forms[1:])],
                structured_only=True,
            )
            if row:
                line += f"\n    listed in: {row}"
        for note in earlier.get(item.item_id, []):
            line += f"\n    earlier suggestion (retired nightly job): {note}"
        item.line = line
    return items


async def _held_items(db: AsyncSession, entry, text: str) -> list[ReviewItem]:
    """Held matches the analysis rejected on this article and the review has
    not judged yet. The name is also an ordinary word, so the analysis's
    reject is usually right ("Royal Navy"); the review may overturn it when
    the article is about the entity after all."""
    from app.intelligence.autolinker import split_into_paragraphs
    from app.models.pending_autolink import PendingAutolinkMatch
    from app.services.sanitizer import entry_text_with_translation

    rows = (
        (
            await db.execute(
                select(PendingAutolinkMatch)
                .where(
                    PendingAutolinkMatch.entry_id == entry.id,
                    PendingAutolinkMatch.resolution == "rejected",
                    PendingAutolinkMatch.reviewed_at.is_(None),
                )
                .order_by(PendingAutolinkMatch.created_at)
                .limit(_MAX_HELD)
            )
        )
        .scalars()
        .all()
    )
    if not rows:
        return []
    title, content_text = entry_text_with_translation(entry)
    paragraph_map = dict(split_into_paragraphs(title, entry.summary or "", content_text))
    items: list[ReviewItem] = []
    for row in rows:
        model = _model_for(row.entity_type)
        entity = await db.get(model, row.entity_id) if model else None
        if entity is None or (await _junction_for(db, row.entity_type, entry.id, row.entity_id))[0] is not None:
            # Merged or deleted since, or linked another way (an analyst, a
            # new entity's backlink): either way there is nothing to judge.
            row.reviewed_at = datetime.now(UTC)
            continue
        forms = list(dict.fromkeys(row.matched_names or [])) or [row.canonical_name]
        item = ReviewItem(
            item_id=f"held:{row.entity_type}:{row.entity_id}",
            kind="held",
            line="",
            entity_type=row.entity_type,
            entity_id=row.entity_id,
            name=entity.name,
            source="auto_link",
            confidence=row.confidence,
            matched_names=forms,
            paragraph_indices=list(row.paragraph_indices or []),
            held_id=row.id,
        )
        count = int(getattr(entity, "article_count", 0) or 0)
        line = (
            f"{item.item_id}  {entity.name} ({row.entity_type}) · NOT LINKED: the name is also an ordinary word, "
            f"and the analysis did not name it in this article · {count} article{'s' if count != 1 else ''}"
            f"\n    matched as: {', '.join(forms[:3])}"
        )
        aliases = list(getattr(entity, "aliases", None) or [])[:3]
        if aliases:
            line += f"\n    aliases: {', '.join(aliases)}"
        snippet = _snippet(paragraph_map, forms, item.paragraph_indices, text)
        if snippet:
            line += f'\n    context: "{snippet}"'
        item.line = line
        items.append(item)
    return items


async def _recheck_items(
    db: AsyncSession, entry, scope: set[str], text: str, since: datetime, parsed: dict | None
) -> list[ReviewItem]:
    """A recheck's manifest: the links held matches created at or after ``since``,
    the held-match rejects not yet judged, and the candidates not yet judged
    (see build_manifest)."""
    from app.models.pending_autolink import PendingAutolinkMatch

    items: list[ReviewItem] = []
    if "observables" in scope:
        items += await _candidate_items(db, entry, text, parsed, set())
    if "links" not in scope:
        return items
    linked = set(
        (
            await db.execute(
                select(PendingAutolinkMatch.entity_type, PendingAutolinkMatch.entity_id).where(
                    PendingAutolinkMatch.entry_id == entry.id,
                    PendingAutolinkMatch.resolution == "promoted",
                    PendingAutolinkMatch.resolved_at >= since,
                )
            )
        ).all()
    )
    if linked:
        items += [it for it in await _link_items(db, entry, scope, text) if (it.entity_type, it.entity_id) in linked]
    return items + await _held_items(db, entry, text)


async def mark_reviewed(db: AsyncSession, entry, items: list[ReviewItem]) -> None:
    """Record that the review judged these held matches and candidates, so the
    next review of the article does not ask again. A candidate the review
    left without a verdict counts as judged too: it stays on the article as
    an analysis hint and is never shown again."""
    from app.models.pending_autolink import PendingAutolinkMatch

    judged = {(it.ioc_kind, it.ioc_value) for it in items if it.kind == "ioc" and it.staged}
    if judged and entry.observable_candidates:
        entry.observable_candidates = [
            {**c, "reviewed": True} if isinstance(c, dict) and (c.get("kind"), c.get("value")) in judged else c
            for c in entry.observable_candidates
        ]
        db.add(entry)
    ids = [it.held_id for it in items if it.kind == "held" and it.held_id]
    if ids:
        await db.execute(
            sa_update(PendingAutolinkMatch)
            .where(PendingAutolinkMatch.id.in_(ids))
            .values(reviewed_at=datetime.now(UTC))
        )


# Proposal actions of the retired merge engine and stale sweep (migration
# b1c2d3e4f5a6 deletes their pending rows; this covers anything older).
LEGACY_MAINT_ACTIONS = ("merge_cluster_summary", "stale_entity_review")


async def legacy_row_is_orphaned(db: AsyncSession, row) -> bool:
    """True when no entry can carry this retired-job proposal to a review: its
    entity is gone, or nothing records which entry created it, so the backfill
    will never reach it. Those rows are listed for manual disposition."""
    from app.models.entry import Entry

    if row.entity_id is None:
        return True
    model = _model_for(row.entity_type or "")
    obj = await db.get(model, row.entity_id) if model else None
    if obj is None:
        return True
    creator = getattr(obj, "created_from_entry_id", None)
    if creator is None:
        return True
    return await db.get(Entry, creator) is None


async def _legacy_rows(db: AsyncSession, entry, items: list[ReviewItem]):
    """Pending proposals the retired jobs left for this entry: validator rows
    keyed by entry, and maintenance proposals about entities this entry
    created. Returns (link_log_rows, maintenance_rows)."""
    from app.models.ai_result import AIResult
    from app.models.ai_task import AITask
    from app.models.entity_link_validation_log import EntityLinkValidationLog
    from app.models.entity_maintenance import EntityMaintenanceLog

    adjudicator_results = select(AIResult.id).where(
        AIResult.task_id == select(AITask.id).where(AITask.name == TASK_NAME).scalar_subquery()
    )
    link_rows = (
        (
            await db.execute(
                select(EntityLinkValidationLog).where(
                    EntityLinkValidationLog.entry_id == entry.id,
                    EntityLinkValidationLog.action.in_(["shadow_remove", "needs_reclassification"]),
                    or_(
                        EntityLinkValidationLog.ai_result_id.is_(None),
                        ~EntityLinkValidationLog.ai_result_id.in_(adjudicator_results),
                    ),
                )
            )
        )
        .scalars()
        .all()
    )
    minted = [it.entity_id for it in items if it.kind == "link" and it.minted_here and it.entity_id]
    maint_rows = []
    if minted:
        maint_rows = (
            (
                await db.execute(
                    select(EntityMaintenanceLog).where(
                        EntityMaintenanceLog.entity_id.in_(minted),
                        EntityMaintenanceLog.applied.is_(False),
                        # Only the retired jobs' own proposals. normalize_name /
                        # alias_collision come from scanners that still run and
                        # get no verdict here, so they are never superseded.
                        EntityMaintenanceLog.action.in_(LEGACY_MAINT_ACTIONS),
                    )
                )
            )
            .scalars()
            .all()
        )
    return link_rows, maint_rows


def _legacy_suggestions(link_rows: list, maint_rows: list, items: list[ReviewItem]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for r in link_rows:
        key = f"link:{r.entity_type}:{r.entity_id}"
        what = "remove" if r.action == "shadow_remove" else f"reclassify as {r.suggested_entity_type or '?'}"
        out.setdefault(key, []).append(f"{what} — {(r.reason or '').strip()[:160]}")
    by_entity = {it.entity_id: it.item_id for it in items if it.kind == "link" and it.entity_id}
    for r in maint_rows:
        key = by_entity.get(r.entity_id)
        if key:
            out.setdefault(key, []).append(f"{r.action.replace('_', ' ')} — {(r.reasoning or '').strip()[:160]}")
    return out


async def supersede_legacy_proposals(db: AsyncSession, legacy_rows: list) -> int:
    """After the review has judged the entry, the retired jobs' pending rows
    for the same links and entities are superseded: deleted, not archived,
    because the reviewer's own rows now say what should happen."""
    for row in legacy_rows:
        await db.delete(row)
    return len(legacy_rows)


async def _edge_items(
    db: AsyncSession, entry, dropped_out: list | None = None, text: str = "", parsed: dict | None = None
) -> list[ReviewItem]:
    """The relationship claims this article is evidence for and the reviewer
    may still decide: machine-asserted edges whose verdict is open. Analyst
    and external-feed edges are not the AI's to demote, and a settled verdict
    stays settled — corroborated edges would otherwise be undone by one later
    article that merely co-mentions the pair, and coincidental ones would
    only spend the edge budget.

    Every article that is evidence for a claim may judge it (a demote is
    this article's word only: see edge_settlement). The cap keeps the claims
    this article has not judged yet first, then the ones with the least
    evidence. Overflow goes to ``dropped_out`` so the prompt can say the list
    is partial, and the edge sweep picks it up.

    Each item carries the sentence to judge it by: the analysis's evidence
    for the pair, else the article's sentence naming both ends."""
    from app.intelligence import edge_evidence
    from app.models.entity_relationship import EntityRelationship, RelationshipReview

    evidence_n = func.coalesce(func.array_length(EntityRelationship.evidence_entry_ids, 1), 0)
    asked_here = (
        select(RelationshipReview.id)
        .where(
            RelationshipReview.relationship_id == EntityRelationship.id,
            RelationshipReview.entry_id == entry.id,
            RelationshipReview.verdict != "unanswered",
        )
        .exists()
    )
    rows = (
        (
            await db.execute(
                select(EntityRelationship)
                .where(
                    EntityRelationship.evidence_entry_ids.any(entry.id),
                    EntityRelationship.source.in_(REVIEWABLE_EDGE_SOURCES),
                    EntityRelationship.adjudication_verdict.is_distinct_from("corroborated"),
                    EntityRelationship.adjudication_verdict.is_distinct_from("coincidental"),
                )
                .order_by(asked_here, evidence_n, EntityRelationship.created_at.desc())
            )
        )
        .scalars()
        .all()
    )
    if len(rows) > _MAX_EDGES:
        if dropped_out is not None:
            dropped_out.extend(
                ReviewItem(item_id=f"edge:{e.id}", kind="edge", line="", edge_id=e.id) for e in rows[_MAX_EDGES:]
            )
        rows = rows[:_MAX_EDGES]
    items: list[ReviewItem] = []
    for edge in rows:
        src = await _entity_label(db, edge.source_type, edge.source_id)
        tgt = await _entity_label(db, edge.target_type, edge.target_id)
        src_forms = await edge_evidence.edge_forms(db, edge.source_type, edge.source_id, entry.id)
        tgt_forms = await edge_evidence.edge_forms(db, edge.target_type, edge.target_id, entry.id)
        claim = f"{src} {edge.relationship_type.replace('_', ' ')} {tgt} ({edge.target_type})"
        origin = (
            "asserted by the analysis"
            if edge.source == "auto_extracted"
            else "drawn because both are named in one paragraph; the verb was chosen from the two entity types"
        )
        line = f"edge:{edge.id}  {claim} · {edge.confidence} · {origin}"
        asserted = edge_evidence.analysis_evidence(parsed, src_forms, tgt_forms)
        sentences = edge_evidence.sentences_naming(text, src_forms, tgt_forms)
        if asserted:
            verb, sentence = asserted
            line += f'\n    analysis evidence ({verb.replace("_", " ")}): "{sentence}"'
        for sentence in sentences:
            if not asserted or sentence not in asserted[1]:
                line += f'\n    sentence: "{sentence}"'
        if not asserted and not sentences:
            line += "\n    sentence: none — no sentence in this article names both"
        items.append(
            ReviewItem(
                item_id=f"edge:{edge.id}",
                kind="edge",
                line=line,
                name=claim,
                edge_id=edge.id,
                forms=[src, tgt, *src_forms, *tgt_forms],
                edge_claim=(edge.source_type, edge.relationship_type, edge.target_type),
            )
        )
    return items


def _ioc_where(text: str, value: str, surface: str | None) -> str:
    """The item line's "found in:" for an indicator, or "" when not found."""
    forms = [f for f in dict.fromkeys([surface or "", value]) if f]
    where = _locate(text, [_value_pattern(f) for f in forms])
    return f"\n    found in: {where}" if where else ""


def _script_lines(text: str, code: str, label: str | None, language: str | None) -> str:
    """A script item's code (collapsed, clipped) and where its first line sits."""
    out = ""
    flat = " ".join(code.split())
    if flat:
        head = f"script{f' ({language})' if language else ''}{f' "{label}"' if label else ''}"
        out += f'\n    {head}: "{flat[:_ROW_MAX]}{"…" if len(flat) > _ROW_MAX else ""}"'
        first = next((ln.strip() for ln in code.splitlines() if len(ln.strip()) >= 12), "")
        if len(first) > 120:
            first = first[:120].rsplit(" ", 1)[0]
        where = _locate(text, [_value_pattern(first)]) if first else ""
        if where:
            out += f"\n    found in: {where}"
    elif label:
        out += f'\n    script "{label}" (code not stored)'
    return out


def _parsed_scripts(parsed: dict | None) -> dict[str, dict]:
    """The analysis payload's scripts by their hash: a staged script keeps
    only its hash, and the payload has the code."""
    from app.intelligence.observables import script_identity

    out: dict[str, dict] = {}
    for sc in (parsed or {}).get("scripts") or []:
        code = (sc.get("code") or "").strip() if isinstance(sc, dict) else ""
        if len(code) >= 40:
            out[script_identity(code)[0]] = sc
    return out


async def _ioc_items(db: AsyncSession, entry, text: str = "", parsed: dict | None = None) -> list[ReviewItem]:
    """Observables this entry's analysis captured, then its candidates.

    A captured row is live data — a drop takes a sighting off the ledger and
    recounts it. A candidate is a value nothing has captured: the pattern
    scan spotted it, or the analysis staged it without capturing it. Each
    candidate gets one verdict, capture or drop (``_candidate_items``).

    Each item carries where the value sits in ``text`` (its IoC-table row or
    hash-list line, found defanged too), and a script carries its code: the
    value of a script row is our own hash of the snippet, which the article
    never prints.
    """
    from app.intelligence.observables import SCRIPT_KIND
    from app.models.observable import EntryObservable, Observable

    captured: list[ReviewItem] = []
    seen: set[tuple[str, str]] = set()
    rows = (
        await db.execute(
            select(EntryObservable, Observable)
            .join(Observable, Observable.id == EntryObservable.observable_id)
            .where(EntryObservable.entry_id == entry.id, EntryObservable.source == "ai")
        )
    ).all()
    for sighting, obs in rows:
        if (obs.kind, obs.value) in seen:
            continue
        seen.add((obs.kind, obs.value))
        line = f"ioc:{obs.kind}:{obs.value}  {obs.kind} · captured as a ledger row · {obs.sighting_count} sightings"
        if sighting.surface_form and sighting.surface_form != obs.value:
            line += f" · printed as {sighting.surface_form}"
        if getattr(sighting, "was_defanged", False):
            line += " · printed defanged"
        if obs.kind == SCRIPT_KIND:
            line += _script_lines(text, obs.content or "", obs.label, obs.language)
        else:
            line += _ioc_where(text, obs.value, sighting.surface_form)
        captured.append(
            ReviewItem(
                item_id=f"ioc:{obs.kind}:{obs.value}",
                kind="ioc",
                line=line,
                name=obs.value,
                forms=[f for f in (sighting.surface_form, obs.label) if f],
                ioc_kind=obs.kind,
                ioc_value=obs.value,
                observable_id=obs.id,
            )
        )
    return captured[:_MAX_IOCS] + await _candidate_items(db, entry, text, parsed, seen)


# The candidate fields a capture proposal keeps, and a restore puts back.
_CANDIDATE_FIELDS = ("kind", "value", "surface_form", "was_defanged", "origin", "role", "evidence", "confidence")


def _candidate_rank(c: dict) -> int:
    """Which candidates the cap keeps: the analysis's own stagings, then
    values the author defanged, then hashes, IPs and the rest."""
    if c.get("origin") == "ai":
        return 0
    if c.get("was_defanged"):
        return 1
    kind = c.get("kind") or ""
    if kind in ("sha256", "sha1", "md5"):
        return 2
    if kind in ("ipv4", "ipv6"):
        return 3
    return 4


async def _candidate_items(
    db: AsyncSession, entry, text: str, parsed: dict | None, seen: set[tuple[str, str]]
) -> list[ReviewItem]:
    """The entry's candidates no review has judged yet, best first, capped.

    A candidate that is already a ledger row sighted in this article, or that
    today's validators reject, has nothing to judge: it is marked judged here
    and left out. The rest past the cap wait for the next review
    (``review_owed``)."""
    from app.intelligence.observables import SCRIPT_KIND, validate_kind_value
    from app.models.observable import ALL_KINDS, EntryObservable, Observable

    pending = _unjudged_candidates(entry)
    if not pending:
        return []
    sighted = seen | set(
        (
            await db.execute(
                select(Observable.kind, Observable.value)
                .join(EntryObservable, EntryObservable.observable_id == Observable.id)
                .where(EntryObservable.entry_id == entry.id)
            )
        ).all()
    )
    nothing_to_judge: set[tuple[str, str]] = set()
    judgeable: list[dict] = []
    for c in pending:
        kind, value = str(c.get("kind") or ""), str(c.get("value") or "")
        valid = kind in ALL_KINDS and bool(value) and validate_kind_value(kind, value) is not None
        if not valid or (kind, value) in sighted:
            nothing_to_judge.add((kind, value))
        else:
            judgeable.append(c)
    if nothing_to_judge:
        entry.observable_candidates = [
            {**c, "reviewed": True}
            if isinstance(c, dict) and (c.get("kind"), c.get("value")) in nothing_to_judge
            else c
            for c in entry.observable_candidates or []
        ]
        db.add(entry)

    scripts = _parsed_scripts(parsed)
    items: list[ReviewItem] = []
    for c in sorted(judgeable, key=_candidate_rank):
        kind, value = str(c["kind"]), str(c["value"])
        if (kind, value) in seen:
            continue
        seen.add((kind, value))
        where = "staged by the analysis, not captured" if c.get("origin") == "ai" else "spotted by the pattern scan"
        line = f"ioc:{kind}:{value}  {kind} · CANDIDATE: {where} · not yet an observable"
        if c.get("was_defanged"):
            line += " · printed defanged"
        if c.get("evidence"):
            line += f'\n    evidence: "{str(c["evidence"])[:200]}"'
        snapshot = {k: c.get(k) for k in _CANDIDATE_FIELDS}
        if kind == SCRIPT_KIND:
            sc = scripts.get(value) or {}
            line += _script_lines(
                text, sc.get("code") or "", sc.get("label") or c.get("surface_form"), sc.get("language")
            )
            snapshot.update({"code": sc.get("code"), "label": sc.get("label"), "language": sc.get("language")})
        else:
            line += _ioc_where(text, value, c.get("surface_form"))
        items.append(
            ReviewItem(
                item_id=f"ioc:{kind}:{value}",
                kind="ioc",
                line=line,
                name=value,
                ioc_kind=kind,
                ioc_value=value,
                staged=True,
                candidate=snapshot,
            )
        )
        if len(items) >= _MAX_CANDIDATE_ITEMS:
            break
    return items


def _assessment_item(parsed: dict | None) -> ReviewItem | None:
    if not parsed:
        return None
    sev = parsed.get("severity_assessment")
    level = sev.get("level") if isinstance(sev, dict) else sev
    summary = str(parsed.get("summary") or "")[:300]
    if not level and not summary:
        return None
    line = f"assessment  severity={level or '?'} · report_type={parsed.get('report_type') or '?'}"
    if summary:
        line += f'\n    summary: "{summary}"'
    if parsed.get("novelty_note"):
        line += f'\n    novelty: "{str(parsed["novelty_note"])[:200]}"'
    return ReviewItem(item_id="assessment", kind="assessment", line=line)


async def build_manifest(
    db: AsyncSession,
    entry,
    parsed: dict | None,
    scope: set[str] | None = None,
    legacy_out: list | None = None,
    dropped_out: list | None = None,
    recheck_since: datetime | None = None,
) -> tuple[list[ReviewItem], str]:
    """Review items for the entry + the rendered prompt block. ``legacy_out``
    collects the retired jobs' pending rows the manifest rendered as earlier
    suggestions, so the caller can supersede exactly those after the review
    (taken before the model runs: the reviewer's own rows are never among them).
    ``dropped_out`` collects the link and edge items the per-entry caps left out.

    With ``recheck_since`` the article was reviewed before, and only its held
    matches and candidates changed: the manifest is the links those matches
    created at or after that moment, the rejects not yet judged and the
    candidates not yet judged. Everything else was judged already, and judging
    it again would re-file what an analyst dismissed."""
    from app.services.entry_analysis import analysis_content_text

    scope = scope or {"links", "entities", "relationships", "observables"}
    text = analysis_content_text(entry)
    if recheck_since is not None:
        items = await _recheck_items(db, entry, scope, text, recheck_since, parsed)
        return items, "\n".join(it.line for it in items)
    items: list[ReviewItem] = []
    if "links" in scope or "entities" in scope:
        # `_link_items` reads the scope itself: `entities` decides whether a
        # minted row is reviewed as new, `links` whether established rows are
        # in the manifest at all.
        items += await _link_items(db, entry, scope, text, legacy_out, dropped_out)
    if "links" in scope:
        items += await _held_items(db, entry, text)
    if "relationships" in scope:
        items += await _edge_items(db, entry, dropped_out, text, parsed)
    if "observables" in scope:
        items += await _ioc_items(db, entry, text, parsed)
    if "assessment" in scope:
        item = _assessment_item(parsed)
        if item:
            items.append(item)
    if dropped_out:
        n_links = sum(1 for it in dropped_out if it.kind == "link")
        n_edges = sum(1 for it in dropped_out if it.kind == "edge")
        partial = [
            s
            for s, n in (
                (f"{n_links} further autolinked entity links", n_links),
                (f"{n_edges} further relationship claims", n_edges),
            )
            if n
        ]
        items.append(
            ReviewItem(
                item_id="_note",
                kind="note",
                line=(
                    f"(note: this article has {' and '.join(partial)} that are not in this list — "
                    "judge only the items above)"
                ),
            )
        )
    block = "\n".join(it.line for it in items)
    return [it for it in items if it.kind != "note"], block


async def build_variables(
    db: AsyncSession,
    entry,
    parsed: dict | None,
    cfg: dict,
    dropped_out: list | None = None,
    recheck_since: datetime | None = None,
) -> tuple[list[ReviewItem], dict, list]:
    """(items, prompt variables, legacy rows to supersede after the review).
    ``dropped_out`` collects the link and edge items the per-entry caps left out;
    ``recheck_since`` scopes the manifest to a recheck (see build_manifest)."""
    from app.models.feed import Feed
    from app.services.analysis_window import analysis_content_window
    from app.services.entry_analysis import analysis_content_text
    from app.services.system_settings import get_setting

    legacy: list = []
    items, block = await build_manifest(
        db, entry, parsed, cfg["scope"], legacy_out=legacy, dropped_out=dropped_out, recheck_since=recheck_since
    )
    tail_reserve = float(await get_setting("observables_analysis_tail_reserve", db) or 0.0)
    feed_title = (await db.execute(select(Feed.title).where(Feed.id == entry.feed_id))).scalar_one_or_none() or ""
    variables = {
        "entry": {
            "title": entry.translated_title or entry.title,
            "feed_title": feed_title,
            "content_text": analysis_content_window(
                analysis_content_text(entry), cfg["max_chars"], tail_reserve=tail_reserve
            ),
        },
        "manifest_block": block,
        "item_count": len(items),
    }
    return items, variables, legacy


# --------------------------------------------------------------------------- verdicts


@dataclass
class Verdict:
    item: ReviewItem
    verdict: str
    confidence: str
    reason: str
    suggested_type: str | None = None
    merge_target: dict | None = None
    # A remove that blames one alias: that surface form is not a name for this
    # entity at all ('crypto' on crypto24). Filed as an alias proposal.
    bad_alias: str | None = None
    # reverb: the verb the article states for the pair, and whether it runs
    # the other way (target <verb> source).
    suggested_verb: str | None = None
    flip: bool = False
    # True when the model named this item. The prompt asks for changes only, so
    # most keeps are the fill-in below — an item nobody spoke about. The two
    # read the same on every path except edge corroboration, where silence must
    # not count as agreement (see apply_verdicts).
    explicit: bool = False


def _norm_words(text: str) -> str:
    return " " + " ".join(re.sub(r"[^\w$]+", " ", text.lower()).split()) + " "


def _reason_names_item(reason: str, item: ReviewItem) -> bool:
    """A reclassify, remove or demote has to be about its own item, so its
    reason must name it: the entity, a form it matched as, a TTP's technique
    id or name, or either end of an edge. One that argues over another name
    was paired with the wrong item_id ("The term 'SHA-256' …" filed against
    Red Hat Enterprise Linux; a MANTLEMAZE → Cairn demote explaining Warlock).
    Compared on words, so "NetSupport-RAT" names NetSupport RAT."""
    said = _norm_words(reason)
    for form in [item.name, *item.matched_names, *item.forms]:
        words = _norm_words(form or "")
        if words.strip() and words in said:
            return True
    return False


_HASH_PREFIX = 6
# The words a reason uses for an indicator of a kind ("the MD5 hash", "the
# script"): enough to name it when it is the only one of its kind under review.
_IOC_KIND_WORDS = {
    "md5": ("hash", "md5"),
    "sha1": ("hash", "sha1", "sha 1"),
    "sha256": ("hash", "sha256", "sha 256"),
    "script": ("script", "snippet", "code"),
    "ipv4": ("ip", "address"),
    "ipv6": ("ip", "address"),
    "domain": ("domain", "host", "hostname"),
    "url": ("url", "link"),
    "uri_path": ("path", "uri", "url"),
}


def _reason_names_ioc(reason: str, item: ReviewItem, alone: bool = False) -> bool:
    """A drop of a captured indicator must name it too: its value, plain or
    defanged, the form the article printed, a hash's first six characters
    ("fbff21…"), or a script's label. When it is the only captured indicator
    of its kind in the review, its kind will do ("the MD5 hash is a test
    vector"): nothing else could be meant. A drop argued over "NFT gifts"
    filed against three script hashes, or one reason filed against four IPs
    without naming any, names nothing and is discarded."""
    value = item.ioc_value or item.name
    said = _norm_words(reason)
    for form in [value, *item.forms]:
        pattern = _value_pattern(form or "")
        if pattern is not None and pattern.search(reason):
            return True
        words = _norm_words(form or "")
        if words.strip() and words in said:
            return True
    if re.fullmatch(r"[0-9a-f]{32,}", (value or "").lower()) and value.lower()[:_HASH_PREFIX] in reason.lower():
        return True
    if alone:
        kind = item.ioc_kind or ""
        return any(f" {w} " in said for w in (*_IOC_KIND_WORDS.get(kind, ()), kind) if w)
    return False


# A reason that argues FOR the record it is filed against ("… explicitly
# states MANTLEMAZE uses Cairn, validating the edge") paired the wrong
# verdict with it. A negation shortly before the phrase ("never states",
# "does not support the claim") is the ordinary case and stands.
_AFFIRMING_RE = re.compile(
    r"\bvalidat(?:e|es|ed|ing)\b"
    r"|\b(?:supports?|supporting|confirms?|confirming|corroborates?|corroborating|justif(?:y|ies|ying))\s+"
    r"(?:the|this|that)\s+(?:edge|relationship|claim|link|record|indicator|ioc|verb)\b"
    r"|\b(?:edge|relationship|claim|link|record)\s+is\s+(?:correct|valid|accurate|supported|justified|warranted)\b"
    # about this record, not others ("only the C2 domains should remain" argues for a drop)
    r"|\b(?:it|this|edge|relationship|claim|link|record|indicator|ioc|value)\s+(?:should|must)\s+"
    r"(?:be\s+)?(?:kept|stay|remain)\b"
    r"|\b(?:is|as)\s+an?\s+(?:valid|genuine|real|confirmed)\s+(?:indicator|ioc)\b",
    re.IGNORECASE,
)
_NEGATION_RE = re.compile(
    r"\b(?:not|never|no|nor|without|neither|fails?\s+to|nothing|rather\s+than|instead\s+of)\b|n't\b",
    re.IGNORECASE,
)


def _reason_affirms(reason: str) -> bool:
    """True when the reason argues that the record is right."""
    for m in _AFFIRMING_RE.finditer(reason):
        before = reason[max(0, m.start() - 40) : m.start()]
        # Only the clause the phrase sits in: "X is a word. It never states"
        # must not reach back past the sentence break.
        before = re.split(r"[.;:!?]\s", before)[-1]
        if not _NEGATION_RE.search(before):
            return True
    return False


# A link remove argued from the entity being on the defenders' side ("linking
# it implies the software is an adversary", "a defensive product", "not an
# attacker tool"). A link is not an adversary claim (see WHAT A LINK MEANS in
# the prompt), but small models still argue it, so this pattern voids those removes.
_BYSTANDER_RE = re.compile(
    r"\bimpl(?:y|ies|ying)\b[^.]{0,60}\b(?:adversar\w*|attacker|malicious|threat\s+actor)\b"
    r"|\b(?:defensive|legitimate|benign)\s+(?:security\s+)?(?:product|tool|software|vendor|service|platform)\b"
    r"|\bnot\s+(?:an?\s+)?(?:adversary|attacker(?:\s+tool)?|threat\s+actor|malicious\s+(?:tool|software))\b"
    r"|\bvictim\s+(?:component|environment|organi[sz]ation)\b",
    re.IGNORECASE,
)
# "Only as a source of submissions, not as an adversary": the same mistake
# phrased as a contrast. A boilerplate remove can end the same way ("only in
# the author bio, not as a threat actor"), so the contrast voids a remove only
# when the reason names no boilerplate spot.
_NOT_AS_ADVERSARY_RE = re.compile(
    r"\bnot\s+as\s+(?:an?\s+)?(?:adversar(?:y|ies)|attackers?|threat\s+actors?|tool\s+being\s+abused)\b",
    re.IGNORECASE,
)
_BOILERPLATE_RE = re.compile(
    r"\b(?:bio|byline|related|read\s+more|advert\w*|ad|promo\w*|footer|webinar|newsletter|sidebar|navigation|"
    r"boilerplate|headline|dropdown|user[- ]agent)\b",
    re.IGNORECASE,
)


def _bystander_reason(reason: str) -> bool:
    """True when a link remove is argued from the entity not being an adversary."""
    if _BYSTANDER_RE.search(reason):
        return True
    return bool(_NOT_AS_ADVERSARY_RE.search(reason)) and not _BOILERPLATE_RE.search(reason)


# Edge verdicts a model reaches for when it means "this claim is wrong": read
# as the edge's own word for that, so the guards below still judge the reason.
_EDGE_REJECT_WORDS = {"remove", "drop", "veto"}
# A response repeating item ids is misaligned, not merely repetitive, when this
# many ids carry conflicting verdicts, or when at least _DUPLICATE_MIN_VOID ids
# repeat and they cover this share of the manifest.
_DUPLICATE_CONFLICTS_VOID = 2
_DUPLICATE_MIN_VOID = 3
_DUPLICATE_SHARE_VOID = 0.25


def _dedupe_verdict_rows(raw: list, stats: dict, n_items: int) -> list:
    """One row per item_id. A model that repeats an item with the same verdict
    only repeated itself: the first copy stands. Copies that disagree leave
    that item unanswered. Several disagreements, or repeats on a quarter of
    the manifest, mean it lost track of which line it was judging: the whole response is
    void (``stats["duplicate"]``)."""
    groups: dict[str, list[dict]] = {}
    order: list[str] = []
    rows: list = []
    for row in raw:
        if not isinstance(row, dict) or not str(row.get("item_id") or ""):
            rows.append(row)
            continue
        item_id = str(row["item_id"])
        if item_id not in groups:
            groups[item_id] = []
            order.append(item_id)
        groups[item_id].append(row)
    repeated = [i for i in order if len(groups[i]) > 1]
    conflicting = [i for i in repeated if len({str(r.get("verdict") or "keep").lower() for r in groups[i]}) > 1]
    stats["duplicate_agreeing"] = len(repeated) - len(conflicting)
    stats["duplicate_conflicting"] = len(conflicting)
    if repeated and (
        len(conflicting) >= _DUPLICATE_CONFLICTS_VOID
        or (len(repeated) >= _DUPLICATE_MIN_VOID and len(repeated) / max(n_items, 1) > _DUPLICATE_SHARE_VOID)
    ):
        stats["duplicate"] = True
        return []
    return rows + [groups[i][0] for i in order if i not in conflicting]


def _reverb_target(row: dict, item: ReviewItem) -> tuple[str | None, bool]:
    """The corrected claim a reverb asks for, as (verb, flip), when the
    relationship matrix allows it and it differs from the claim as stated."""
    from app.intelligence.relationship_matrix import corrected_orientation

    if item.kind != "edge" or item.edge_claim is None:
        return None, False
    verb = str(row.get("suggested_verb") or "").strip().lower().replace(" ", "_") or None
    flip = bool(row.get("flip")) if not isinstance(row.get("flip"), str) else row["flip"].lower() == "true"
    src_type, current, tgt_type = item.edge_claim
    fixed = corrected_orientation(src_type, current, tgt_type, verb or current, flip)
    return fixed if fixed is not None else (None, False)


def _validate_verdicts(result: dict, items: list[ReviewItem]) -> tuple[list[Verdict], dict]:
    """Per-item verdicts with the validity matrix applied. Anything missing,
    malformed or out of place is a keep. Repeated item_ids are settled by
    ``_dedupe_verdict_rows``; a response it finds misaligned is void (all
    keep), the same rule the one-pass path uses."""
    by_id = {it.item_id: it for it in items}
    ioc_kinds = Counter(it.ioc_kind for it in items if it.kind == "ioc" and not it.staged)
    raw = result.get("verdicts")
    # unknown: item ids not in the manifest; coerced: verdicts the item's kind
    # or state does not accept (treated as keep).
    # unnamed_reason / affirming_reason: removes, demotes, reverbs, links and
    # captured-indicator drops whose reason does not name the item; destructive
    # verdicts whose reason argues for it.
    # bystander_reason: link removes argued from the entity being a defender.
    stats = {
        "unknown": 0,
        "coerced": 0,
        "duplicate": False,
        "unnamed_reason": 0,
        "affirming_reason": 0,
        "bystander_reason": 0,
        "unnamed_keep": 0,
    }
    verdicts: dict[str, Verdict] = {}
    if isinstance(raw, list):
        for entry in _dedupe_verdict_rows(raw, stats, len(items)):
            if not isinstance(entry, dict):
                stats["unknown"] += 1
                continue
            item_id = str(entry.get("item_id") or "")
            item = by_id.get(item_id)
            if item is None:
                stats["unknown"] += 1
                continue
            verdict = str(entry.get("verdict") or "keep").lower()
            if item.kind == "edge" and verdict in _EDGE_REJECT_WORDS:
                verdict = "demote"
            confidence = str(entry.get("confidence") or "low").lower()
            if confidence not in CONFIDENCES:
                confidence = "low"
            reason = str(entry.get("reason") or "")[:500]
            suggested = str(entry.get("suggested_type") or "").strip().lower().replace(" ", "_") or None
            if verdict != "reclassify":
                suggested = None
            merge_target = None
            asked = verdict
            if verdict not in VALID_FOR_KIND.get(item.kind, set()):
                verdict = "keep"
            if verdict in {"veto", "merge"} and not item.minted_here:
                verdict = "keep"
            if verdict == "capture" and not item.staged:
                verdict = "keep"  # already a ledger row
            if verdict == "reclassify" and (
                suggested not in RECLASSIFY_TYPES
                or item.entity_type not in RECLASSIFY_TYPES
                or suggested == item.entity_type
                or not _reason_names_item(reason, item)
            ):
                verdict = "keep"
            if verdict == "merge":
                wanted = str(entry.get("merge_into") or "").strip().lower()
                for cand in item.candidates:
                    names = {cand["name"].lower(), *(a.lower() for a in cand.get("aliases") or [])}
                    if wanted and wanted in names:
                        merge_target = cand
                        break
                if merge_target is None:
                    verdict = "keep"  # never merge into a name it was not shown
            # A verdict the item does not accept is no answer at all: never an
            # explicit keep, which on an edge is corroboration.
            explicit = verdict == asked
            suggested_verb, flip = None, False
            if verdict == "reverb":
                suggested_verb, flip = _reverb_target(entry, item)
                if suggested_verb is None:
                    # Wrong as stated, and the fix is not one the matrix takes.
                    verdict = asked = "demote"
            if verdict != asked and asked in VERDICTS:
                stats["coerced"] += 1
            # Voided, not coerced: like a copied reason, these are not about
            # their own item (or not against it), so they are not explicit.
            if verdict in ("remove", "demote", "reverb", "link") and not _reason_names_item(reason, item):
                verdict, explicit = "keep", False
                stats["unnamed_reason"] += 1
            elif (
                verdict == "drop"
                and not item.staged
                and not _reason_names_ioc(reason, item, ioc_kinds[item.ioc_kind] == 1)
            ):
                # Candidates are exempt, as from the copied-reason check: one
                # reason fits many of them, and a drop there removes no data.
                verdict, explicit = "keep", False
                stats["unnamed_reason"] += 1
            elif verdict in DESTRUCTIVE and _reason_affirms(reason):
                verdict, explicit = "keep", False
                stats["affirming_reason"] += 1
            elif verdict == "remove" and item.kind == "link" and _bystander_reason(reason):
                verdict, explicit = "keep", False
                stats["bystander_reason"] += 1
            elif verdict == "keep" and item.kind == "edge" and explicit and not _reason_names_item(reason, item):
                # A keep on an edge is corroboration, so it is held to the
                # demote's rule: its reason must be about this claim.
                explicit = False
                stats["unnamed_keep"] += 1
            bad_alias = None
            if verdict == "remove":
                wanted = str(entry.get("bad_alias") or "").strip().lower()
                # Only a form this link actually matched on, and never the name itself.
                if wanted and wanted != (item.name or "").lower():
                    bad_alias = next((f for f in item.matched_names if f.lower() == wanted), None)
            verdicts[item_id] = Verdict(
                item,
                verdict,
                confidence,
                reason,
                suggested,
                merge_target,
                bad_alias=bad_alias,
                suggested_verb=suggested_verb if verdict == "reverb" else None,
                flip=flip if verdict == "reverb" else False,
                explicit=explicit,
            )
    if stats["duplicate"]:
        verdicts = {}
    # One reason pasted onto several changes of one kind means the model lost
    # track of which item it was judging (a "Related: Tailscale" reason filed
    # against six sectors; one "indicator of compromise … use drop" reason on a
    # C2 domain, a payload host and a hash). None of those verdicts is about its
    # own item. Voided verdicts are not explicit: a voided edge demote must not
    # count as a keep, which is corroboration.
    by_reason: dict[tuple[str, bool, str], list[str]] = {}
    for item_id, v in verdicts.items():
        # Candidates are exempt: one reason fits many of them ("a version
        # number", "listed in the IoC table") without the model losing track.
        # Keeps are exempt too, except on edges, where a keep is corroboration: one
        # reason pasted onto several claims weighed none of them.
        if (
            v.item.kind in ("link", "held", "ioc", "edge")
            and not v.item.staged
            and (v.verdict != "keep" or (v.item.kind == "edge" and v.explicit))
            and v.reason.strip()
        ):
            key = (v.item.kind, v.verdict == "keep", " ".join(v.reason.lower().split()))
            by_reason.setdefault(key, []).append(item_id)
    stats["copied_reason"] = 0
    for ids in by_reason.values():
        if len(ids) >= _COPIED_REASON_MIN:
            for item_id in ids:
                verdicts[item_id].verdict = "keep"
                verdicts[item_id].explicit = False
            stats["copied_reason"] += len(ids)
    # The prompt asks for a verdict on every entity this article minted; an
    # omission is counted so a model that ignores the rule shows in the stats.
    stats["new_unanswered"] = sum(
        1 for it in items if it.kind == "link" and it.minted_here and it.item_id not in verdicts
    )
    # Every candidate needs capture or drop too.
    stats["candidates_unanswered"] = sum(
        1 for it in items if it.kind == "ioc" and it.staged and it.item_id not in verdicts
    )
    out = [verdicts.get(it.item_id) or Verdict(it, "keep", "low", "") for it in items]
    assessment = result.get("assessment")
    if isinstance(assessment, dict) and any(it.kind == "assessment" for it in items):
        verdict = str(assessment.get("verdict") or "ok").lower()
        for v in out:
            if v.item.kind == "assessment":
                v.verdict = verdict if verdict in {"ok", "overstated", "understated"} else "ok"
                v.reason = str(assessment.get("reason") or "")[:500]
    return out, stats


def _payload_name_pool(parsed: dict | None, entity_type: str | None) -> set[str]:
    from app.intelligence.autolink_reconcile import _payload_names

    keys = _OVERRIDE_PAYLOAD_KEYS.get(entity_type or "", ())
    return _payload_names(parsed or {}, keys) if keys else set()


async def _adjudication_result_id(db: AsyncSession, entry_id: uuid.UUID) -> uuid.UUID | None:
    from app.models.ai_result import AIResult

    return (
        await db.execute(
            select(AIResult.id)
            .where(
                AIResult.target_type == TARGET_TYPE,
                AIResult.target_id == entry_id,
                AIResult.is_current.is_(True),
            )
            .order_by(AIResult.created_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()


async def _rolling_breaker(ratio: float, breaker_pct: float) -> bool:
    """Push this run's destructive ratio; trip (pause dispatch for an hour)
    when the rolling mean over the last runs exceeds the threshold. Only apply
    runs are sampled — see the call site."""
    from app.services.redis_client import get_redis

    try:
        r = await get_redis()
        await r.lpush(_RATIOS_KEY, f"{ratio:.3f}")
        await r.ltrim(_RATIOS_KEY, 0, _ROLLING_WINDOW - 1)
        vals = [float(v) for v in await r.lrange(_RATIOS_KEY, 0, _ROLLING_WINDOW - 1)]
        if len(vals) >= _ROLLING_MIN_SAMPLES and sum(vals) / len(vals) > breaker_pct:
            already = await r.get(_BREAKER_KEY)
            await r.set(_BREAKER_KEY, str(datetime.now(UTC).timestamp() + 3600), ex=3600)
            if not already:
                logger.warning(
                    "adjudication rolling breaker tripped: mean destructive ratio %.2f over %d runs > %.2f; "
                    "dispatch paused for an hour and this run filed as proposals",
                    sum(vals) / len(vals),
                    len(vals),
                    breaker_pct,
                )
                from app.database import async_session
                from app.services.outbox import emit_event

                async with async_session() as event_db:
                    await emit_event(
                        db=event_db,
                        type="adjudication.breaker_tripped",
                        audience="admin",
                        payload={"mean_ratio": round(sum(vals) / len(vals), 3), "runs": len(vals)},
                    )
                    await event_db.commit()
            return True
    except Exception:
        logger.debug("rolling breaker update failed", exc_info=True)
    return False


async def _entity_snapshot(db: AsyncSession, entity_type: str, entity_id: uuid.UUID) -> dict:
    """Enough of an entity to re-create it after a veto deleted it."""
    from sqlalchemy import inspect as sa_inspect

    model = _model_for(entity_type)
    obj = await db.get(model, entity_id) if model else None
    if obj is None:
        return {}
    # A bulk UPDATE on the entity's table (article_count) expires the loaded
    # instance; reading an expired attribute would lazy-load synchronously.
    if sa_inspect(obj).expired:
        await db.refresh(obj)
    snap = {"id": str(entity_id), "name": _display_name(obj)}
    for attr in (
        "aliases",
        "description",
        "article_count",
        "created_via",
        "created_from_entry_id",
        "created_confidence",
        "actor_type",
        "malware_type",
        "tool_type",
        "country",
        "motivation",
        "platforms",
    ):
        if hasattr(obj, attr):
            val = getattr(obj, attr)
            snap[attr] = str(val) if isinstance(val, uuid.UUID) else val
    return snap


async def _junction_for(db: AsyncSession, entity_type: str, entry_id: uuid.UUID, entity_id: uuid.UUID):
    """(junction row, junction model, entity model, fk attr) for one link, or None."""
    for jmodel, emodel, fk_attr, etype in _link_specs():
        if etype != entity_type:
            continue
        row = (
            await db.execute(select(jmodel).where(jmodel.entry_id == entry_id, getattr(jmodel, fk_attr) == entity_id))
        ).scalar_one_or_none()
        return row, jmodel, emodel, fk_attr
    if entity_type == TTP:
        from app.models.ttp import TTP as TTPModel
        from app.models.ttp import EntryTTP

        row = (
            await db.execute(select(EntryTTP).where(EntryTTP.entry_id == entry_id, EntryTTP.ttp_id == entity_id))
        ).scalar_one_or_none()
        return row, EntryTTP, TTPModel, "ttp_id"
    return None, None, None, None


def _junction_snapshot(junction) -> dict:
    snap: dict = {}
    for attr in ("confidence", "source", "matched_names", "paragraph_indices", "source_text", "role", "sector"):
        if hasattr(junction, attr):
            val = getattr(junction, attr)
            snap[attr] = list(val) if isinstance(val, list | tuple) else val
    if getattr(junction, "extracted_at", None):
        snap["extracted_at"] = junction.extracted_at.isoformat()
    return snap


async def _unlink(db: AsyncSession, entity_type: str, entry_id: uuid.UUID, entity_id: uuid.UUID) -> dict | None:
    """Delete one entry↔entity junction row and decrement article_count.
    Returns the junction snapshot (for restore) or None when already gone."""
    junction, _jmodel, emodel, _fk = await _junction_for(db, entity_type, entry_id, entity_id)
    if junction is None:
        return None
    snap = _junction_snapshot(junction)
    await db.delete(junction)
    if emodel is not None and hasattr(emodel, "article_count"):
        await db.execute(
            sa_update(emodel)
            .where(emodel.id == entity_id)
            .values(article_count=func.greatest(emodel.article_count - 1, 0))
        )
    return snap


HELD_LINKED = "linked"
HELD_ALREADY_LINKED = "already linked"
HELD_ENTITY_GONE = "entity gone"


def _held_snapshot(item: ReviewItem, row) -> dict:
    """What a held-link proposal needs to link without its held row, which the
    engine-tables prune may delete before anyone applies the proposal."""
    return {
        "id": str(item.held_id),
        "canonical_name": row.canonical_name if row else item.name,
        "matched_names": list(item.matched_names),
        "paragraph_indices": list(item.paragraph_indices),
        "confidence": item.confidence,
        "source_weight": (row.source_weight if row else None) or 1.0,
    }


async def _link_held(db: AsyncSession, entry_id: uuid.UUID, entity_type: str, entity_id: uuid.UUID, held: dict) -> str:
    """Link a held match the analysis rejected. Returns HELD_LINKED when this
    created the link; HELD_ALREADY_LINKED when the article was linked to the
    entity some other way (nothing created, so nothing for a restore to
    remove); HELD_ENTITY_GONE when the entity no longer exists."""
    from app.intelligence.autolink_reconcile import promote_held
    from app.intelligence.autolinker import store_autolink_matches
    from app.models.pending_autolink import PendingAutolinkMatch

    row = await db.get(PendingAutolinkMatch, uuid.UUID(held["id"])) if held.get("id") else None
    now = datetime.now(UTC)
    if (await _junction_for(db, entity_type, entry_id, entity_id))[0] is not None:
        if row is not None and row.resolution != "promoted":
            row.resolution, row.resolved_at = "promoted", now
            row.reviewed_at = row.reviewed_at or now
        return HELD_ALREADY_LINKED
    model = _model_for(entity_type)
    if model is None or await db.get(model, entity_id) is None:
        return HELD_ENTITY_GONE
    if row is not None:
        await promote_held(db, row, now)
        row.reviewed_at = row.reviewed_at or now
    else:
        forms = list(held.get("matched_names") or []) or [held.get("canonical_name") or ""]
        await store_autolink_matches(
            db,
            entry_id,
            [
                {
                    "entity_type": entity_type,
                    "entity_id": str(entity_id),
                    "canonical_name": held.get("canonical_name") or forms[0],
                    "surface_form": forms[0],
                    "surface_forms": forms,
                    "confidence": held.get("confidence") or "medium",
                    "source": "auto_link",
                    "paragraph_indices": list(held.get("paragraph_indices") or []),
                }
            ],
            source_confidence_weight=float(held.get("source_weight") or 1.0),
            allow_provisional=True,
        )
    await db.flush()
    return HELD_LINKED


async def _relink(db: AsyncSession, entity_type: str, entry_id: uuid.UUID, entity_id: uuid.UUID, snap: dict) -> bool:
    existing, jmodel, emodel, fk_attr = await _junction_for(db, entity_type, entry_id, entity_id)
    if jmodel is None or existing is not None:
        return False
    kwargs: dict = {"entry_id": entry_id, fk_attr: entity_id}
    for attr in ("confidence", "source", "matched_names", "paragraph_indices", "source_text", "role", "sector"):
        if attr in snap and hasattr(jmodel, attr):
            kwargs[attr] = snap[attr]
    if snap.get("extracted_at"):
        kwargs["extracted_at"] = datetime.fromisoformat(snap["extracted_at"])
    # entry_sectors keys on the slug too; older snapshots don't carry it
    if hasattr(jmodel, "sector") and not kwargs.get("sector") and emodel is not None:
        kwargs["sector"] = (await db.execute(select(emodel.slug).where(emodel.id == entity_id))).scalar_one_or_none()
        if kwargs["sector"] is None:
            return False
    db.add(jmodel(**kwargs))
    if emodel is not None and hasattr(emodel, "article_count"):
        await db.execute(sa_update(emodel).where(emodel.id == entity_id).values(article_count=emodel.article_count + 1))
    return True


async def _entity_has_a_life(db: AsyncSession, entity_type: str, entity_id: uuid.UUID, entry_id: uuid.UUID) -> bool:
    """True when deleting the entity would lose something beyond this entry:
    other articles link it, an edge cites it, a claim was recorded, or it was
    not created by this entry in the first place."""
    from app.models.entity_relationship import EntityRelationship

    model = _model_for(entity_type)
    obj = await db.get(model, entity_id) if model else None
    if obj is None:
        return True
    if getattr(obj, "created_from_entry_id", None) != entry_id:
        return True
    for jmodel, _emodel, fk_attr, etype in _link_specs():
        if etype != entity_type:
            continue
        if (
            await db.execute(
                select(jmodel.entry_id)
                .where(getattr(jmodel, fk_attr) == entity_id, jmodel.entry_id != entry_id)
                .limit(1)
            )
        ).scalar_one_or_none() is not None:
            return True
    edge = (
        await db.execute(
            select(EntityRelationship.id)
            .where(
                or_(
                    (EntityRelationship.source_type == entity_type) & (EntityRelationship.source_id == entity_id),
                    (EntityRelationship.target_type == entity_type) & (EntityRelationship.target_id == entity_id),
                )
            )
            .limit(1)
        )
    ).scalar_one_or_none()
    if edge is not None:
        return True
    try:
        from app.models.entity_field_claim import EntityFieldClaim

        claim = (
            await db.execute(
                select(EntityFieldClaim.id)
                .where(EntityFieldClaim.entity_type == entity_type, EntityFieldClaim.entity_id == entity_id)
                .limit(1)
            )
        ).scalar_one_or_none()
        if claim is not None:
            return True
    except Exception:
        logger.debug("claim check skipped", exc_info=True)
    return False


async def _settle_gone(db: AsyncSession, entity_type: str, entity_id: uuid.UUID | None, **kw) -> int:
    """Close the pending proposals of an entity this run deleted or merged away."""
    from app.services.proposal_dismissals import settle_gone_entity  # imports this module

    successor = kw.get("successor")
    if successor is not None:
        kw["successor"] = (successor[0], uuid.UUID(str(successor[1])))
    # Its own savepoint: the delete or merge already landed, and a failure here
    # must neither undo it nor poison the session for the rest of the run.
    try:
        async with db.begin_nested():
            return await settle_gone_entity(db, entity_type, entity_id, **kw)
    except Exception as exc:
        logger.warning("could not close proposals of %s %s: %s", entity_type, entity_id, exc)
        return 0


async def _delete_entity(db: AsyncSession, entity_type: str, entity_id: uuid.UUID) -> bool:
    """Hard-delete a vetoed entity: its edges, its remaining junction rows,
    the row, and its search document."""
    from app.models.entity_relationship import EntityRelationship
    from app.services.entity_indexer import delete_entity_document

    model = _model_for(entity_type)
    obj = await db.get(model, entity_id) if model else None
    if obj is None:
        return False
    await db.execute(
        sa_delete(EntityRelationship).where(
            or_(
                (EntityRelationship.source_type == entity_type) & (EntityRelationship.source_id == entity_id),
                (EntityRelationship.target_type == entity_type) & (EntityRelationship.target_id == entity_id),
            )
        )
    )
    for jmodel, _emodel, fk_attr, etype in _link_specs():
        if etype == entity_type:
            await db.execute(sa_delete(jmodel).where(getattr(jmodel, fk_attr) == entity_id))
    await db.delete(obj)
    await db.flush()
    try:
        delete_entity_document(entity_type, entity_id)
    except Exception:
        logger.debug("search document delete failed for %s %s", entity_type, entity_id, exc_info=True)
    return True


async def _recreate_entity(db: AsyncSession, entity_type: str, snap: dict):
    """Re-create a vetoed-and-deleted entity from its snapshot (restore)."""
    model = _model_for(entity_type)
    if model is None or not snap.get("name"):
        return None
    kwargs: dict = {"name": snap["name"]}
    if snap.get("id"):
        kwargs["id"] = uuid.UUID(snap["id"])
    for attr in (
        "aliases",
        "description",
        "created_via",
        "created_confidence",
        "actor_type",
        "malware_type",
        "tool_type",
        "country",
        "motivation",
        "platforms",
    ):
        if attr in snap and hasattr(model, attr) and snap[attr] is not None:
            kwargs[attr] = snap[attr]
    if snap.get("created_from_entry_id") and hasattr(model, "created_from_entry_id"):
        kwargs["created_from_entry_id"] = uuid.UUID(snap["created_from_entry_id"])
    obj = model(**kwargs)
    db.add(obj)
    await db.flush()
    return obj


async def _count_edge_keep(
    db: AsyncSession,
    edge_id: uuid.UUID,
    entry_id: uuid.UUID,
    v: Verdict | None = None,
    ai_result_id: uuid.UUID | None = None,
) -> bool:
    """A counted keep: this article states the claim. Recorded as a review;
    the edge's verdict is re-derived from all of them (edge_settlement), so
    articles from two or more feeds promote it to confirmed and one that
    demoted it earlier makes it disputed. Returns True when this keep
    promoted the edge."""
    from app.models.entity_relationship import EntityRelationship
    from app.services import edge_settlement as es

    edge = await db.get(EntityRelationship, edge_id)
    if edge is None or edge.source not in REVIEWABLE_EDGE_SOURCES:
        return False
    kept = list(edge.reviewer_kept_entry_ids or [])
    if entry_id not in kept:
        edge.reviewer_kept_entry_ids = [*kept, entry_id]
    await es.record_review(
        db,
        edge.id,
        reviewer=es.ADJUDICATOR,
        verdict=es.KEEP,
        entry_id=entry_id,
        confidence=v.confidence if v else None,
        reason=v.reason if v else None,
        counted=True,
        ai_result_id=ai_result_id,
    )
    db.add(edge)
    return await es.settle_edge(db, edge) == es.CORROBORATED


async def _demote_edge(
    db: AsyncSession,
    edge_id: uuid.UUID,
    reason: str,
    *,
    entry_id: uuid.UUID | None = None,
    reviewer: str = "adjudicator",
    confidence: str | None = None,
    ai_result_id: uuid.UUID | None = None,
) -> dict | None:
    """A counted demote: this article does not state the claim. The edge
    goes coincidental (possible, hidden from display surfaces) only when no
    other article's keep stands; otherwise it is disputed and stays in
    Review. An analyst's demote settles it either way. Returns the edge's
    state before, or None when the edge is not the reviewer's to demote."""
    from app.models.entity_relationship import EntityRelationship
    from app.services import edge_settlement as es

    edge = await db.get(EntityRelationship, edge_id)
    # Same door as the manifest: an analyst's edge, or a confirmed one, is not
    # demoted by a single article that fails to assert it — only by an analyst.
    if edge is None or edge.source not in REVIEWABLE_EDGE_SOURCES:
        return None
    if reviewer != es.ANALYST and edge.adjudication_verdict == es.CORROBORATED:
        return None
    before = {"confidence": edge.confidence, "adjudication_verdict": edge.adjudication_verdict}
    await es.record_review(
        db,
        edge.id,
        reviewer=reviewer,
        verdict=es.DEMOTE,
        entry_id=entry_id,
        confidence=confidence,
        reason=reason,
        counted=True,
        ai_result_id=ai_result_id,
    )
    await es.settle_edge(db, edge)
    if reason and not edge.description:
        edge.description = reason
    db.add(edge)
    before["verdict_after"] = edge.adjudication_verdict
    return before


async def _reverb_edge(
    db: AsyncSession,
    edge_id: uuid.UUID,
    verb: str,
    flip: bool,
    entry_id: uuid.UUID,
    reason: str,
    *,
    reviewer: str = "adjudicator",
    ai_result_id: uuid.UUID | None = None,
) -> dict | None:
    """The corrected claim this article states instead (the old one was just
    demoted for it): the same pair by ``verb``, the other way round when
    ``flip``. An existing edge gains this article as evidence and its keep;
    otherwise a new machine edge is drawn, open for review like any other.
    Returns ``{"edge_id", "created"}``, or None when an analyst rejected the
    corrected claim."""
    from app.intelligence.relationship_matrix import orient_relationship
    from app.models.entity_relationship import EntityRelationship
    from app.services import edge_settlement as es

    old = await db.get(EntityRelationship, edge_id)
    if old is None or not verb:
        return None
    src = (old.source_type, old.source_id)
    tgt = (old.target_type, old.target_id)
    if flip:
        src, tgt = tgt, src
    oriented = orient_relationship(src[0], verb, tgt[0])
    if oriented is None:
        return None
    if oriented[0] != src[0]:
        src, tgt = tgt, src
    fixed = (
        await db.execute(
            select(EntityRelationship).where(
                EntityRelationship.source_type == src[0],
                EntityRelationship.source_id == src[1],
                EntityRelationship.target_type == tgt[0],
                EntityRelationship.target_id == tgt[1],
                EntityRelationship.relationship_type == verb,
            )
        )
    ).scalar_one_or_none()
    created = fixed is None
    if fixed is not None and fixed.source == "analyst_rejected":
        return None
    if fixed is None:
        fixed = EntityRelationship(
            source_type=src[0],
            source_id=src[1],
            target_type=tgt[0],
            target_id=tgt[1],
            relationship_type=verb,
            confidence="possible",
            source="auto_extracted",
            description=reason or None,
            evidence_entry_ids=[entry_id],
        )
        db.add(fixed)
        await db.flush()
    elif entry_id not in (fixed.evidence_entry_ids or []):
        fixed.evidence_entry_ids = [*(fixed.evidence_entry_ids or []), entry_id]
    if fixed.source in REVIEWABLE_EDGE_SOURCES:
        await es.record_review(
            db,
            fixed.id,
            reviewer=reviewer,
            verdict=es.KEEP,
            entry_id=entry_id,
            reason=reason,
            counted=True,
            ai_result_id=ai_result_id,
        )
        await es.settle_edge(db, fixed)
    db.add(fixed)
    await es.invalidate_edge(fixed)
    return {"edge_id": str(fixed.id), "created": created}


async def _unreverb_edge(db: AsyncSession, fixed: dict, entry_id: uuid.UUID) -> None:
    """Take back what ``_reverb_edge`` did for this article."""
    from app.models.entity_relationship import EntityRelationship, RelationshipReview
    from app.services import edge_settlement as es

    edge = await db.get(EntityRelationship, uuid.UUID(fixed["edge_id"])) if fixed.get("edge_id") else None
    if edge is None:
        return
    rest = [e for e in (edge.evidence_entry_ids or []) if e != entry_id]
    if fixed.get("created") and not rest:
        await es.invalidate_edge(edge)
        await db.delete(edge)
        return
    edge.evidence_entry_ids = rest
    await db.execute(
        sa_delete(RelationshipReview).where(
            RelationshipReview.relationship_id == edge.id, RelationshipReview.entry_id == entry_id
        )
    )
    await es.settle_edge(db, edge)
    db.add(edge)


async def _drop_ioc(db: AsyncSession, entry, kind: str, value: str, observable_id: uuid.UUID | None) -> dict | None:
    """A candidate → remove it from the entry's candidate list; a captured
    value → remove this entry's sighting and recount the ledger row. A row a
    model captured that is left with no sighting is tombstoned: exact-match
    sighting would otherwise attach it to the next article that prints it."""
    from app.intelligence.observables import recount_observable
    from app.models.observable import STATUS_EXPIRED, VIA_ADJUDICATOR, VIA_AI, VIA_TTP, EntryObservable, Observable
    from app.services.entity_indexer import delete_entity_document

    before = list(entry.observable_candidates or [])
    dropped = [c for c in before if isinstance(c, dict) and c.get("kind") == kind and c.get("value") == value]
    remaining = [c for c in before if not (isinstance(c, dict) and c.get("kind") == kind and c.get("value") == value)]
    snap: dict = {}
    if dropped:
        entry.observable_candidates = remaining
        db.add(entry)
        snap["candidate"] = dropped[0]
    if observable_id is not None:
        sighting = (
            await db.execute(
                select(EntryObservable).where(
                    EntryObservable.entry_id == entry.id, EntryObservable.observable_id == observable_id
                )
            )
        ).scalar_one_or_none()
        if sighting is not None:
            snap["sighting"] = {
                "observable_id": str(observable_id),
                "confidence": sighting.confidence,
                "source": sighting.source,
                "surface_form": sighting.surface_form,
                "was_defanged": sighting.was_defanged,
                "paragraph_indices": list(sighting.paragraph_indices or []),
            }
            await db.delete(sighting)
            await db.flush()
            await recount_observable(db, observable_id)
            obs = await db.get(Observable, observable_id)
            if obs is not None:
                await db.refresh(obs, ["sighting_count"])
            if (
                obs is not None
                and not obs.is_denied
                and not obs.sighting_count
                and obs.created_via in (VIA_AI, VIA_TTP, VIA_ADJUDICATOR)
            ):
                snap["tombstoned"] = {"status": obs.status}
                obs.is_denied = True
                obs.status = STATUS_EXPIRED
                db.add(obs)
                delete_entity_document(OBSERVABLE, observable_id)
    return snap or None


async def _capture_candidate(db: AsyncSession, entry, cand: dict) -> dict | None:
    """Turn a candidate into a ledger row sighted in this article (the
    adjudicator's capture door) and take it off the candidate list. Returns
    what a restore needs, or None when the value is invalid or on the
    never-capture list. The caller queues the capture automations, once per
    article (``_queue_capture_automations``)."""
    from app.intelligence.observables import (
        SCRIPT_KIND,
        get_or_create_observable,
        record_sighting,
        validate_kind_value,
    )
    from app.models.observable import VIA_ADJUDICATOR

    kind, value = str(cand.get("kind") or ""), str(cand.get("value") or "")
    canonical = validate_kind_value(kind, value) if kind and value else None
    if canonical is None:
        return None
    script = kind == SCRIPT_KIND
    obs = await get_or_create_observable(
        db,
        kind,
        canonical,
        via=VIA_ADJUDICATOR,
        entry_id=entry.id,
        role=cand.get("role"),
        evidence=cand.get("evidence"),
        label=cand.get("label") if script else None,
        content=cand.get("code") if script else None,
        language=cand.get("language") if script else None,
        was_defanged=bool(cand.get("was_defanged")),
    )
    if obs is None:
        return None
    sighted = await record_sighting(
        db,
        entry.id,
        obs,
        source="adjudicator",
        confidence=cand.get("confidence"),
        surface_form=cand.get("surface_form") or value,
        was_defanged=bool(cand.get("was_defanged")),
    )
    entry.observable_candidates = [
        c
        for c in entry.observable_candidates or []
        if not (isinstance(c, dict) and c.get("kind") == kind and c.get("value") == value)
    ]
    db.add(entry)
    await db.flush()
    try:
        from app.services.entity_indexer import index_single_entity

        await index_single_entity("observable", obs)
    except Exception:
        logger.debug("search indexing failed for observable %s", obs.id, exc_info=True)
    created = obs.created_via == VIA_ADJUDICATOR and obs.created_from_entry_id == entry.id
    return {"observable_id": str(obs.id), "created": created, "sighted": sighted}


def _queue_capture_automations(entry_id: uuid.UUID) -> None:
    """Run the on_observable_captured rules for an article the stage captured
    into. The countdown lets the capturing transaction commit first."""
    from app.workers.automation_tasks import dispatch_observable_capture_automations

    dispatch_observable_capture_automations(entry_id, countdown=30)


def _json_safe(resp) -> dict | str:
    """A merge-engine response as plain JSON (UUIDs as strings), fit for a
    JSONB audit column."""
    dump = getattr(resp, "model_dump", None)
    return dump(mode="json") if dump else str(resp)


async def _merge_entity(
    db: AsyncSession, entity_type: str, entity_id: uuid.UUID, target: dict, reason: str
) -> dict | None:
    """Merge a minted duplicate into the catalog entity the reviewer chose,
    through the merge engine's own primitives so tombstones and undo apply."""
    from app.api.entity_merge import (
        MergeRequest,
        ReclassifyRequest,
        perform_actor_merge,
        perform_malware_merge,
        perform_reclassify,
        perform_same_type_merge,
    )

    target_type = target["entity_type"]
    target_id = uuid.UUID(str(target["entity_id"]))
    if target_type != entity_type:
        resp = await perform_reclassify(
            db,
            ReclassifyRequest(
                source_type=entity_type,
                source_id=entity_id,
                target_type=target_type,
                target_id=target_id,
                mode="apply",
                reasoning=reason or None,
            ),
        )
        return {"via": "reclassify", "response": _json_safe(resp)}
    if entity_type == THREAT_ACTOR:
        resp = await perform_actor_merge(db, target_id, MergeRequest(source_id=entity_id, reasoning=reason or None))
    elif entity_type == MALWARE:
        resp = await perform_malware_merge(db, target_id, MergeRequest(source_id=entity_id, reasoning=reason or None))
    else:
        resp = await perform_same_type_merge(
            db, entity_type, target_id, entity_id, mode="apply", reasoning=reason or None
        )
    return {"via": "merge", "response": _json_safe(resp)}


async def _reclassify_agreement(
    db: AsyncSession, entity_type: str, entity_id: uuid.UUID, target_type: str, exclude_entry_id: uuid.UUID
) -> int:
    """How many other articles already have a pending proposal to move this
    entity to ``target_type`` — one vote per article, across both logs."""
    from app.models.entity_link_validation_log import EntityLinkValidationLog
    from app.models.entity_maintenance import EntityMaintenanceLog

    link_entries = (
        await db.execute(
            select(EntityLinkValidationLog.entry_id)
            .where(
                EntityLinkValidationLog.action == "needs_reclassification",
                EntityLinkValidationLog.entity_type == entity_type,
                EntityLinkValidationLog.entity_id == entity_id,
                EntityLinkValidationLog.suggested_entity_type == target_type,
                EntityLinkValidationLog.entry_id != exclude_entry_id,
            )
            .distinct()
        )
    ).scalars()
    maint_entries = (
        await db.execute(
            select(EntityMaintenanceLog.before["entry_id"].astext)
            .where(
                EntityMaintenanceLog.action == ACTION_RECLASSIFY,
                EntityMaintenanceLog.applied.is_(False),
                EntityMaintenanceLog.entity_type == entity_type,
                EntityMaintenanceLog.entity_id == entity_id,
                EntityMaintenanceLog.after["suggested_type"].astext == target_type,
            )
            .distinct()
        )
    ).scalars()
    votes = {str(e) for e in link_entries if e} | {e for e in maint_entries if e}
    votes.discard(str(exclude_entry_id))
    return len(votes)


async def _reclassify_flips_back(db: AsyncSession, entity_type: str, entity_id: uuid.UUID, target_type: str) -> bool:
    """True when the name was deliberately folded OUT of ``target_type`` before
    (a reclassify tombstone exists for it there). Proposing to move it back
    is the start of a type ping-pong, so the verdict is dropped unfiled."""
    from app.intelligence.entity_dedup import find_reclassify_tombstone

    model = _model_for(entity_type)
    obj = await db.get(model, entity_id) if model else None
    if obj is None:
        return False
    aliases = list(getattr(obj, "aliases", None) or [])
    return await find_reclassify_tombstone(db, target_type, obj.name, aliases) is not None


async def _proposal_pending(
    db: AsyncSession, action: str, entity_type: str, entity_id: uuid.UUID | None, entry_id: uuid.UUID
) -> bool:
    """True when this entry already has an unapplied proposal of this kind about
    this subject. Without this check, re-reviewing an entry (a resweep, a
    re-analysis) files every edge demote twice, and the second copy only
    doubles the queue."""
    from app.models.entity_maintenance import EntityMaintenanceLog

    if entity_id is None:
        return False
    found = await db.scalar(
        select(EntityMaintenanceLog.id)
        .where(
            EntityMaintenanceLog.action == action,
            EntityMaintenanceLog.applied.is_(False),
            EntityMaintenanceLog.entity_type == entity_type,
            EntityMaintenanceLog.entity_id == entity_id,
            EntityMaintenanceLog.before["entry_id"].astext == str(entry_id),
        )
        .limit(1)
    )
    return found is not None


async def _bad_alias_proposal(db: AsyncSession, item: ReviewItem, form: str, reason: str) -> tuple[dict, dict] | None:
    """The (before, after) of an alias proposal for a remove that blamed one
    alias, or None when the alias is not on the entity (any more) or already
    proposed. Always a proposal: one alias drives every article the entity
    matches, so a person applies it from the Review queue."""
    from app.models.entity_maintenance import EntityMaintenanceLog

    model = _model_for(item.entity_type or "")
    entity = await db.get(model, item.entity_id) if model else None
    aliases = list(getattr(entity, "aliases", None) or [])
    alias = next((a for a in aliases if a.lower() == form.lower()), None)
    if alias is None:
        return None
    pending = (
        await db.execute(
            select(EntityMaintenanceLog.id).where(
                EntityMaintenanceLog.action == ACTION_ALIAS,
                EntityMaintenanceLog.applied.is_(False),
                EntityMaintenanceLog.entity_type == item.entity_type,
                EntityMaintenanceLog.entity_id == item.entity_id,
                EntityMaintenanceLog.after["bad_alias"].astext == alias,
            )
        )
    ).first()
    if pending is not None:
        return None
    before = {"entity": {"id": str(entity.id), "name": entity.name, "aliases": aliases}}
    return before, {"kind": "adjudicator", "bad_alias": alias, "reason": reason}


# --------------------------------------------------------------------------- second look

# A review in apply mode can leave verdicts pending: the breaker held the run,
# or a verdict sat under the confidence floor. Nothing else would ever decide
# them, so the article gets a second, independent review (the prompt never
# shows the stage its own earlier verdicts). The second look settles every
# pending verdict: one it repeats at the floor is applied, one it does not is
# closed, and it files nothing new that would need a third look.
_LOOK_MAINT_ACTIONS = (
    ACTION_UNLINK,
    ACTION_VETO,
    ACTION_MERGE,
    ACTION_HELD_LINK,
    ACTION_EDGE_DEMOTE,
    ACTION_IOC_DROP,
    ACTION_IOC_CAPTURE,
    ACTION_RECLASSIFY,
    ACTION_ALIAS,
)
LINK_LOG = "link_validator"
MAINT_LOG = "entity_maintenance"
LookKey = tuple[str, str, Any]


def _look_key(v: Verdict) -> LookKey | None:
    """The key an earlier pending row of this verdict files under (``_row_look_key``)."""
    item = v.item
    if item.kind == "link" and v.verdict == "reclassify" and item.entity_id:
        return ACTION_RECLASSIFY, item.entity_type or "", item.entity_id
    if item.kind == "ioc" and v.verdict == "capture" and item.staged:
        return ACTION_IOC_CAPTURE, item.ioc_kind or "", (item.ioc_value or "").lower()
    return _verdict_key(v)


def _row_look_key(source: str, row) -> LookKey | None:
    if source == LINK_LOG:
        return (ACTION_UNLINK if row.action == "shadow_remove" else ACTION_RECLASSIFY), row.entity_type, row.entity_id
    if row.action == ACTION_IOC_CAPTURE:
        after = row.after or {}
        return ACTION_IOC_CAPTURE, after.get("kind") or "", str(after.get("value") or "").lower()
    if row.entity_id is None:
        return None
    return row.action, row.entity_type, row.entity_id


async def earlier_proposals(db: AsyncSession, entry_id: uuid.UUID) -> dict[LookKey, list[tuple[str, Any]]]:
    """The verdicts earlier reviews of this article left pending, by look key.
    Only the stage's own rows: the duplicate review's merges and aliases are
    about the catalog, not this article, and settle in that job."""
    from app.models.ai_result import AIResult
    from app.models.ai_task import AITask
    from app.models.entity_link_validation_log import EntityLinkValidationLog
    from app.models.entity_maintenance import EntityMaintenanceLog

    adjudicator_results = select(AIResult.id).where(
        AIResult.task_id == select(AITask.id).where(AITask.name == TASK_NAME).scalar_subquery()
    )
    link_rows = (
        await db.execute(
            select(EntityLinkValidationLog).where(
                EntityLinkValidationLog.entry_id == entry_id,
                EntityLinkValidationLog.action.in_(["shadow_remove", "needs_reclassification"]),
                EntityLinkValidationLog.ai_result_id.in_(adjudicator_results),
            )
        )
    ).scalars()
    maint_rows = (
        await db.execute(
            select(EntityMaintenanceLog).where(
                EntityMaintenanceLog.applied.is_(False),
                EntityMaintenanceLog.before["entry_id"].astext == str(entry_id),
                EntityMaintenanceLog.action.in_(_LOOK_MAINT_ACTIONS),
                or_(
                    EntityMaintenanceLog.action != ACTION_ALIAS,
                    EntityMaintenanceLog.after["kind"].astext == "adjudicator",
                ),
            )
        )
    ).scalars()
    out: dict[LookKey, list[tuple[str, Any]]] = {}
    for source, rows in ((LINK_LOG, link_rows), (MAINT_LOG, maint_rows)):
        for row in rows:
            key = _row_look_key(source, row)
            if key is not None:
                out.setdefault(key, []).append((source, row))
    return out


def _pending_row(db: AsyncSession, row) -> bool:
    """False once something earlier in this run applied or closed the row (an
    applied veto or merge settles every proposal about its entity)."""
    from sqlalchemy import inspect as sa_inspect

    if row in db.deleted or sa_inspect(row).was_deleted:
        return False
    return not getattr(row, "applied", False)


async def _apply_earlier(db: AsyncSession, rows: list[tuple[str, Any]]) -> bool:
    """Apply the first of a key's pending rows through the Review queue's own
    appliers and close the rest. A row that will not apply is closed too: a
    second look leaves nothing pending. True when the change ran."""
    from app.services.proposal_apply import apply_link_removal_row, settle_adjudication_outcome, trim_alias_row

    rows = [(s, r) for s, r in rows if _pending_row(db, r)]
    if not rows:
        return False
    (source, row), rest = rows[0], rows[1:]
    applied = False
    try:
        async with db.begin_nested():
            if source == LINK_LOG:
                applied = not await apply_link_removal_row(db, row)
            elif row.action == ACTION_ALIAS:
                applied = not (await trim_alias_row(db, row))["skipped"]
            else:
                # The reviewer repeating itself, not an analyst deciding.
                outcome = await apply_adjudication_row(db, row, reviewer="adjudicator")
                status = await settle_adjudication_outcome(db, row, outcome)
                applied = status == "applied"
                if status == "skipped":
                    rest = [(source, row), *rest]
    except Exception as exc:
        logger.warning("second look could not apply %s %s: %s", source, row.id, exc)
        rest = [(source, row), *rest]
    await _close_rows(db, rest)
    return applied


async def _close_rows(db: AsyncSession, rows: list[tuple[str, Any]]) -> int:
    """Delete pending rows a second look did not confirm. Not a dismissal: a
    later review with new evidence may file the verdict again."""
    n = 0
    for _source, row in rows:
        if _pending_row(db, row):
            await db.delete(row)
            n += 1
    await db.flush()
    return n


def _suggested_type(row) -> str | None:
    """The target type of a pending reclassify row, in either log."""
    return getattr(row, "suggested_entity_type", None) or (getattr(row, "after", None) or {}).get("suggested_type")


async def _confirm_alias(
    db: AsyncSession, earlier: dict[LookKey, list[tuple[str, Any]]], item: ReviewItem, form: str, do_apply: bool
) -> int:
    """A second look's remove that blames the alias an earlier review proposed
    trimming confirms the trim (applied at the floor). Returns 1 when it did."""
    key = (ACTION_ALIAS, item.entity_type or "", item.entity_id)
    rows = earlier.get(key) or []
    same = [x for x in rows if str((x[1].after or {}).get("bad_alias") or "").lower() == form.lower()]
    if not same:
        return 0
    rest = [x for x in rows if x not in same]
    if rest:
        earlier[key] = rest
    else:
        earlier.pop(key)
    if do_apply:
        await _apply_earlier(db, same)
    else:
        await _close_rows(db, same)
    return 1


async def owe_second_look(db: AsyncSession, request_row, entry) -> bool:
    """After a review in apply mode: when it left verdicts pending, owe the
    article a full review (``recheck`` with no ``since``), and let that review
    see again the held matches and candidates its pending verdicts are about,
    which the first look marked judged. Returns True when one is owed."""
    from app.models.pending_autolink import PendingAutolinkMatch

    earlier = await earlier_proposals(db, entry.id)
    if not earlier:
        return False
    held = [(k[1], k[2]) for k in earlier if k[0] == ACTION_HELD_LINK]
    for etype, eid in held:
        await db.execute(
            sa_update(PendingAutolinkMatch)
            .where(
                PendingAutolinkMatch.entry_id == entry.id,
                PendingAutolinkMatch.entity_type == etype,
                PendingAutolinkMatch.entity_id == eid,
                PendingAutolinkMatch.resolution == "rejected",
            )
            .values(reviewed_at=None)
        )
    captures = {(k[1], k[2]) for k in earlier if k[0] == ACTION_IOC_CAPTURE}
    if captures and entry.observable_candidates:
        entry.observable_candidates = [
            {**c, "reviewed": False}
            if isinstance(c, dict) and (c.get("kind") or "", str(c.get("value") or "").lower()) in captures
            else c
            for c in entry.observable_candidates
        ]
        db.add(entry)
    request_row.adjudication_status = RECHECK
    request_row.adjudication_recheck_since = None
    db.add(request_row)
    return True


async def _record_edge_review(
    db: AsyncSession, item: ReviewItem, entry_id: uuid.UUID, v: Verdict, ai_result_id: uuid.UUID | None
) -> None:
    """An edge verdict that settles nothing: shadow mode, below the floor,
    or the model never answered."""
    from app.services import edge_settlement as es

    verdict = v.verdict if v.explicit else es.UNANSWERED
    await es.record_review(
        db,
        item.edge_id,  # type: ignore[arg-type]
        reviewer=es.ADJUDICATOR,
        verdict=verdict,
        entry_id=entry_id,
        confidence=v.confidence if v.explicit else None,
        reason=v.reason or None,
        suggested_verb=v.suggested_verb,
        flipped=v.flip,
        ai_result_id=ai_result_id,
    )


async def apply_verdicts(
    db: AsyncSession,
    entry,
    verdicts: list[Verdict],
    parsed: dict | None,
    cfg: dict,
    *,
    recheck: bool = False,
) -> dict:
    """Act on the verdicts. Shadow writes proposals only; apply (gated on the
    confidence floor and the breakers) acts through the same code the
    existing tools use and writes the same audit rows, which double as the
    undo record. In apply mode a full review of an article that still holds
    pending verdicts is a second look (see ``earlier_proposals``). Returns the
    run detail stored on the pipeline run."""
    from app.intelligence.link_validation_apply import (
        ENTITY_TYPES,
        LinkRow,
        apply_removal,
        log_reclassification,
        log_shadow_removal,
    )
    from app.models.entity_maintenance import EntityMaintenanceLog
    from app.services.proposal_dismissals import clear_reclassify_proposals, dismissed_verdicts, reclassify_dismissed

    mode = cfg["mode"]
    # Verdicts an analyst dismissed for this article stay dismissed: neither
    # filed again nor applied.
    dismissed = await dismissed_verdicts(db, entry.id)
    dismissed_n = 0
    ai_result_id = await _adjudication_result_id(db, entry.id)
    counts: dict[str, int] = {}
    overridden = 0
    # Reclassify verdicts that would move a name back into a type an analyst
    # (or an earlier apply) folded it out of — dropped, never filed.
    flip_guarded = 0
    # Changes that actually ran, vs edges a keep promoted. Promotions are not
    # changes the analyst can undo from the queue, so they are counted apart:
    # folding them into `applied` would make `shadowed` under-report.
    applied_n = 0
    captured_n = 0
    promoted_n = 0
    # Second look: earlier verdicts it repeated (applied or not), earlier
    # verdicts it closed, and its own new verdicts it did not file.
    confirmed_n = 0
    closed_n = 0
    dropped_n = 0
    earlier = await earlier_proposals(db, entry.id) if mode == "apply" and not recheck else {}

    # Positive-evidence override: the reviewer may not remove a link to an
    # entity the same analysis extracted by name.
    for v in verdicts:
        if v.item.kind == "link" and v.verdict == "remove":
            pool = _payload_name_pool(parsed, v.item.entity_type)
            names = {v.item.name.strip().lower(), *(m.strip().lower() for m in v.item.matched_names)}
            names.discard("")
            if names & pool:
                v.verdict = "keep"
                overridden += 1

    # Candidates stay out of the breaker: dropping one takes nothing from the
    # ledger, and every candidate needs a verdict, so a how-to article's junk
    # commands would otherwise read as a run gone wrong.
    judged = [v for v in verdicts if v.item.kind != "assessment" and not (v.item.kind == "ioc" and v.item.staged)]
    destructive = [v for v in judged if v.verdict in DESTRUCTIVE]
    # Everything that files a row an analyst still has to decide. `reclassify`
    # is advisory in both modes, so it never counts as applied — but it is a
    # pending proposal, and leaving it out would make `shadowed` read 0 on a run
    # that filed nothing but advisories. The breaker still counts only `destructive`.
    changes = [v for v in verdicts if v.verdict in DESTRUCTIVE | {"merge", "reclassify", "link", "capture"}]
    items_n = len([v for v in verdicts if v.item.kind != "assessment"])
    ratio = (len(destructive) / len(judged)) if judged else 0.0
    # A small run is not a pattern: on a one-item recheck a single remove is
    # already 100%, and the breaker would hold every such fix in Review.
    breaker = len(judged) >= cfg["breaker_min_items"] and ratio > cfg["breaker_pct"]
    # The rolling breaker pauses dispatch for an hour, and it exists to stop
    # damage — which a shadow run does none of. Sampling shadow runs would
    # throttle the very soak that is meant to collect verdicts at full rate
    # (a destructive ratio over the threshold is ordinary there: the validator
    # it replaces filed 1,036 shadow removals in a week). The per-entry
    # breaker above still downgrades a lopsided run in any mode.
    rolling = await _rolling_breaker(ratio, cfg["breaker_pct"]) if mode == "apply" else False
    run_mode = "shadow" if (mode != "apply" or breaker or rolling) else "apply"
    floor = _CONF_RANK[cfg["min_conf"]]
    # An edge verdict settles a claim the whole graph shows (a demote hides
    # it), so it counts only when the reviewer was sure, whatever the floor.
    edge_floor = max(floor, _CONF_RANK["high"])
    # Agreement is the second look's bar, so its repeats are exempt from the
    # per-article breaker; the breaker still judges its new verdicts alone.
    # While the rolling breaker is up nothing applies, so nothing is settled.
    second_look = bool(earlier) and not rolling
    if second_look:
        new_destructive = [v for v in destructive if _look_key(v) not in earlier]
        new_ratio = (len(new_destructive) / len(judged)) if judged else 0.0
        breaker = len(judged) >= cfg["breaker_min_items"] and new_ratio > cfg["breaker_pct"]
        run_mode = "apply"

    def _log(
        action: str,
        item: ReviewItem,
        before: dict | None,
        after: dict,
        *,
        applied: bool,
        entity_type: str | None = None,
        entity_id: uuid.UUID | None = None,
    ) -> EntityMaintenanceLog:
        row = EntityMaintenanceLog(
            entity_type=entity_type or item.entity_type or LOG_TYPE_ENTRY,
            entity_id=entity_id if entity_id is not None else item.entity_id,
            action=action,
            mode="apply" if applied else "shadow",
            before={"entry_id": str(entry.id), **(before or {})},
            after=after,
            reasoning=after.get("reason"),
            ai_result_id=ai_result_id,
            applied=applied,
        )
        db.add(row)
        return row

    for v in verdicts:
        item = v.item
        counts[v.verdict] = counts.get(v.verdict, 0) + 1
        if v.verdict == "keep":
            # Corroboration, and the only verdict that raises trust rather than
            # lowering it — so it is held to the same bar as the destructive
            # ones, and it must be something the reviewer actually said. The
            # prompt returns changes only, which makes nearly every other keep
            # an omission; counting those would promote an edge to `confirmed`
            # on three reviews that never weighed in. Edges are the one section
            # the prompt still demands an answer for.
            if item.kind == "edge" and item.edge_id is not None:
                if run_mode == "apply" and v.explicit and _CONF_RANK[v.confidence] >= edge_floor:
                    if await _count_edge_keep(db, item.edge_id, entry.id, v, ai_result_id):
                        promoted_n += 1
                else:
                    # Asked, and either silent or not sure enough: a fact the
                    # edge sweep acts on, never a vote.
                    await _record_edge_review(db, item, entry.id, v, ai_result_id)
            continue
        if item.kind == "assessment" and v.verdict == "ok":
            continue
        if dismissed and _verdict_key(v) in dismissed:
            dismissed_n += 1
            continue
        reason = v.reason
        do_apply = run_mode == "apply" and _CONF_RANK[v.confidence] >= (edge_floor if item.kind == "edge" else floor)
        # Never touched: a link an analyst restored recently is only ever
        # flagged again, whatever the mode and confidence.
        if item.kind == "link" and item.previously_restored:
            do_apply = False
        if second_look:
            if v.bad_alias and item.entity_id:
                confirmed_n += await _confirm_alias(db, earlier, item, v.bad_alias, do_apply)
            key = _look_key(v)
            if v.verdict != "reclassify" and key in earlier:
                rows = earlier.pop(key)
                confirmed_n += 1
                if do_apply:
                    if await _apply_earlier(db, rows):
                        applied_n += 1
                else:
                    closed_n += await _close_rows(db, rows)
                continue
            # A verdict the first look did not make: it applies on its own
            # merits, but is never filed.
            if v.verdict != "reclassify" and item.kind != "assessment" and (breaker or not do_apply):
                dropped_n += 1
                continue
        after_base = {"reason": reason, "confidence": v.confidence}

        if item.kind == "link":
            link_row = LinkRow(
                entity_key=item.item_id.removeprefix("link:"),
                entity_type=item.entity_type or "",
                entity_id=item.entity_id,  # type: ignore[arg-type]
                name=item.name,
                matched_names=item.matched_names,
                confidence=item.confidence,
                source=item.source,
                paragraph_indices=item.paragraph_indices,
                extracted_at=item.extracted_at,
                previously_restored=item.previously_restored,
            )
            if v.verdict == "remove":
                if item.entity_type in ENTITY_TYPES:
                    if do_apply:
                        if await apply_removal(db, entry.id, link_row, reason, ai_result_id, v.confidence):
                            applied_n += 1
                    else:
                        await log_shadow_removal(db, entry.id, link_row, reason, ai_result_id, v.confidence)
                else:
                    snap = _junction_snapshot_from_item(item)
                    if do_apply:
                        real = await _unlink(db, item.entity_type or "", entry.id, item.entity_id)  # type: ignore[arg-type]
                        if real is not None:
                            applied_n += 1
                            snap = real
                    if do_apply or not await _proposal_pending(
                        db, ACTION_UNLINK, item.entity_type or "", item.entity_id, entry.id
                    ):
                        _log(ACTION_UNLINK, item, {"junction": snap}, after_base, applied=do_apply)
                if v.bad_alias and not second_look:
                    alias_row = await _bad_alias_proposal(db, item, v.bad_alias, reason)
                    if alias_row is not None:
                        _log(ACTION_ALIAS, item, alias_row[0], alias_row[1], applied=False)
            elif v.verdict == "reclassify" and v.suggested_type:
                etype, eid, target = item.entity_type or "", item.entity_id, v.suggested_type
                if await _reclassify_flips_back(db, etype, eid, target):  # type: ignore[arg-type]
                    flip_guarded += 1
                    continue
                if await reclassify_dismissed(db, etype, eid):  # type: ignore[arg-type]
                    continue
                # A type change is catalog-wide, so one article's say-so is
                # not enough: it is applied once `reclassify_consensus`
                # distinct articles agree on the target (this one included),
                # at or above the confidence floor. Until then it is filed
                # as a proposal, which is also the vote the next article
                # counts. Applying converts the entity; the link follows it.
                agreement = 1 + await _reclassify_agreement(db, etype, eid, target, entry.id)  # type: ignore[arg-type]
                look_rows = earlier.pop((ACTION_RECLASSIFY, etype, eid), []) if second_look else []
                if any(_suggested_type(row) == target for _s, row in look_rows):
                    # The first look's vote: two reviews of this article agree.
                    agreement += 1
                    confirmed_n += 1
                converted = False
                if do_apply and agreement >= cfg["reclassify_consensus"]:
                    try:
                        async with db.begin_nested():
                            outcome = await _reclassify_entity(db, etype, eid, target, reason)  # type: ignore[arg-type]
                        converted = bool(outcome.get("applied"))
                    except Exception as exc:
                        logger.warning("adjudication reclassify failed for %s: %s", item.item_id, exc)
                        outcome = {"applied": False, "error": str(exc)[:300]}
                    if converted:
                        applied_n += 1
                        await clear_reclassify_proposals(db, etype, eid)  # type: ignore[arg-type]
                        _log(
                            ACTION_RECLASSIFY,
                            item,
                            {"entity": {"name": item.name}},
                            {
                                **after_base,
                                "suggested_type": target,
                                "agreement": agreement,
                                "outcome": {k: val for k, val in outcome.items() if k != "applied"},
                            },
                            applied=True,
                        )
                if second_look and not converted:
                    closed_n += await _close_rows(db, look_rows)
                    if not look_rows:
                        dropped_n += 1
                elif not converted:
                    if etype in ENTITY_TYPES:
                        await log_reclassification(db, entry.id, link_row, reason, target, ai_result_id, v.confidence)
                    else:
                        _log(
                            ACTION_RECLASSIFY,
                            item,
                            {"entity": {"name": item.name}},
                            {**after_base, "suggested_type": target, "agreement": agreement},
                            applied=False,
                        )
            elif v.verdict == "veto":
                snapshot = await _entity_snapshot(db, item.entity_type or "", item.entity_id)  # type: ignore[arg-type]
                junction_snap = _junction_snapshot_from_item(item)
                if do_apply:
                    real = await _unlink(db, item.entity_type or "", entry.id, item.entity_id)  # type: ignore[arg-type]
                    if real is not None:
                        junction_snap = real
                    deleted = False
                    if not await _entity_has_a_life(db, item.entity_type or "", item.entity_id, entry.id):  # type: ignore[arg-type]
                        deleted = await _delete_entity(db, item.entity_type or "", item.entity_id)  # type: ignore[arg-type]
                    if real is not None or deleted:
                        applied_n += 1
                    _log(
                        ACTION_VETO if deleted else ACTION_UNLINK,
                        item,
                        {"entity": snapshot, "junction": junction_snap},
                        {**after_base, "deleted": deleted},
                        applied=True,
                    )
                    if deleted:
                        await _settle_gone(db, item.entity_type or "", item.entity_id, gone=True)  # type: ignore[arg-type]
                else:
                    _log(ACTION_VETO, item, {"entity": snapshot, "junction": junction_snap}, after_base, applied=False)
            elif v.verdict == "merge" and v.merge_target:
                after = {
                    **after_base,
                    "merge_into": v.merge_target["name"],
                    "target_type": v.merge_target["entity_type"],
                    "target_id": v.merge_target["entity_id"],
                }
                snapshot = {"name": item.name}
                if do_apply:
                    # A failed merge must not poison the session for the rest
                    # of the run: the savepoint rolls back just this merge.
                    try:
                        async with db.begin_nested():
                            outcome = await _merge_entity(
                                db, item.entity_type or "", item.entity_id, v.merge_target, reason
                            )  # type: ignore[arg-type]
                        applied_n += 1
                        _log(ACTION_MERGE, item, {"entity": snapshot}, {**after, "outcome": outcome}, applied=True)
                    except Exception as exc:
                        logger.warning("adjudication merge failed for %s: %s", item.item_id, exc)
                        _log(
                            ACTION_MERGE, item, {"entity": snapshot}, {**after, "error": str(exc)[:300]}, applied=False
                        )
                    else:
                        await _settle_gone(
                            db,
                            item.entity_type or "",
                            item.entity_id,  # type: ignore[arg-type]
                            successor=(v.merge_target["entity_type"], v.merge_target["entity_id"]),
                        )
                else:
                    _log(ACTION_MERGE, item, {"entity": snapshot}, after, applied=False)
        elif item.kind == "held" and v.verdict == "link":
            from app.models.pending_autolink import PendingAutolinkMatch

            held_row = await db.get(PendingAutolinkMatch, item.held_id) if item.held_id else None
            before = {"entity": {"name": item.name}, "held": _held_snapshot(item, held_row)}
            if do_apply:
                linked = await _link_held(
                    db,
                    entry.id,
                    item.entity_type or "",
                    item.entity_id,  # type: ignore[arg-type]
                    before["held"],
                )
                if linked == HELD_LINKED:
                    applied_n += 1
                    _log(ACTION_HELD_LINK, item, before, {**after_base, "created_link": True}, applied=True)
            elif not await _proposal_pending(db, ACTION_HELD_LINK, item.entity_type or "", item.entity_id, entry.id):
                _log(ACTION_HELD_LINK, item, before, after_base, applied=False)
        elif item.kind == "edge" and v.verdict in ("demote", "reverb"):
            if v.verdict == "reverb":
                after_base = {**after_base, "reverb": {"verb": v.suggested_verb, "flip": v.flip}}
            if not do_apply:
                await _record_edge_review(db, item, entry.id, v, ai_result_id)
            if do_apply:
                before = await _demote_edge(
                    db,
                    item.edge_id,  # type: ignore[arg-type]
                    reason,
                    entry_id=entry.id,
                    confidence=v.confidence,
                    ai_result_id=ai_result_id,
                )
                if before is not None:
                    if v.verdict == "reverb":
                        fixed = await _reverb_edge(
                            db,
                            item.edge_id,  # type: ignore[arg-type]
                            v.suggested_verb or "",
                            v.flip,
                            entry.id,
                            reason,
                            ai_result_id=ai_result_id,
                        )
                        after_base["reverb"].update(fixed or {})
                    applied_n += 1
                    _log(
                        ACTION_EDGE_DEMOTE,
                        item,
                        {"claim": item.name, **before},
                        after_base,
                        applied=True,
                        entity_type=LOG_TYPE_RELATIONSHIP,
                        entity_id=item.edge_id,
                    )
            elif not await _proposal_pending(db, ACTION_EDGE_DEMOTE, LOG_TYPE_RELATIONSHIP, item.edge_id, entry.id):
                _log(
                    ACTION_EDGE_DEMOTE,
                    item,
                    {"claim": item.name},
                    after_base,
                    applied=False,
                    entity_type=LOG_TYPE_RELATIONSHIP,
                    entity_id=item.edge_id,
                )
        elif item.kind == "ioc" and v.verdict == "drop":
            after = {**after_base, "kind": item.ioc_kind, "value": item.ioc_value}
            if do_apply:
                snap = await _drop_ioc(db, entry, item.ioc_kind or "", item.ioc_value or "", item.observable_id)
                if snap is not None:
                    applied_n += 1
                    _log(
                        ACTION_IOC_DROP,
                        item,
                        {"staged": item.staged, **snap},
                        after,
                        applied=True,
                        entity_type=OBSERVABLE,
                        entity_id=item.observable_id,
                    )
            elif not await _proposal_pending(db, ACTION_IOC_DROP, OBSERVABLE, item.observable_id, entry.id):
                _log(
                    ACTION_IOC_DROP,
                    item,
                    {"staged": item.staged},
                    after,
                    applied=False,
                    entity_type=OBSERVABLE,
                    entity_id=item.observable_id,
                )
        elif item.kind == "ioc" and v.verdict == "capture" and item.candidate:
            before = {"entity": {"name": item.ioc_value}, "candidate": item.candidate}
            after = {**after_base, "kind": item.ioc_kind, "value": item.ioc_value}
            if do_apply:
                snap = await _capture_candidate(db, entry, item.candidate)
                if snap is not None:
                    applied_n += 1
                    captured_n += 1
                    _log(
                        ACTION_IOC_CAPTURE,
                        item,
                        {**before, **snap},
                        after,
                        applied=True,
                        entity_type=OBSERVABLE,
                        entity_id=uuid.UUID(snap["observable_id"]),
                    )
            else:
                _log(ACTION_IOC_CAPTURE, item, before, after, applied=False, entity_type=OBSERVABLE, entity_id=None)
        elif item.kind == "assessment":
            _log(
                ACTION_ASSESSMENT,
                item,
                None,
                {"verdict": v.verdict, "reason": reason},
                applied=False,
                entity_type=LOG_TYPE_ENTRY,
                entity_id=entry.id,
            )

    if second_look:
        for rows in earlier.values():
            closed_n += await _close_rows(db, rows)
    if captured_n:
        _queue_capture_automations(entry.id)
    detail_look = (
        {"second_look": True, "confirmed": confirmed_n, "closed": closed_n, "unfiled": dropped_n} if second_look else {}
    )
    return {
        **detail_look,
        "mode": run_mode,
        "requested_mode": mode,
        "items": items_n,
        "verdicts": counts,
        "applied": applied_n,
        "promoted": promoted_n,
        "shadowed": 0 if second_look else max(0, len(changes) - applied_n - flip_guarded - dismissed_n),
        "breaker": breaker,
        "rolling_breaker": rolling,
        "keep_overridden": overridden,
        "reclassify_flip_guarded": flip_guarded,
        "dismissed_skipped": dismissed_n,
    }


def _verdict_key(v: Verdict) -> tuple[str, str, uuid.UUID] | None:
    """(action, subject type, subject id) a verdict files under — what an
    analyst's dismissal of it is recorded as. None for verdicts remembered
    another way (a reclassify, a candidate) or with no subject."""
    item = v.item
    if item.kind == "link" and v.verdict in ("remove", "veto", "merge") and item.entity_id:
        action = {"remove": ACTION_UNLINK, "veto": ACTION_VETO, "merge": ACTION_MERGE}[v.verdict]
        return action, item.entity_type or "", item.entity_id
    if item.kind == "held" and v.verdict == "link" and item.entity_id:
        return ACTION_HELD_LINK, item.entity_type or "", item.entity_id
    if item.kind == "edge" and v.verdict == "demote" and item.edge_id:
        return ACTION_EDGE_DEMOTE, LOG_TYPE_RELATIONSHIP, item.edge_id
    if item.kind == "ioc" and v.verdict == "drop" and not item.staged and item.observable_id:
        return ACTION_IOC_DROP, OBSERVABLE, item.observable_id
    return None


def _junction_snapshot_from_item(item: ReviewItem) -> dict:
    snap: dict = {
        "confidence": item.confidence,
        "source": item.source,
        "matched_names": list(item.matched_names),
        "paragraph_indices": list(item.paragraph_indices),
    }
    if item.extracted_at:
        snap["extracted_at"] = item.extracted_at.isoformat()
    return snap


# --------------------------------------------------------------------------- queue apply / restore


async def _reclassify_entity(
    db: AsyncSession, entity_type: str, entity_id: uuid.UUID, target_type: str, reason: str
) -> dict:
    """Convert a mis-typed entity through the merge engine's reclassify: into
    the same-named entity of the target type when one exists, else as a new
    entity of that type. The link follows the entity; nothing is unlinked."""
    from app.api.entity_merge import ReclassifyRequest, perform_reclassify

    if target_type not in RECLASSIFY_TYPES or entity_type not in RECLASSIFY_TYPES or target_type == entity_type:
        return {"applied": False, "reason": f"cannot reclassify {entity_type} → {target_type}"}
    model = _model_for(entity_type)
    obj = await db.get(model, entity_id) if model else None
    if obj is None:
        return {"applied": False, "reason": "entity gone"}
    target_model = _model_for(target_type)
    existing = None
    if target_model is not None:
        existing = (
            await db.execute(
                select(target_model.id).where(func.lower(target_model.name) == func.lower(obj.name)).limit(1)
            )
        ).scalar_one_or_none()
    resp = await perform_reclassify(
        db,
        ReclassifyRequest(
            source_type=entity_type,
            source_id=entity_id,
            target_type=target_type,
            target_id=existing,
            mode="apply",
            reasoning=(reason or None),
        ),
    )
    return {
        "applied": True,
        "target_type": target_type,
        "merged_into_existing": existing is not None,
        "response": _json_safe(resp),
    }


async def apply_adjudication_row(db: AsyncSession, row, reviewer: str = "analyst") -> dict:
    """Apply one shadow proposal the stage filed (the queue's Apply button).
    Same primitives as apply mode; marks the row applied."""
    from app.models.entry import Entry

    if row.applied:
        return {"applied": False, "reason": "already applied"}
    # Copies: the JSON columns are compared against what was loaded, so edits
    # made in place to the loaded dicts would never reach the database.
    before = dict(row.before or {})
    after = dict(row.after or {})
    entry = await db.get(Entry, uuid.UUID(before["entry_id"])) if before.get("entry_id") else None
    # A merge or a type change is about the entity, not the article: the
    # duplicate review files merges with no entry at all, and an article being
    # gone does not make either moot.
    if entry is None and row.action not in (ACTION_MERGE, ACTION_RECLASSIFY):
        return {"applied": False, "reason": "entry gone"}
    reason = after.get("reason") or ""
    outcome: dict = {"applied": True}

    if row.action == ACTION_UNLINK and row.entity_id:
        snap = await _unlink(db, row.entity_type, entry.id, row.entity_id)
        if snap is not None:
            before["junction"] = snap
        else:
            outcome = {"applied": True, "note": "link already gone"}
    elif row.action == ACTION_RECLASSIFY and row.entity_id and after.get("suggested_type"):
        outcome = await _reclassify_entity(db, row.entity_type, row.entity_id, after["suggested_type"], reason)
        if not outcome.get("applied"):
            return outcome
        after["outcome"] = {k: v for k, v in outcome.items() if k != "applied"}
    elif row.action == ACTION_VETO and row.entity_id:
        # The shadow-time snapshot can be stale (aliases, description edited
        # since); what restore re-creates is the entity as it is now.
        fresh = await _entity_snapshot(db, row.entity_type, row.entity_id)
        if fresh:
            before["entity"] = fresh
        snap = await _unlink(db, row.entity_type, entry.id, row.entity_id)
        if snap is not None:
            before["junction"] = snap
        deleted = False
        if not await _entity_has_a_life(db, row.entity_type, row.entity_id, entry.id):
            deleted = await _delete_entity(db, row.entity_type, row.entity_id)
        after["deleted"] = deleted
        if not deleted:
            row.action = ACTION_UNLINK
        outcome["deleted"] = deleted
    elif row.action == ACTION_MERGE and row.entity_id and after.get("target_id"):
        target = {
            "entity_type": after.get("target_type") or row.entity_type,
            "entity_id": after["target_id"],
            "name": after.get("merge_into"),
        }
        after["outcome"] = await _merge_entity(db, row.entity_type, row.entity_id, target, reason)
    elif row.action == ACTION_EDGE_DEMOTE and row.entity_id:
        prev = await _demote_edge(
            db,
            row.entity_id,
            reason,
            entry_id=entry.id,
            reviewer=reviewer,
            confidence=after.get("confidence"),
            ai_result_id=row.ai_result_id,
        )
        if prev is None:
            return {"applied": False, "reason": "edge gone or analyst-rejected"}
        before.update(prev)
        if isinstance(after.get("reverb"), dict) and after["reverb"].get("verb"):
            fixed = await _reverb_edge(
                db,
                row.entity_id,
                after["reverb"]["verb"],
                bool(after["reverb"].get("flip")),
                entry.id,
                reason,
                reviewer=reviewer,
                ai_result_id=row.ai_result_id,
            )
            after["reverb"] = {**after["reverb"], **(fixed or {})}
    elif row.action == ACTION_IOC_DROP:
        observable_id = row.entity_id
        snap = await _drop_ioc(db, entry, after.get("kind") or "", after.get("value") or "", observable_id)
        if snap:
            before.update(snap)
    elif row.action == ACTION_HELD_LINK and row.entity_id:
        linked = await _link_held(db, entry.id, row.entity_type, row.entity_id, before.get("held") or {})
        if linked != HELD_LINKED:
            return {"applied": False, "reason": linked}
        after["created_link"] = True
    elif row.action == ACTION_IOC_CAPTURE:
        snap = await _capture_candidate(db, entry, before.get("candidate") or {})
        if snap is None:
            return {"applied": False, "reason": "value refused"}
        before.update(snap)
        row.entity_id = uuid.UUID(snap["observable_id"])
        _queue_capture_automations(entry.id)
    elif row.action == ACTION_ASSESSMENT:
        return {"applied": False, "reason": "assessment flags are informational"}
    else:
        return {"applied": False, "reason": f"nothing to apply for {row.action}"}

    row.before = dict(before)
    row.after = dict(after)
    row.mode = "apply"
    row.applied = True
    db.add(row)
    await db.flush()
    if row.action == ACTION_RECLASSIFY:
        # This row stays as the undo record; the other articles' copies of the
        # proposal (any suggested type, either log) are settled by it.
        from app.services.proposal_dismissals import clear_reclassify_proposals

        await clear_reclassify_proposals(db, row.entity_type, row.entity_id)
    elif row.action == ACTION_MERGE and row.entity_id:
        # The loser is gone: a second merge target, an unlink, a veto about it
        # have nothing left to act on. This applied row stays as the undo record.
        from app.services.proposal_dismissals import clear_entity_proposals

        await clear_entity_proposals(db, row.entity_type, row.entity_id)
    return outcome


async def restore_adjudication_row(db: AsyncSession, row) -> dict:
    """Undo an applied adjudication row from its snapshots."""
    from app.intelligence.observables import record_sighting
    from app.models.entity_relationship import EntityRelationship
    from app.models.entry import Entry
    from app.models.observable import Observable

    if not row.applied:
        return {"restored": False, "reason": "not applied"}
    before = row.before or {}
    after = row.after or {}
    # The row keeps `applied=True` after an undo — a restore is history, not a
    # reversal of the record. `after.restored` is the only marker that it has
    # already been put back, and it is what hides the button
    # (_row_actions_maint); without it here, a second POST re-runs the undo.
    if after.get("restored"):
        return {"restored": False, "reason": "already restored"}
    entry = await db.get(Entry, uuid.UUID(before["entry_id"])) if before.get("entry_id") else None
    if entry is None:
        return {"restored": False, "reason": "entry gone"}

    if row.action in (ACTION_UNLINK, ACTION_VETO) and row.entity_id:
        entity_type = row.entity_type
        model = _model_for(entity_type)
        obj = await db.get(model, row.entity_id) if model else None
        if obj is None and row.action == ACTION_VETO and before.get("entity"):
            obj = await _recreate_entity(db, entity_type, before["entity"])
        if obj is None:
            return {"restored": False, "reason": "entity gone and no snapshot"}
        relinked = await _relink(db, entity_type, entry.id, row.entity_id, before.get("junction") or {})
        outcome = {"restored": True, "relinked": relinked, "recreated": after.get("deleted", False)}
    elif row.action == ACTION_HELD_LINK and row.entity_id:
        from app.models.pending_autolink import PendingAutolinkMatch

        # Only a link this verdict created; one that was there already stays.
        snap = await _unlink(db, row.entity_type, entry.id, row.entity_id) if after.get("created_link") else None
        held_id = (before.get("held") or {}).get("id")
        held = await db.get(PendingAutolinkMatch, uuid.UUID(held_id)) if held_id else None
        if held is not None:
            held.resolution = "rejected"
            db.add(held)
        outcome = {"restored": True, "unlinked": snap is not None}
    elif row.action == ACTION_IOC_CAPTURE and row.entity_id:
        from app.intelligence.observables import recount_observable
        from app.models.observable import EntryObservable

        if before.get("sighted"):
            await db.execute(
                sa_delete(EntryObservable).where(
                    EntryObservable.entry_id == entry.id, EntryObservable.observable_id == row.entity_id
                )
            )
            await db.flush()
        obs = await db.get(Observable, row.entity_id)
        deleted = False
        if obs is not None:
            await recount_observable(db, row.entity_id)
            # A row this capture created and nothing else sights goes with it.
            others = await db.scalar(
                select(func.count()).select_from(EntryObservable).where(EntryObservable.observable_id == row.entity_id)
            )
            if before.get("created") and not others:
                deleted = await _delete_entity(db, OBSERVABLE, row.entity_id)
        cand = before.get("candidate")
        if isinstance(cand, dict):
            cands = list(entry.observable_candidates or [])
            if not any(c.get("kind") == cand.get("kind") and c.get("value") == cand.get("value") for c in cands):
                cands.append({**{k: cand.get(k) for k in _CANDIDATE_FIELDS}, "reviewed": True})
                entry.observable_candidates = cands
                db.add(entry)
        outcome = {"restored": True, "deleted": deleted}
    elif row.action == ACTION_EDGE_DEMOTE and row.entity_id:
        from app.services import edge_settlement as es

        edge = await db.get(EntityRelationship, row.entity_id)
        if edge is None:
            return {"restored": False, "reason": "edge gone"}
        # An analyst looked at the claim and wants it back: that settles it
        # as kept, rather than returning it to Review unjudged.
        await es.record_review(
            db, edge.id, reviewer=es.ANALYST, verdict=es.KEEP, entry_id=entry.id if entry else None, counted=True
        )
        await es.settle_edge(db, edge)
        if isinstance(after.get("reverb"), dict):
            await _unreverb_edge(db, after["reverb"], entry.id)
        prior = before.get("confidence") or "probable"
        if _EDGE_CONF_RANK.get(prior, 0) > _EDGE_CONF_RANK.get(edge.confidence or "possible", 0):
            edge.confidence = prior
        db.add(edge)
        await es.invalidate_edge(edge)
        outcome = {"restored": True}
    elif row.action == ACTION_IOC_DROP:
        outcome = {"restored": True}
        if before.get("candidate"):
            cands = list(entry.observable_candidates or [])
            if not any(
                c.get("kind") == before["candidate"].get("kind") and c.get("value") == before["candidate"].get("value")
                for c in cands
                if isinstance(c, dict)
            ):
                cands.append(before["candidate"])
                entry.observable_candidates = cands
                db.add(entry)
        sighting = before.get("sighting")
        if not sighting and not before.get("candidate") and row.entity_id:
            # A drop from before sightings were snapshotted: put the bare
            # sighting back rather than report a restore that changed nothing.
            sighting = {"observable_id": str(row.entity_id)}
        if sighting and sighting.get("observable_id"):
            obs = await db.get(Observable, uuid.UUID(sighting["observable_id"]))
            if obs is not None and before.get("tombstoned") and obs.is_denied:
                # The drop tombstoned the row with its last sighting.
                obs.is_denied = False
                obs.status = before["tombstoned"].get("status") or obs.status
                db.add(obs)
            if obs is not None:
                await record_sighting(
                    db,
                    entry.id,
                    obs,
                    source=sighting.get("source") or "ai",
                    confidence=sighting.get("confidence"),
                    surface_form=sighting.get("surface_form"),
                    was_defanged=bool(sighting.get("was_defanged")),
                    paragraph_indices=sighting.get("paragraph_indices") or None,
                )
    elif row.action in (ACTION_MERGE, ACTION_RECLASSIFY):
        return {"restored": False, "reason": "merges and reclassifies are undone from the merge engine's undo record"}
    else:
        return {"restored": False, "reason": f"nothing to restore for {row.action}"}

    # The row stays as history; a restore is its own audit line. `applied` is
    # True and the action is ACTION_RESTORED: the restore ran, and nothing
    # should ever offer to apply it.
    db.add(
        type(row)(
            entity_type=row.entity_type,
            entity_id=row.entity_id,
            action=ACTION_RESTORED,
            mode="apply",
            before={"restored_from": str(row.id), "undid": row.action, **before},
            after={**after, "restored": True},
            reasoning=f"restored from {row.id}",
            ai_result_id=row.ai_result_id,
            applied=True,
        )
    )
    row.after = {**after, "restored": True}
    db.add(row)
    await db.flush()
    return outcome
