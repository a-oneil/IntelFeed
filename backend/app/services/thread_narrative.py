"""The spine of a story thread — the first report, and what each later wave of coverage added.

There are two writers. The sweeper writes a **heuristic** spine the moment a
thread exists: one beat per day of coverage, the day's strongest article as its
headline, the first day marked as the disclosure and the loudest as the peak.
The nightly AI pass then *replaces* that spine with a written one for threads
that have changed since it last ran.

The heuristic spine is the default rendering path, not a placeholder. Dev runs
with every AI provider inactive and prod runs on one Ollama host, so a thread
page has to work when no model answers. AI narration improves the spine; it is
never required for one.

A spine is keyed by the hash of its articles (re-reports aside), so a thread
that gained nothing new since the last pass is not written again.
"""

import hashlib
import html
import json
import logging
import re
import uuid
from datetime import datetime

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.caller import Caller
from app.services.sanitizer import html_to_text

logger = logging.getLogger(__name__)

TASK_NAME = "story_thread_spine"
TARGET_TYPE = "story_thread"
SYSTEM_USER = uuid.UUID(int=0)

# Articles handed to the model. More than this is too much to narrate as one
# story, and the tail of a big thread is almost entirely echoes.
MAX_PROMPT_ENTRIES = 24
BODY_CHARS = 400


# Bumped when the way a timeline is written changes enough that timelines
# written before it should be written again. It is part of the hash a timeline
# is keyed by, so a bump makes every stored hash stale and the nightly pass
# works through them, newest stories first.
SPINE_VERSION = 2


def member_hash(members: list[dict]) -> str:
    """The key a timeline is stored under: the articles it was written from.

    Re-reports are left out. They never reach the model, so one joining the
    story changes nothing a timeline could say, and must not cause a rewrite.
    ``MEMBER_HASH_SQL`` computes the same value in Postgres.
    """
    spine = [m for m in members if m["role"] != "echo"] or members
    ids = sorted(str(m["entry_id"]) for m in spine)
    return hashlib.sha256("\n".join([f"v{SPINE_VERSION}", *ids]).encode()).hexdigest()[:16]


# ``member_hash`` as a SQL aggregate over ``story_thread_entries ste``, so the
# nightly pass can pick the threads whose timeline is out of date without
# loading every member list. COLLATE "C" matches Python's sort of the id text.
MEMBER_HASH_SQL = f"""
    left(encode(sha256(convert_to(
        'v{SPINE_VERSION}' || E'\\n' || COALESCE(
            string_agg(ste.entry_id::text, E'\\n' ORDER BY ste.entry_id::text COLLATE "C")
                FILTER (WHERE ste.role <> 'echo'),
            string_agg(ste.entry_id::text, E'\\n' ORDER BY ste.entry_id::text COLLATE "C")
        ), 'UTF8')), 'hex'), 16)
"""


async def collect_members(db: AsyncSession, thread_id: uuid.UUID) -> list[dict]:
    """Thread members oldest first, with their echo counts and techniques.

    Echoes are folded into the article they echo rather than listed: they are by
    definition the same story told again, and keeping repeats out of the reader's
    way is what threads are for.
    """
    rows = await db.execute(
        text(
            """
            SELECT ste.entry_id, ste.role, ste.source_key, ste.duplicate_of_entry_id,
                   e.title, e.summary, e.published_at, e.priority_score, e.priority_raw,
                   COALESCE(f.title, '') AS feed_title,
                   COALESCE(
                       (SELECT array_agg(DISTINCT t.technique_id)
                        FROM entry_ttps et JOIN ttps t ON t.id = et.ttp_id
                        WHERE et.entry_id = ste.entry_id),
                       '{}'
                   ) AS techniques
            FROM story_thread_entries ste
            JOIN entries e ON e.id = ste.entry_id
            LEFT JOIN feeds f ON f.id = e.feed_id
            WHERE ste.thread_id = :thread_id
            ORDER BY e.published_at ASC NULLS LAST
            """
        ),
        {"thread_id": thread_id},
    )
    return [dict(r) for r in rows.mappings().all()]


# A single word this long is not prose — it is a tracking URL or a base64 blob
# that survived tag-stripping. Google News items are mostly this.
_JUNK_TOKEN_CHARS = 60


def clean_body(raw: str | None) -> str | None:
    """Plain, readable prose from an entry summary — or nothing.

    Entry summaries are whatever the feed shipped: some are clean sentences,
    some are raw ``<p>`` markup, and Google News items are an anchor tag wrapped
    around a 400-character tracking token. A spine full of markup is worse than
    a spine of headlines alone, so anything that does not come out as prose is
    dropped rather than shown.
    """
    if not raw:
        return None
    text = html.unescape(html_to_text(html.unescape(raw)))
    text = re.sub(r"\s+", " ", text).strip()
    if not text:
        return None
    if any(len(token) > _JUNK_TOKEN_CHARS for token in text.split(" ")):
        return None
    return text[:BODY_CHARS]


def _day(value: datetime | None) -> str:
    return value.date().isoformat() if value else "unknown"


def heuristic_beats(members: list[dict]) -> list[dict]:
    """One beat per day of coverage. No model involved."""
    spine_members = [m for m in members if m["role"] != "echo"] or members
    by_day: dict[str, list[dict]] = {}
    for member in spine_members:
        by_day.setdefault(_day(member["published_at"]), []).append(member)

    echoes_by_day: dict[str, int] = {}
    for member in members:
        if member["role"] == "echo":
            key = _day(member["published_at"])
            echoes_by_day[key] = echoes_by_day.get(key, 0) + 1

    days = sorted(by_day)
    if not days:
        return []
    peak_day = max(days, key=lambda d: len(by_day[d]) + echoes_by_day.get(d, 0))

    beats: list[dict] = []
    for position, day in enumerate(days):
        day_members = by_day[day]
        lead = max(day_members, key=lambda m: (m.get("priority_raw") or 0, len(m.get("title") or "")))
        if position == 0:
            kind = "first_disclosure"
        elif day == peak_day and len(day_members) + echoes_by_day.get(day, 0) > 1:
            kind = "peak"
        else:
            kind = "update"
        body = clean_body(lead.get("summary"))
        beats.append(
            {
                "position": position,
                "occurred_at": lead.get("published_at"),
                "kind": kind,
                "headline": (lead.get("title") or "Untitled")[:500],
                "body": body,
                "lead_entry_id": lead["entry_id"],
                "entry_ids": [str(m["entry_id"]) for m in day_members],
                "collapsed_count": echoes_by_day.get(day, 0),
                "is_ai": False,
            }
        )
    return beats


def prompt_members(members: list[dict]) -> list[dict]:
    """The articles the model writes the timeline from, oldest first.

    Echoes are left out. A story with more than ``MAX_PROMPT_ENTRIES`` other
    articles is cut down by weight and spread, not by age: taking the oldest
    ones would end the timeline wherever the story stood when it reached that
    size, however long it ran after. Kept, in order: the first report, the
    strongest article of the most recent day (so the timeline reaches the
    present), the strongest article of each day, strongest days first, then
    the strongest of the rest.
    """
    spine = [m for m in members if m["role"] != "echo"] or members
    if len(spine) <= MAX_PROMPT_ENTRIES:
        return spine

    def weight(i: int) -> float:
        return spine[i].get("priority_raw") or 0

    by_day: dict[str, list[int]] = {}
    for i, m in enumerate(spine):
        by_day.setdefault(_day(m.get("published_at")), []).append(i)
    day_best = {day: max(idxs, key=weight) for day, idxs in by_day.items()}

    picked: list[int] = []

    def take(i: int) -> None:
        if i not in picked and len(picked) < MAX_PROMPT_ENTRIES:
            picked.append(i)

    take(0)
    dated = [day for day in by_day if day != "unknown"]
    if dated:
        take(day_best[max(dated)])
    for i in sorted(day_best.values(), key=weight, reverse=True):
        take(i)
    for i in sorted(range(len(spine)), key=weight, reverse=True):
        take(i)
    # Members arrive oldest first, so sorting the positions keeps that order.
    return [spine[i] for i in sorted(picked)]


def _prompt_entries(members: list[dict]) -> list[dict]:
    trimmed = prompt_members(members)
    return [
        {
            "index": i + 1,
            "title": m.get("title") or "",
            "source": m.get("source_key") or m.get("feed_title") or "",
            "published_at": m["published_at"].strftime("%Y-%m-%d") if m.get("published_at") else "",
            "techniques": list(m.get("techniques") or []),
            "summary": (clean_body(m.get("summary")) or "")[:600],
        }
        for i, m in enumerate(trimmed)
    ]


def _ai_beats(payload: dict, members: list[dict]) -> list[dict]:
    """Map the model's index-referenced beats back onto real entries."""
    trimmed = prompt_members(members)
    beats: list[dict] = []
    for position, raw in enumerate(payload.get("beats") or []):
        if not isinstance(raw, dict):
            continue
        headline = str(raw.get("headline") or "").strip()
        if not headline:
            continue
        indexes = [int(i) for i in (raw.get("entry_indexes") or []) if str(i).isdigit()]
        cited = [trimmed[i - 1] for i in indexes if 1 <= i <= len(trimmed)]
        # The strongest article a wave cites leads it, so a strong report is the one the timeline links to.
        lead = (
            max(cited, key=lambda m: m.get("priority_raw") or 0)
            if cited
            else (trimmed[position] if position < len(trimmed) else None)
        )
        # A wave is dated by its earliest cited article, not by its lead: the
        # strongest report is often a write-up published days after the event.
        cited_dates = [m["published_at"] for m in cited if m.get("published_at")]
        occurred_at = min(cited_dates) if cited_dates else (lead.get("published_at") if lead else None)
        kind = str(raw.get("kind") or "update").strip().lower()
        if kind not in {"first_disclosure", "new_tradecraft", "peak", "update"}:
            kind = "update"
        beats.append(
            {
                "position": position,
                "occurred_at": occurred_at,
                "kind": kind,
                "headline": headline[:500],
                "body": (str(raw.get("body") or "").strip() or None),
                "lead_entry_id": lead["entry_id"] if lead else None,
                "entry_ids": [str(m["entry_id"]) for m in cited],
                "collapsed_count": 0,
                "is_ai": True,
            }
        )
    # Entries are dated by their earliest article, which is not always the
    # order the model listed them in. A timeline reads in date order; undated
    # entries keep their place at the end.
    dated = [b for b in beats if b["occurred_at"] is not None]
    undated = [b for b in beats if b["occurred_at"] is None]
    beats = sorted(dated, key=lambda b: b["occurred_at"]) + undated
    for position, beat in enumerate(beats):
        beat["position"] = position
    _assign_uncited(beats, members)
    return beats


def _assign_uncited(beats: list[dict], members: list[dict]) -> None:
    """Give every article the model did not cite to the entry whose period it was published in.

    The model reads at most ``MAX_PROMPT_ENTRIES`` articles and cites a few per
    entry, so in a long story most articles would belong to no entry. An entry stands for a stretch of the story, from
    its own date to the next entry's, and an article published in that stretch
    is part of it. Articles from before the first entry go to the first. A
    re-report is counted on its entry, not listed, as the day-grouped timeline
    does. Undated articles are left out.
    """
    dated = [b for b in beats if b["occurred_at"] is not None]
    if not dated:
        return
    cited = {entry_id for b in beats for entry_id in b["entry_ids"]}
    for member in members:
        published = member.get("published_at")
        if published is None or str(member["entry_id"]) in cited:
            continue
        home = dated[0]
        for beat in dated:
            if beat["occurred_at"] <= published:
                home = beat
        if member["role"] == "echo":
            home["collapsed_count"] += 1
        else:
            home["entry_ids"].append(str(member["entry_id"]))


async def _write_beats(db: AsyncSession, thread_id: uuid.UUID, beats: list[dict]) -> None:
    await db.execute(text("DELETE FROM story_thread_beats WHERE thread_id = :t"), {"t": thread_id})
    for beat in beats:
        await db.execute(
            text(
                """
                INSERT INTO story_thread_beats
                    (id, thread_id, position, occurred_at, kind, headline, body,
                     lead_entry_id, entry_ids, collapsed_count, is_ai)
                VALUES (:id, :thread_id, :position, :occurred_at, :kind, :headline, :body,
                        :lead_entry_id, CAST(:entry_ids AS jsonb), :collapsed_count, :is_ai)
                """
            ),
            {
                "id": uuid.uuid4(),
                "thread_id": thread_id,
                "position": beat["position"],
                "occurred_at": beat["occurred_at"],
                "kind": beat["kind"],
                "headline": beat["headline"],
                "body": beat["body"],
                "lead_entry_id": beat["lead_entry_id"],
                "entry_ids": json.dumps(beat["entry_ids"]),
                "collapsed_count": beat["collapsed_count"],
                "is_ai": beat["is_ai"],
            },
        )


async def ensure_spine(db: AsyncSession, thread_id: uuid.UUID, allow_ai: bool = False) -> dict:
    """Bring one thread's spine up to date. Returns {"status": ...}.

    ``allow_ai=False`` (the sweeper) only fills a thread that has no spine or a
    heuristic one, and never overwrites written beats with generated-by-rule
    ones. ``allow_ai=True`` (the nightly job) re-narrates anything stale.
    Statuses: ``narrated`` (a model wrote it), ``heuristic`` (grouped by day),
    ``failed`` (the model did not answer and the existing written timeline was
    kept), ``cached`` and ``deferred`` (nothing to do in this pass).
    """
    row = (
        (
            await db.execute(
                text("SELECT id, title, narrative_hash FROM story_threads WHERE id = :t"),
                {"t": thread_id},
            )
        )
        .mappings()
        .first()
    )
    if row is None:
        return {"status": "missing"}

    members = await collect_members(db, thread_id)
    if not members:
        return {"status": "empty"}

    current_hash = member_hash(members)
    existing = (
        (
            await db.execute(
                text(
                    "SELECT COUNT(*) AS n, COALESCE(bool_or(is_ai), false) AS has_ai "
                    "FROM story_thread_beats WHERE thread_id = :t"
                ),
                {"t": thread_id},
            )
        )
        .mappings()
        .first()
    )
    has_beats = bool(existing and existing["n"])
    has_ai_beats = bool(existing and existing["has_ai"])

    # A hash match means the spine describes the current member set. That is the
    # whole answer for the sweeper, but not for the nightly pass: the sweeper
    # stamps the hash when it fills a *heuristic* spine, and a thread that never
    # gains another article would then be "current" forever and never be
    # written. The AI pass skips only what a model has actually written.
    if row["narrative_hash"] == current_hash and has_beats and (has_ai_beats or not allow_ai):
        return {"status": "cached"}
    if not allow_ai and has_ai_beats:
        # Written spine, new articles: leave it for the nightly pass rather than
        # demoting it to headlines.
        return {"status": "deferred"}

    payload = await _run_spine_task(db, thread_id, row["title"], members) if allow_ai else None
    beats = _ai_beats(payload, members) if payload else []
    used_ai = bool(beats)
    if allow_ai and not used_ai and has_ai_beats:
        # The model did not answer, and the thread already has a written
        # timeline. Keep it: an older written timeline beats day-grouped
        # headlines beside a written summary. The hash is left stale, so the
        # next nightly pass tries again.
        return {"status": "failed"}
    if not beats:
        beats = heuristic_beats(members)
    if not beats:
        return {"status": "empty"}

    await _write_beats(db, thread_id, beats)

    title = None
    summary = None
    if used_ai and payload:
        title = str(payload.get("title") or "").strip() or None
        summary = str(payload.get("summary") or "").strip() or None
    # ``narrated_at`` means "the spine on this thread right now was written by a
    # model" — the reader shows a "grouped by day, not yet written" note based on it,
    # and an AI call that failed or was never made must not claim otherwise.
    await db.execute(
        text(
            """
            UPDATE story_threads
            SET title = COALESCE(:title, title),
                summary = COALESCE(:summary, summary),
                narrative_hash = :hash,
                narrated_at = CASE WHEN :used_ai THEN now() ELSE NULL END,
                updated_at = now()
            WHERE id = :t
            """
        ),
        {
            "title": title[:500] if title else None,
            "summary": summary,
            "hash": current_hash,
            "used_ai": used_ai,
            "t": thread_id,
        },
    )
    if title:
        # The address follows the written title; the old one keeps working.
        from app.intelligence.story_threads import retitle_slug

        await retitle_slug(db, thread_id, title[:500])
    await db.commit()
    return {"status": "narrated" if used_ai else "heuristic"}


async def _run_spine_task(db: AsyncSession, thread_id: uuid.UUID, title: str, members: list[dict]) -> dict | None:
    from app.ai.engine import run_task

    entries = _prompt_entries(members)
    if not entries:
        return None
    try:
        result = await run_task(
            db,
            SYSTEM_USER,
            TASK_NAME,
            variables={
                "thread_title": title,
                "entries": entries,
                "entry_count": len(entries),
                "outlet_count": len({m.get("source_key") for m in members if m.get("source_key")}),
            },
            target_type=TARGET_TYPE,
            target_id=thread_id,
            force=True,
            # Generous because the wait is mostly not generation: on a
            # single-GPU host that unloads between requests, the model reload
            # alone is ~155s before a token is produced.
            timeout_seconds=420.0,
            caller=Caller.system(),
        )
    except Exception as exc:  # noqa: BLE001 — a thread without AI still renders
        logger.warning("thread spine generation failed for %s: %s", thread_id, exc)
        return None
    return result if isinstance(result, dict) else None
