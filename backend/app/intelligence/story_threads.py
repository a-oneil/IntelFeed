"""Story threads — grouping an unfolding story into one narrative object.

The problem this replaces: the same story arrives twenty-three times, and the
only thing the platform could do about it was subtract score. ``feed_echo``
penalizes the repeats and ``temporal_clusters`` recomputes a throwaway
entity-overlap cluster per request; neither leaves anything you can read, name,
follow, or come back to.

The algorithm is deliberately incremental and cheap. It never clusters the
corpus: it walks the entries that arrived since the last pass, oldest first, and
asks one question per entry — *does this continue a story we already have?*

    join    cosine to the closest article in an open thread clears
            ``thread_join_similarity`` (and cosine to the thread's centroid clears
            it less ``CENTROID_MARGIN``) AND the article shares an extracted
            entity with that thread. Without a shared entity the bar rises to
            ``thread_join_similarity_no_entity``, because embeddings alone would
            merge every ransomware article ever written into one thread.
    seed    otherwise, look at the article's unthreaded neighbors in the window.
            At least ``thread_min_entries`` articles (this one included) above
            ``thread_seed_similarity``, from ``thread_min_sources`` distinct
            outlets, is a new story. Two articles from one outlet is not.
    echo    a joining article that is ``thread_duplicate_similarity`` close to an
            earlier member, published within ``ECHO_MAX_DAYS`` of it, and names
            no actor, malware or CVE that member and the thread lack is a
            re-report. It is kept, attributed to the article it echoes, and
            folded under that article.

All vector math runs in Postgres (pgvector); nothing is loaded into Python
except the few hundred floats of a centroid.
"""

import json
import logging
import re
import uuid
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.intelligence.signals import _source_key
from app.services.outbox import emit_event

logger = logging.getLogger(__name__)

# Entity types that carry story identity. Countries and mitigations are too
# broad to distinguish one story from another; TTPs sit in between and are
# included because a change of technique is often what a new development in a
# story looks like.
IDENTITY_JUNCTIONS: list[tuple[str, str, str]] = [
    ("threat_actor", "entry_threat_actors", "threat_actor_id"),
    ("malware", "entry_malware", "malware_family_id"),
    ("tool", "entry_tools", "tool_id"),
    ("cve", "entry_cves", "cve_id"),
    ("product", "entry_products", "product_id"),
    ("ttp", "entry_ttps", "ttp_id"),
]

# Neighbors pulled per seed probe. Wide enough for a big first wave, small
# enough that the HNSW scan stays trivial.
SEED_FANOUT = 30

# Candidate threads compared per entry. The centroid ordering is exact, so the
# top few are the only ones that can clear the threshold.
THREAD_FANOUT = 5

# Maximum articles one outlet may contribute to a thread. One newsroom filing
# three times is a story it is following; a fourth, fifth and sixth is a bulletin
# series, and AusCERT's package advisories chain into any thread at 0.9+ cosine
# to each other if allowed to. The cap applies to echoes too: "0.9 cosine and no
# new entity" is exactly what two unrelated Red Hat errata look like to an
# embedding, so exempting echoes let a whole errata series into one thread. Past
# the cap the outlet contributes nothing further, in any role.
SAME_SOURCE_LIMIT = 3

# In a large story the limit is a share of the story instead, so a long story's
# busiest outlet can keep joining it (a two-week story of 47 articles from 25
# outlets can have five from one outlet). An outlet may hold this share of a
# thread's articles, and never fewer than ``SAME_SOURCE_LIMIT``. A small thread is still bounded at three, which is
# what stops an errata series: a thread of one outlet's bulletins never gets
# large enough for the share to exceed it.
SAME_SOURCE_SHARE = 0.15


def source_limit(entry_count: int) -> int:
    """Most articles one outlet may have in a thread of this size."""
    return max(SAME_SOURCE_LIMIT, int(entry_count * SAME_SOURCE_SHARE))


# The join test is deliberately two-sided. Nearest-member alone is single-link
# clustering, which chains: A resembles B, B resembles C, and the thread walks
# away from its own subject one hop at a time. Requiring the article to also sit
# near the thread's centroid (at a slightly softer bar, since a centroid is an
# average and averages are further from everything) anchors it to what the
# thread is actually about.
CENTROID_MARGIN = 0.08

# No single outlet may carry more than this share of a thread at seed time. A
# story is by definition something more than one newsroom noticed. Two thirds,
# not a half: the smallest legitimate thread is three articles from two outlets.
DOMINANT_SOURCE_SHARE = 0.67

# What two threads must have in common for the lower merge bar: this many
# key entities of these types. Products and tools are the vocabulary of a
# field, not the identity of a story; see ``merge_overlapping``.
MERGE_SHARED_IDENTITY_TYPES = ("threat_actor", "malware", "cve")
MERGE_SHARED_ENTITIES = 2

# An entity linked to more than this share of the window's articles is not
# identity, it is background. "Linux" sits on 16% of a three-week window and
# "Windows" on 15%; a thread held together by one of those is held together by
# nothing. Measured against the window rather than hardcoded, because which
# names are ambient depends on the feed set.
AMBIENT_ENTITY_SHARE = 0.02

# Below this many articles in the window, prevalence is noise rather than
# evidence: on a young install every entity looks ambient, and stripping them
# leaves the join rules with no identity signal at all.
AMBIENT_MIN_WINDOW = 200

# Thread size past which similarity alone stops being enough to join. Large
# threads have broad vocabulary and attract unrelated coverage; a shared actor,
# malware family, CVE, product or technique is required instead.
ENTITY_REQUIRED_ABOVE = 12

# A recurring roundup — "CISA adds ownCloud, Linux Kernel and JFrog flaws to
# KEV" — is entity-dense and entity-disjoint: each installment carries half a
# dozen CVEs and products, and almost none of them are the ones the last
# installment carried. One incidental overlap is enough to clear the shared-
# entity bar, so without this check the installments joined into one "story"
# that was really ownCloud, PaperCut, Cisco, Citrix, Fortinet and RouterOS.
# Density is what makes the test safe: a thread whose articles name nothing
# extractable (a breach with no named actor) never trips it.
ROUNDUP_MIN_ENTITIES = 4
ROUNDUP_MIN_OVERLAP = 0.25
# At seed time the same shape is measured across the whole candidate set: if
# the members are entity-dense and no single entity reaches this share of them,
# they are installments of a format rather than coverage of one event.
ROUNDUP_SEED_SHARE = 0.4

# A digest names far more things than any one story does, and shares only a few
# of them with the thread its lead item resembles: Risky Bulletin names 41
# entities and shares 5 with the story it was filed under. The roundup test
# above cannot see that, because it divides by the smaller side and a thread
# keeps only 12 key entities. So an article this entity-dense must share this
# share of *its own* entities with the thread. 7% of threaded articles name 15
# or more entities, and most of those are long technical reports about one
# subject, which clear the share easily.
DIGEST_MIN_ENTITIES = 15
DIGEST_MIN_OVERLAP = 0.15

# Digests that say so in the headline. They never join or seed a thread: the
# embedding covers the title and the opening of the body, which for a digest is
# its lead item only, so it lands in whichever story that item belongs to.
DIGEST_TITLE_RE = (
    r"(week in review|weekly (recap|roundup|round-up|update|summary|bulletin|digest|wrap)|this week in"
    r"|\mroundup\M|round-up|newsletter|risky bulletin|month in review|daily (recap|brief|digest)"
    r"|\mdigest\M|top stories|news wrap)"
)

# A re-report repeats an article within days. The same similarity weeks later
# is a new article about the same subject: two Chrome zero-day releases a month
# apart sit at 0.99 cosine.
ECHO_MAX_DAYS = 3

# Entity types that say which event an article is about. A product, a tool or a
# technique is shared by unrelated stories; an actor, a malware family or a CVE
# rarely is.
STRONG_IDENTITY_TYPES = ("threat_actor", "malware", "cve")

# Publisher advisory rows. AusCERT files one "package: CVSS (Max): 7.5" bulletin
# per package and Red Hat one RHSA-YYYY:NNNNN erratum per build — 16% of a
# three-week window between them. They clear the body floor comfortably (a Red
# Hat erratum runs to 20k characters of boilerplate) and sit at 0.9+ cosine to
# each other on that boilerplate alone, which is how six unrelated errata ended
# up folded into one "story". They are rows about a package version, not
# coverage of an event.
#
# NVD ("CVE-2026-126166: A improper neutralization..."), ZDI ("ZDI-26-786: ...")
# and Siemens ("SSA-242944 V1.0: ...") rows are the same shape with a different
# prefix. NVD is also the mirror of every vendor's own PSIRT page, so a vendor
# drop of thirty advisories arrived as thirty pairs from "two outlets" and
# seeded a thread per CWE family — four Fortinet "stories" in one pass, none of
# them covered by anyone.
BULLETIN_TITLE_RE = (
    r"(CVSS \(Max\)|^(RHSA|RHBA|RHEA)-[0-9]{4}:"
    r"|^(CVE-[0-9]{4}-[0-9]{4,}|ZDI-[0-9]{2}-[0-9]+|SSA-[0-9]+( V[0-9.]+)?):)"
)


def _knob(key: str, default: float) -> float:
    try:
        value = settings.get(key)
        return float(default if value is None else value)
    except (TypeError, ValueError):
        return default


# " ... - BleepingComputer", " ... | The Record": syndication and Google News
# staple the outlet onto the headline. A thread is named after the story, not
# after whichever newsroom happened to file first, so the tail comes off.
_OUTLET_SUFFIX_RE = re.compile(r"\s+[-|–—]\s+[^-|–—]{2,40}$")
_TITLE_MIN_AFTER_STRIP = 25


def thread_title(raw: str | None) -> str:
    """The name a thread takes from its opening article."""
    title = re.sub(r"\s+", " ", (raw or "").strip())
    stripped = _OUTLET_SUFFIX_RE.sub("", title)
    if len(stripped) >= _TITLE_MIN_AFTER_STRIP and not stripped.endswith((".", "?", "!", ":")):
        title = stripped
    return title[:500] or "Untitled story"


def slugify(value: str, max_len: int = 80) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", (value or "").lower()).strip("-")
    return slug[:max_len].rstrip("-") or "thread"


async def _unique_slug(db: AsyncSession, base: str) -> str:
    slug = slugify(base)
    taken = set(
        (
            await db.execute(
                # Addresses stories used to have are taken too: they still open those stories.
                text(
                    "SELECT slug FROM story_threads WHERE slug = :s OR slug LIKE :p "
                    "UNION SELECT slug FROM story_thread_slugs WHERE slug = :s OR slug LIKE :p"
                ),
                {"s": slug, "p": f"{slug}-%"},
            )
        )
        .scalars()
        .all()
    )
    if slug not in taken:
        return slug
    for n in range(2, 100):
        candidate = f"{slug}-{n}"
        if candidate not in taken:
            return candidate
    return f"{slug}-{uuid.uuid4().hex[:6]}"


async def retitle_slug(db: AsyncSession, thread_id: uuid.UUID, title: str) -> str | None:
    """Make the thread's address follow its title. Returns the new slug, or None when it already fits.

    A thread is addressed by the slug made from its opening headline until a
    title is written for it. The old slug goes to ``story_thread_slugs`` so a
    link made under it still opens the thread, and the Threats board's
    decision on the story (keyed by slug) moves with it.
    """
    old = (await db.execute(text("SELECT slug FROM story_threads WHERE id = :t"), {"t": thread_id})).scalar()
    base = slugify(title)
    # The suffixes _unique_slug adds (a number, or six hex characters as a last resort) still fit.
    if old is None or old == base or re.fullmatch(re.escape(base) + r"-(\d+|[0-9a-f]{6})", old):
        return None
    # A title that came back to one the thread had before takes that address again.
    await db.execute(
        text("DELETE FROM story_thread_slugs WHERE thread_id = :t AND slug = :s"), {"t": thread_id, "s": base}
    )
    new = await _unique_slug(db, title)
    await db.execute(
        text(
            "INSERT INTO story_thread_slugs (slug, thread_id) VALUES (:s, :t) "
            "ON CONFLICT (slug) DO UPDATE SET thread_id = EXCLUDED.thread_id"
        ),
        {"s": old, "t": thread_id},
    )
    await db.execute(text("UPDATE story_threads SET slug = :s WHERE id = :t"), {"s": new, "t": thread_id})
    await db.execute(
        text(
            """
            UPDATE threat_board_state SET entity_key = :new
            WHERE entity_type = 'story' AND entity_key = :old
              AND NOT EXISTS (
                  SELECT 1 FROM threat_board_state x WHERE x.entity_type = 'story' AND x.entity_key = :new
              )
            """
        ),
        {"new": new, "old": old},
    )
    return new


async def ambient_entities(
    db: AsyncSession,
    cutoff: datetime,
    max_share: float = AMBIENT_ENTITY_SHARE,
    min_window: int = AMBIENT_MIN_WINDOW,
    min_body: int = 0,
) -> set:
    """Entities too common in the window to mean anything as a shared identity.

    Both sides of the share are counted over the articles a pass can thread
    (``min_body`` long, not a bulletin row). Template rows are most of a
    window, so counting them too would set the ceiling far too high.
    """
    # The eligible articles are found once and the junction counts run over
    # their ids, so each article's text is read once, not once per linked entity.
    ids = list(
        (
            await db.execute(
                text(
                    """
                    SELECT e.id FROM entries e
                    JOIN entry_embeddings ee ON ee.entry_id = e.id
                    WHERE e.published_at >= :cutoff
                      AND length(COALESCE(e.content_text, e.summary, '')) >= :min_body
                      AND e.title !~* :bulletin_re
                    """
                ),
                {"cutoff": cutoff, "min_body": min_body, "bulletin_re": BULLETIN_TITLE_RE},
            )
        )
        .scalars()
        .all()
    )
    if len(ids) < min_window:
        return set()
    ceiling = max(3, int(len(ids) * max_share))
    ambient: set[tuple[str, str]] = set()
    for etype, table, column in IDENTITY_JUNCTIONS:
        rows = await db.execute(
            text(  # noqa: S608 — table/column come from the module-level constant above
                f"""
                SELECT j.{column} AS entity_id, COUNT(*) AS n
                FROM {table} j
                WHERE j.entry_id = ANY(:ids)
                GROUP BY 1
                HAVING COUNT(*) > :ceiling
                """
            ),
            {"ids": ids, "ceiling": ceiling},
        )
        for entity_id, _ in rows.all():
            ambient.add((etype, str(entity_id)))
    return ambient


async def entry_entities(db: AsyncSession, entry_ids: list[uuid.UUID]) -> dict[uuid.UUID, set[tuple[str, str]]]:
    """(entity_type, entity_id) sets per entry, across the identity junctions."""
    out: dict[uuid.UUID, set[tuple[str, str]]] = defaultdict(set)
    if not entry_ids:
        return out
    for etype, table, column in IDENTITY_JUNCTIONS:
        rows = await db.execute(
            text(f"SELECT entry_id, {column} AS entity_id FROM {table} WHERE entry_id = ANY(:ids)"),  # noqa: S608
            {"ids": entry_ids},
        )
        for entry_id, entity_id in rows.all():
            out[entry_id].add((etype, str(entity_id)))
    return out


async def _candidate_entries(
    db: AsyncSession, cutoff: datetime, limit: int, min_body: int, gap_days: int, new_only: bool = False
) -> list[dict]:
    """Embedded, unthreaded entries in the window — never-looked-at ones first.

    Oldest first *within* each half is load-bearing: a story's first article has
    to be present to seed the thread the later waves join, and it is also the
    "who published first" answer the spine reports.

    Never-looked-at first is what keeps the queue current. Entries inside the
    gap window are re-offered on every pass (the story they belong to may not
    have broken yet), and once that set outgrows ``limit`` a plain
    published_at ordering spends the whole budget re-examining the same
    five-day-old articles: measured on the live corpus, 494 of 500 candidates
    had already been checked and the newest one the sweep could reach was three
    days older than the newest unthreaded article. Today's pile — the thing the
    queue exists to fold — was never looked at until it was too old to fold.

    ``min_body`` excludes template rows — "kubernetes: CVSS (Max): None" and its
    thousand siblings. Their embeddings encode the bulletin format rather than
    any subject, so they sit at 0.8 cosine to everything and glue unrelated
    stories together. They are database rows, not articles; 41% of the window is
    made of them. ``BULLETIN_TITLE_RE`` catches the ones long enough to clear
    the floor anyway.

    ``new_only`` drops the re-offers and returns never-checked entries only: the
    quick pass that runs after each embedding sweep, so a new article joins its
    story within minutes instead of waiting for the full sweep.
    """
    new_only_clause = "AND ee.threaded_checked_at IS NULL" if new_only else ""
    rows = await db.execute(
        text(
            f"""
            SELECT e.id, e.title, e.url, e.feed_id, e.published_at
            FROM entries e
            JOIN entry_embeddings ee ON ee.entry_id = e.id
            LEFT JOIN story_thread_entries ste ON ste.entry_id = e.id
            WHERE ste.entry_id IS NULL
              AND e.published_at IS NOT NULL
              AND e.published_at >= :cutoff
              AND length(COALESCE(e.content_text, e.summary, '')) >= :min_body
              AND e.title !~* :bulletin_re
              AND e.title !~* :digest_re
              AND (
                    ee.threaded_checked_at IS NULL
                    -- Still inside its own gap window: the story it belongs to
                    -- may not have broken yet, so keep re-offering it.
                    OR e.published_at >= now() - make_interval(days => :gap_days)
              )
              {new_only_clause}
            -- Never-checked entries first, then oldest-first within each half:
            -- re-checks must never crowd out an article nothing has looked at.
            ORDER BY (ee.threaded_checked_at IS NOT NULL), e.published_at ASC
            LIMIT :limit
            """
        ),
        {
            "cutoff": cutoff,
            "limit": limit,
            "min_body": min_body,
            "gap_days": gap_days,
            "bulletin_re": BULLETIN_TITLE_RE,
            "digest_re": DIGEST_TITLE_RE,
        },
    )
    return [dict(r) for r in rows.mappings().all()]


async def _nearest_threads(
    db: AsyncSession,
    entry: dict,
    dormant_cutoff: datetime,
    gap_cutoff: datetime,
    source_key: str,
    span_cutoff: datetime,
) -> list[dict]:
    """Open threads nearest this entry, with the two facts the join rules need.

    ``same_source_members`` is how many of the thread's articles come from the
    same outlet as this one: a publisher restating its own house format is the
    single loudest false positive in the corpus (two weeks of ZDI advisories
    sit at 0.81 cosine to each other while describing unrelated bugs).
    """
    rows = await db.execute(
        text(
            """
            SELECT t.id, t.key_entities, t.last_seen, t.entry_count,
                   1 - (t.centroid <=> ee.embedding) AS similarity,
                   (SELECT COUNT(*) FROM story_thread_entries s2
                    WHERE s2.thread_id = t.id AND s2.source_key = :source_key) AS same_source_members
            FROM story_threads t
            JOIN entry_embeddings ee ON ee.entry_id = :entry_id
            WHERE t.centroid IS NOT NULL
              AND t.status = 'open'
              AND (t.last_seen IS NULL OR t.last_seen >= :dormant_cutoff)
              AND (t.last_seen IS NULL OR t.last_seen >= :gap_cutoff)
              -- A story has a length. Past it, more coverage of the subject
              -- starts a new story.
              AND (t.first_seen IS NULL OR t.first_seen >= :span_cutoff)
            ORDER BY t.centroid <=> ee.embedding
            LIMIT :fanout
            """
        ),
        {
            "entry_id": entry["id"],
            "dormant_cutoff": dormant_cutoff,
            "gap_cutoff": gap_cutoff,
            "source_key": source_key,
            "span_cutoff": span_cutoff,
            "fanout": THREAD_FANOUT,
        },
    )
    return [dict(r) for r in rows.mappings().all()]


async def _nearest_unthreaded(
    db: AsyncSession, entry_id: uuid.UUID, cutoff: datetime, ceiling: datetime, min_body: int
) -> list[dict]:
    """Unthreaded neighbors within a gap window either side of the anchor.

    Bounded in both directions, not just the past: a story is bursty, and the
    same burstiness that stops an article joining a three-week-old thread has to
    stop three articles three weeks apart from seeding one together.
    """
    rows = await db.execute(
        text(
            """
            WITH anchor AS (SELECT embedding FROM entry_embeddings WHERE entry_id = :entry_id)
            SELECT e.id, e.title, e.url, e.feed_id, e.published_at,
                   1 - (ee.embedding <=> anchor.embedding) AS similarity
            FROM entry_embeddings ee
            JOIN entries e ON e.id = ee.entry_id
            CROSS JOIN anchor
            LEFT JOIN story_thread_entries ste ON ste.entry_id = e.id
            WHERE ste.entry_id IS NULL
              AND e.id <> :entry_id
              AND e.published_at IS NOT NULL
              AND e.published_at >= :cutoff
              AND e.published_at <= :ceiling
              AND length(COALESCE(e.content_text, e.summary, '')) >= :min_body
              AND e.title !~* :bulletin_re
              AND e.title !~* :digest_re
            ORDER BY ee.embedding <=> anchor.embedding
            LIMIT :fanout
            """
        ),
        {
            "entry_id": entry_id,
            "cutoff": cutoff,
            "ceiling": ceiling,
            "fanout": SEED_FANOUT,
            "min_body": min_body,
            "bulletin_re": BULLETIN_TITLE_RE,
            "digest_re": DIGEST_TITLE_RE,
        },
    )
    return [dict(r) for r in rows.mappings().all()]


async def _closest_member(db: AsyncSession, thread_id: uuid.UUID, entry_id: uuid.UUID) -> dict | None:
    """The thread's single most similar article to this entry.

    This — not the centroid — is what decides a join. A centroid is an average,
    and the average of a twenty-article thread is a vector for "vulnerability
    news", which then attracts every vulnerability article in the corpus. On the
    first pass one thread absorbed 103 articles across three weeks that way. Asking
    "is this article close to a specific article already in the story" is a
    claim that survives the thread getting bigger; the centroid is kept only to
    retrieve candidates cheaply.
    """
    rows = await db.execute(
        text(
            """
            WITH anchor AS (SELECT embedding FROM entry_embeddings WHERE entry_id = :entry_id)
            SELECT ste.entry_id, 1 - (ee.embedding <=> anchor.embedding) AS similarity,
                   (SELECT e.published_at FROM entries e WHERE e.id = ste.entry_id) AS published_at
            FROM story_thread_entries ste
            JOIN entry_embeddings ee ON ee.entry_id = ste.entry_id
            CROSS JOIN anchor
            WHERE ste.thread_id = :thread_id AND ste.role <> 'echo'
            ORDER BY ee.embedding <=> anchor.embedding
            LIMIT 1
            """
        ),
        {"thread_id": thread_id, "entry_id": entry_id},
    )
    row = rows.mappings().first()
    return dict(row) if row else None


async def _add_member(
    db: AsyncSession,
    thread_id: uuid.UUID,
    entry: dict,
    similarity: float,
    role: str,
    duplicate_of: uuid.UUID | None = None,
) -> None:
    await db.execute(
        text(
            """
            INSERT INTO story_thread_entries
                (id, thread_id, entry_id, role, similarity, duplicate_of_entry_id, source_key)
            VALUES (:id, :thread_id, :entry_id, :role, :similarity, :duplicate_of, :source_key)
            ON CONFLICT (entry_id) DO NOTHING
            """
        ),
        {
            "id": uuid.uuid4(),
            "thread_id": thread_id,
            "entry_id": entry["id"],
            "role": role,
            "similarity": float(similarity),
            "duplicate_of": duplicate_of,
            "source_key": _source_key(entry.get("url"), entry.get("feed_id"))[:255],
        },
    )
    await emit_event(
        db,
        "thread.entry_added",
        entry_id=entry["id"],
        subject_type="thread",
        subject_id=thread_id,
        audience="feed",
        feed_id=entry.get("feed_id"),
        payload={"role": role},
    )


async def refresh_thread(db: AsyncSession, thread_id: uuid.UUID) -> None:
    """Recompute a thread's centroid, counts, dates and key entities from members."""
    await db.execute(
        text(
            """
            UPDATE story_threads t SET
                centroid = m.centroid,
                entry_count = m.entry_count,
                source_count = m.source_count,
                echo_count = m.echo_count,
                first_seen = m.first_seen,
                last_seen = m.last_seen,
                updated_at = now()
            FROM (
                SELECT AVG(ee.embedding) AS centroid,
                       COUNT(*) AS entry_count,
                       COUNT(DISTINCT ste.source_key) AS source_count,
                       COUNT(*) FILTER (WHERE ste.role = 'echo') AS echo_count,
                       MIN(e.published_at) AS first_seen,
                       MAX(e.published_at) AS last_seen
                FROM story_thread_entries ste
                JOIN entries e ON e.id = ste.entry_id
                JOIN entry_embeddings ee ON ee.entry_id = ste.entry_id
                WHERE ste.thread_id = :thread_id
            ) m
            WHERE t.id = :thread_id
            """
        ),
        {"thread_id": thread_id},
    )
    # Peak day: the day the story was loudest, used by the spine. Emit
    # thread.peaked when the peak day moves later.
    peak_row = (
        await db.execute(
            text(
                """
                UPDATE story_threads t SET peak_at = (
                    SELECT date_trunc('day', e.published_at)
                    FROM story_thread_entries ste
                    JOIN entries e ON e.id = ste.entry_id
                    WHERE ste.thread_id = :thread_id AND e.published_at IS NOT NULL
                    GROUP BY 1
                    ORDER BY COUNT(*) DESC, 1 ASC
                    LIMIT 1
                )
                FROM (SELECT peak_at AS old_peak FROM story_threads WHERE id = :thread_id) prior
                WHERE t.id = :thread_id
                RETURNING prior.old_peak, t.peak_at, t.title, t.slug
                """
            ),
            {"thread_id": thread_id},
        )
    ).first()
    if peak_row is not None and peak_row[1] is not None and peak_row[0] is not None and peak_row[1] > peak_row[0]:
        from app.services.ai_runs import thread_app_url

        await emit_event(
            db,
            "thread.peaked",
            subject_type="thread",
            subject_id=str(thread_id),
            # Every signed-in user can read every thread (GET /api/threads).
            audience="all",
            payload={
                "title": peak_row[2],
                "app_url": thread_app_url(peak_row[3]),
                "peak_at": peak_row[1].isoformat(),
                "previous_peak_at": peak_row[0].isoformat(),
            },
        )
    await _refresh_key_entities(db, thread_id)


async def _refresh_key_entities(db: AsyncSession, thread_id: uuid.UUID) -> None:
    member_ids = list(
        (
            await db.execute(
                text("SELECT entry_id FROM story_thread_entries WHERE thread_id = :t"),
                {"t": thread_id},
            )
        )
        .scalars()
        .all()
    )
    if not member_ids:
        return
    counts: Counter[tuple[str, str]] = Counter()
    for entities in (await entry_entities(db, member_ids)).values():
        counts.update(entities)
    top = counts.most_common(12)
    labels = await _entity_labels(db, [key for key, _ in top])
    payload = [
        {"entity_type": etype, "entity_id": eid, "label": labels.get((etype, eid), ""), "count": count}
        for (etype, eid), count in top
        if labels.get((etype, eid))
    ]
    await db.execute(
        text("UPDATE story_threads SET key_entities = CAST(:payload AS jsonb) WHERE id = :t"),
        {"payload": json.dumps(payload), "t": thread_id},
    )


_LABEL_SOURCES: dict[str, tuple[str, str]] = {
    "threat_actor": ("threat_actors", "name"),
    "malware": ("malware_families", "name"),
    "tool": ("tools", "name"),
    "cve": ("cves", "cve_id"),
    "product": ("products", "name"),
    "ttp": ("ttps", "technique_id"),
}


async def _entity_labels(db: AsyncSession, keys: list[tuple[str, str]]) -> dict[tuple[str, str], str]:
    out: dict[tuple[str, str], str] = {}
    by_type: dict[str, list[str]] = defaultdict(list)
    for etype, eid in keys:
        by_type[etype].append(eid)
    for etype, ids in by_type.items():
        table, column = _LABEL_SOURCES[etype]
        rows = await db.execute(
            text(f"SELECT id, {column} AS label FROM {table} WHERE id = ANY(CAST(:ids AS uuid[]))"),  # noqa: S608
            {"ids": ids},
        )
        for row_id, label in rows.all():
            out[(etype, str(row_id))] = label
    return out


def _is_roundup_join(entry_ents: set, thread_ents: set) -> bool:
    """True when both sides name plenty of things and agree on almost none.

    The shared-entity bar asks "is there one thing in common", which a KEV
    roundup clears by accident: two installments a week apart happen to list the
    same Citrix flaw among six unrelated ones each. Judging the overlap as a
    *proportion* separates "the same subject, described twice" from "two
    catalogs that intersect once".
    """
    if len(entry_ents) < ROUNDUP_MIN_ENTITIES or len(thread_ents) < ROUNDUP_MIN_ENTITIES:
        return False
    shared = len(entry_ents & thread_ents)
    return shared / min(len(entry_ents), len(thread_ents)) < ROUNDUP_MIN_OVERLAP


def _is_digest_join(entry_ents: set, thread_ents: set) -> bool:
    """True when an entity-dense article shares too little of itself with the thread.

    Measured against the article's own entities, not the smaller side: see
    ``DIGEST_MIN_ENTITIES``.
    """
    if len(entry_ents) < DIGEST_MIN_ENTITIES:
        return False
    return len(entry_ents & thread_ents) / len(entry_ents) < DIGEST_MIN_OVERLAP


def _of_types(ents: set, types: tuple[str, ...]) -> set:
    return {e for e in ents if e[0] in types}


def _different_vulnerability(entry_ents: set, thread_ents: set) -> bool:
    """Both sides name CVEs and none in common, with no actor or malware shared.

    Two vulnerability stories about one product read alike (separate Chrome
    releases sit at 0.99 cosine) and share the product, so similarity and the
    shared-entity bar both pass. The CVE is what tells them apart.
    """
    entry_cves = _of_types(entry_ents, ("cve",))
    thread_cves = _of_types(thread_ents, ("cve",))
    if not entry_cves or not thread_cves or entry_cves & thread_cves:
        return False
    return not (_of_types(entry_ents, ("threat_actor", "malware")) & thread_ents)


def _is_echo(
    similarity: float,
    dup_sim: float,
    entry_ents: set,
    original_ents: set,
    thread_ents: set,
    entry_published: datetime | None,
    original_published: datetime | None,
) -> bool:
    """A re-report: near-identical to an earlier article, days apart at most, naming no new actor, malware or CVE.

    Judged against the article it repeats, not the thread's key entities: in a
    big story almost every article names something outside those. Products,
    tools and techniques are left out of "new": the extractor finds a different handful
    of them in two copies of the same report.
    """
    if similarity < dup_sim:
        return False
    if entry_published and original_published:
        if abs(entry_published - original_published) > timedelta(days=ECHO_MAX_DAYS):
            return False
    known = original_ents | thread_ents
    return not _of_types(entry_ents - known, STRONG_IDENTITY_TYPES)


def _is_roundup_seed(member_entities: list[set]) -> bool:
    """The same test across a candidate seed set, before a thread exists.

    Only applies when most of the set is entity-dense. A story whose articles
    name nothing extractable — a breach with no named actor, malware or CVE —
    has no entities to agree on and must still be allowed to seed.
    """
    if not member_entities:
        return False
    dense = sum(1 for ents in member_entities if len(ents) >= ROUNDUP_MIN_ENTITIES)
    if dense * 2 < len(member_entities):
        return False
    counts: Counter = Counter()
    for ents in member_entities:
        counts.update(ents)
    best = max(counts.values(), default=0)
    return best / len(member_entities) < ROUNDUP_SEED_SHARE


def _cap_by_source(anchor: dict, neighbors: list[dict]) -> list[dict]:
    """Drop neighbors past ``SAME_SOURCE_LIMIT`` articles from one outlet.

    The dominance ratio alone lets a four-and-six split seed a ten-article
    "story" from two mirrors of the same advisory feed. Neighbors arrive in
    similarity order, so the ones kept are the closest the outlet filed.
    """
    seen: Counter = Counter({_source_key(anchor.get("url"), anchor.get("feed_id")): 1})
    kept: list[dict] = []
    for neighbor in neighbors:
        key = _source_key(neighbor.get("url"), neighbor.get("feed_id"))
        if seen[key] >= SAME_SOURCE_LIMIT:
            continue
        seen[key] += 1
        kept.append(neighbor)
    return kept


async def _create_thread(db: AsyncSession, origin: dict) -> uuid.UUID:
    thread_id = uuid.uuid4()
    title = thread_title(origin.get("title"))
    slug = await _unique_slug(db, title)
    await db.execute(
        text(
            """
            INSERT INTO story_threads (id, slug, title, status, entry_count, source_count, echo_count)
            VALUES (:id, :slug, :title, 'open', 0, 0, 0)
            """
        ),
        {"id": thread_id, "slug": slug, "title": title},
    )
    # An INSERT statement, not an ORM object: the created-rows hook
    # (app/models/outbox_hooks.py) does not see it.
    await emit_event(
        db,
        "thread.created",
        subject_type="thread",
        subject_id=thread_id,
        audience="all",
        payload={"title": title, "slug": slug},
    )
    return thread_id


async def merge_overlapping(
    db: AsyncSession, rounds: int = 3, touched: set | None = None, ambient: set | None = None
) -> int:
    """Fold threads that turn out to be the same story into one. Returns merges.

    Incremental clustering splits: two outlets break the same story hours apart,
    neither article is close enough to the other's seed set at the time, and the
    corpus ends up with "StyleSmuggler: Unpatched Magento Zero-Day" and
    "Unpatched Magento and Adobe Commerce Zero-Day Exploited" as separate
    threads. Their centroids sit at 0.94 once both have a few members, so the
    split is trivially visible after the fact even though it was not visible
    during assignment.

    Merging requires overlapping (or adjacent) time ranges as well as centroid
    similarity: the same subject a month apart is a sequel, not a continuation.

    The bar sits at the join rules' no-entity level (0.90), not above it, on
    purpose. The join rules refuse an entity-less article once a thread is
    large, and the wave that article belongs to then seeds beside the thread it
    continues; the two centroids land around 0.91 (the fridge-sabotage story's
    CISA-warning wave against its first wave), which a 0.92 bar would leave
    split for good.

    A chapter-sized thread that shares two identity entities with a bigger one
    gets the lower bar, ``thread_merge_similarity_shared_entity``, the way an
    article sharing an entity gets the lower join bar. The commonest leftover
    split is a new chapter of a story: its first article misses the join bar
    by a hair ("France blames Iran" against the fridge-attack reports: 0.839 to
    a 0.84 bar), seeds its own thread, and the next nine outlets join that
    nearer thread. The two centroids then sit at 0.87 with the same actors and
    CVE on both sides: a continuation with a new vocabulary, not a second
    story.

    The three guards on that lower bar each come from a replay of forty days
    of production articles. Only actors, malware and CVEs count as shared
    (``MERGE_SHARED_IDENTITY_TYPES``): products let one AI-abuse thread
    swallow thirteen unrelated stories through "Microsoft 365" and "Telegram",
    which sit under the ambient cutoff but identify no particular story. Two shared
    entities are required (``MERGE_SHARED_ENTITIES``): one CVE in common is a
    mention, and it let a PHP thread absorb the Node.js security release that
    mentioned it. And the thread being folded must still be under
    ``ENTITY_REQUIRED_ABOVE`` articles: past that it is a story in its own
    right, and two stories that drifted together over weeks stay separate.
    Ambient entities do not count, for the reason they do not count at join
    time.
    """
    threshold = _knob("thread_merge_similarity", 0.90)
    shared_threshold = _knob("thread_merge_similarity_shared_entity", 0.85)
    gap_days = int(_knob("thread_gap_days", 7))
    span_days = int(_knob("thread_max_span_days", 30))
    if ambient is None:
        window_days = int(_knob("thread_window_days", 21))
        ambient = await ambient_entities(
            db,
            datetime.now(UTC) - timedelta(days=window_days),
            min_body=int(_knob("thread_min_body_chars", 400)),
        )
    ambient_keys = sorted(f"{etype}:{eid}" for etype, eid in ambient)
    merged = 0
    # Pairs the centroid test offered and the checks below refused. Without
    # this the query would offer the same closest pair every round.
    refused: list[str] = []

    # A refused pair does not use up a round, within reason.
    for _ in range(rounds * 8):
        if merged >= rounds:
            break
        pair = (
            (
                await db.execute(
                    text(
                        """
                    SELECT a.id AS keep_id, b.id AS drop_id,
                           a.key_entities AS keep_entities, b.key_entities AS drop_entities,
                           a.entry_count AS keep_count, b.entry_count AS drop_count
                    FROM story_threads a
                    JOIN story_threads b
                      ON a.id <> b.id
                     AND a.status = 'open' AND b.status = 'open'
                     AND a.centroid IS NOT NULL AND b.centroid IS NOT NULL
                     AND (a.entry_count, a.id::text) > (b.entry_count, b.id::text)
                     AND 1 - (a.centroid <=> b.centroid) >= CASE WHEN b.entry_count < :chapter_max AND (
                            -- Identity entities keyed on both sides, ambient ones aside.
                            SELECT COUNT(*)
                            FROM jsonb_array_elements(COALESCE(a.key_entities, '[]'::jsonb)) ka
                            JOIN jsonb_array_elements(COALESCE(b.key_entities, '[]'::jsonb)) kb
                              ON ka->>'entity_type' = kb->>'entity_type'
                             AND ka->>'entity_id' = kb->>'entity_id'
                            WHERE ka->>'entity_type' = ANY(CAST(:identity_types AS text[]))
                              AND (ka->>'entity_type') || ':' || (ka->>'entity_id')
                                  <> ALL(CAST(:ambient AS text[]))
                         ) >= :min_shared
                         THEN CAST(:shared_threshold AS float) ELSE CAST(:threshold AS float) END
                     AND b.first_seen <= a.last_seen + make_interval(days => :gap_days)
                     AND a.first_seen <= b.last_seen + make_interval(days => :gap_days)
                     -- The merged story must fit inside one story's length.
                     AND GREATEST(a.last_seen, b.last_seen) - LEAST(a.first_seen, b.first_seen)
                         <= make_interval(days => :span_days)
                     AND (a.id::text || ':' || b.id::text) <> ALL(CAST(:refused AS text[]))
                    ORDER BY a.centroid <=> b.centroid
                    LIMIT 1
                    """
                    ),
                    {
                        "threshold": threshold,
                        "shared_threshold": shared_threshold,
                        "chapter_max": ENTITY_REQUIRED_ABOVE,
                        "identity_types": list(MERGE_SHARED_IDENTITY_TYPES),
                        "min_shared": MERGE_SHARED_ENTITIES,
                        "ambient": ambient_keys,
                        "gap_days": gap_days,
                        "span_days": span_days,
                        "refused": refused,
                    },
                )
            )
            .mappings()
            .first()
        )
        if pair is None:
            break

        keep_id, drop_id = pair["keep_id"], pair["drop_id"]
        if _merge_refused(pair, ambient):
            refused.append(f"{keep_id}:{drop_id}")
            continue
        await db.execute(
            text("UPDATE story_thread_entries SET thread_id = :keep WHERE thread_id = :drop"),
            {"keep": keep_id, "drop": drop_id},
        )
        await _carry_reader_state(db, keep_id, drop_id)
        # The folded thread's address, and any it had before, now open the survivor.
        await db.execute(
            text("UPDATE story_thread_slugs SET thread_id = :keep WHERE thread_id = :drop"),
            {"keep": keep_id, "drop": drop_id},
        )
        await db.execute(
            text(
                "INSERT INTO story_thread_slugs (slug, thread_id) "
                "SELECT slug, :keep FROM story_threads WHERE id = :drop ON CONFLICT (slug) DO NOTHING"
            ),
            {"keep": keep_id, "drop": drop_id},
        )
        # The Threats board decision (keyed by slug) follows the story too. When
        # both halves have one, the survivor's stands and the other is removed.
        await db.execute(
            text(
                """
                UPDATE threat_board_state b SET entity_key = k.slug
                FROM story_threads k, story_threads d
                WHERE k.id = :keep AND d.id = :drop
                  AND b.entity_type = 'story' AND b.entity_key = d.slug
                  AND NOT EXISTS (
                      SELECT 1 FROM threat_board_state x WHERE x.entity_type = 'story' AND x.entity_key = k.slug
                  )
                """
            ),
            {"keep": keep_id, "drop": drop_id},
        )
        await db.execute(
            text(
                """
                DELETE FROM threat_board_state
                WHERE entity_type = 'story' AND entity_key = (SELECT slug FROM story_threads WHERE id = :drop)
                """
            ),
            {"drop": drop_id},
        )
        await db.execute(text("DELETE FROM story_threads WHERE id = :drop"), {"drop": drop_id})
        # One story, one opening article: whichever of the two came first.
        await db.execute(
            text(
                """
                UPDATE story_thread_entries SET role = 'beat'
                WHERE thread_id = :keep AND role = 'origin'
                """
            ),
            {"keep": keep_id},
        )
        await db.execute(
            text(
                """
                UPDATE story_thread_entries SET role = 'origin'
                WHERE id = (
                    SELECT ste.id FROM story_thread_entries ste
                    JOIN entries e ON e.id = ste.entry_id
                    WHERE ste.thread_id = :keep AND ste.role <> 'echo'
                    ORDER BY e.published_at ASC NULLS LAST
                    LIMIT 1
                )
                """
            ),
            {"keep": keep_id},
        )
        # The spine describes a member set that just changed.
        await db.execute(text("UPDATE story_threads SET narrative_hash = NULL WHERE id = :keep"), {"keep": keep_id})
        await refresh_thread(db, keep_id)
        await emit_event(
            db,
            "thread.merged",
            subject_type="thread",
            subject_id=keep_id,
            audience="all",
        )
        if touched is not None:
            # Every member of the survivor now belongs to a bigger story than
            # it was scored against.
            touched.add(keep_id)
        merged += 1

    return merged


async def promote_stronger_echoes(db: AsyncSession) -> list[uuid.UUID]:
    """Swap a re-report with the article it repeats when the re-report scores higher.

    Whichever of two near-identical articles arrives first is the listed one
    and the other is folded under it. A folded article is left out of the
    story's score and out of the timeline writer's input, so when the later
    copy is the stronger report (a 9.3 folded under a 6.8) the story is ranked
    and written from the weaker one. Scores are set after an article joins,
    which is why this runs on every pass and not at join time.

    The opening article is never folded: it is the answer to "who reported
    first". Returns the threads changed.
    """
    rows = (
        (
            await db.execute(
                text(
                    """
                    SELECT DISTINCT ON (o.id) s.thread_id, s.entry_id AS strong, o.entry_id AS weak
                    FROM story_thread_entries s
                    JOIN story_thread_entries o
                      ON o.entry_id = s.duplicate_of_entry_id AND o.thread_id = s.thread_id
                    JOIN story_threads t ON t.id = s.thread_id AND t.status = 'open'
                    JOIN entries se ON se.id = s.entry_id
                    JOIN entries oe ON oe.id = o.entry_id
                    WHERE s.role = 'echo' AND o.role = 'beat'
                      AND COALESCE(se.priority_raw, 0) > COALESCE(oe.priority_raw, 0)
                    ORDER BY o.id, se.priority_raw DESC, s.entry_id
                    """
                )
            )
        )
        .mappings()
        .all()
    )
    for row in rows:
        params = {"t": row["thread_id"], "strong": row["strong"], "weak": row["weak"]}
        # Other re-reports of the weaker article now repeat the stronger one.
        await db.execute(
            text(
                "UPDATE story_thread_entries SET duplicate_of_entry_id = :strong "
                "WHERE thread_id = :t AND duplicate_of_entry_id = :weak AND entry_id <> :strong"
            ),
            params,
        )
        await db.execute(
            text(
                "UPDATE story_thread_entries SET role = 'beat', duplicate_of_entry_id = NULL "
                "WHERE thread_id = :t AND entry_id = :strong"
            ),
            params,
        )
        await db.execute(
            text(
                "UPDATE story_thread_entries SET role = 'echo', duplicate_of_entry_id = :strong "
                "WHERE thread_id = :t AND entry_id = :weak"
            ),
            params,
        )
    return list({row["thread_id"] for row in rows})


def _key_entity_set(key_entities, ambient: set) -> set:
    return {(e.get("entity_type"), e.get("entity_id")) for e in (key_entities or [])} - ambient


def _merge_refused(pair, ambient: set) -> bool:
    """The checks an article faces when it joins, applied to a whole thread being folded in.

    Close centroids alone say two threads are about the same *kind* of thing
    (many stories about one tool, or weekly KEV additions), not the same story.

    Refused when the two threads are entity-dense and barely overlap (two
    catalogs), when they name different CVEs and share no actor or malware
    (two vulnerabilities in one product), or when the survivor is a large
    story and both name actors, malware or CVEs but none in common.

    The per-outlet limit is not applied here. A thread that exists was started
    by at least two outlets, so folding it in is not one publisher's series
    chaining, and refusing on outlet counts would leave real stories split in two.
    """
    keep_ents = _key_entity_set(pair["keep_entities"], ambient)
    drop_ents = _key_entity_set(pair["drop_entities"], ambient)
    if _is_roundup_join(drop_ents, keep_ents) or _different_vulnerability(drop_ents, keep_ents):
        return True
    if int(pair["keep_count"] or 0) >= ENTITY_REQUIRED_ABOVE:
        keep_strong = _of_types(keep_ents, STRONG_IDENTITY_TYPES)
        drop_strong = _of_types(drop_ents, STRONG_IDENTITY_TYPES)
        # A folded thread that names none (a wave of entity-less follow-ups)
        # has nothing to disagree with.
        if keep_strong and drop_strong and not (keep_strong & drop_strong):
            return True
    return False


async def _carry_reader_state(db: AsyncSession, keep_id: uuid.UUID, drop_id: uuid.UUID) -> None:
    """Move what analysts put on a folded thread onto the survivor.

    Stars and bookmarks are OR'd with any the analyst already has on the
    survivor, and the earlier of the two opened stamps is kept, so the "N new"
    count covers everything the analyst has not seen in either half. Tags move
    unless the survivor already carries the same assignment. Notes follow the
    story. Without this the delete below would cascade the states and tags
    away and leave the notes pointing at nothing. Public share links move
    too, so a link someone already sent keeps opening the story.
    """
    params = {"keep": keep_id, "drop": drop_id}
    await db.execute(
        text(
            """
            INSERT INTO user_thread_states (id, user_id, thread_id, last_opened_at, is_starred, is_bookmarked)
            SELECT gen_random_uuid(), user_id, :keep, last_opened_at, is_starred, is_bookmarked
            FROM user_thread_states WHERE thread_id = :drop
            ON CONFLICT (user_id, thread_id) DO UPDATE SET
                is_starred = user_thread_states.is_starred OR EXCLUDED.is_starred,
                is_bookmarked = user_thread_states.is_bookmarked OR EXCLUDED.is_bookmarked,
                last_opened_at = CASE
                    WHEN user_thread_states.last_opened_at IS NULL OR EXCLUDED.last_opened_at IS NULL THEN NULL
                    ELSE LEAST(user_thread_states.last_opened_at, EXCLUDED.last_opened_at)
                END
            """
        ),
        params,
    )
    await db.execute(
        text(
            """
            INSERT INTO thread_tags (id, thread_id, tag_id, user_id)
            SELECT gen_random_uuid(), :keep, tag_id, user_id FROM thread_tags WHERE thread_id = :drop
            ON CONFLICT ON CONSTRAINT uq_thread_tags_thread_tag_user DO NOTHING
            """
        ),
        params,
    )
    await db.execute(text("UPDATE notes SET thread_id = :keep WHERE thread_id = :drop"), params)
    await db.execute(text("UPDATE shared_threads SET thread_id = :keep WHERE thread_id = :drop"), params)


async def prune_threads(db: AsyncSession, since: datetime, limit: int = 200) -> dict:
    """Reconcile threads with a membership that changed underneath them.

    Feed retention and feed deletion cascade through ``story_thread_entries``,
    which leaves the thread itself holding counts, a centroid and a spine for
    articles that no longer exist. A thread left holding fewer than two members
    is not a story that lost an article, it is the residue of one. Threads
    created during this pass are exempt — they are mid-assembly.
    """
    dropped = (
        (
            await db.execute(
                text(
                    """
                    DELETE FROM story_threads t
                    WHERE t.created_at < :since
                      AND (SELECT COUNT(*) FROM story_thread_entries ste WHERE ste.thread_id = t.id) < 2
                    RETURNING t.id
                    """
                ),
                {"since": since},
            )
        )
        .scalars()
        .all()
    )

    stale = (
        (
            await db.execute(
                text(
                    """
                    SELECT t.id FROM story_threads t
                    JOIN LATERAL (
                        SELECT COUNT(*) AS n FROM story_thread_entries ste WHERE ste.thread_id = t.id
                    ) m ON true
                    WHERE m.n <> t.entry_count
                    LIMIT :limit
                    """
                ),
                {"limit": limit},
            )
        )
        .scalars()
        .all()
    )
    for thread_id in stale:
        await refresh_thread(db, thread_id)
    if stale:
        # The spine describes a member set that no longer exists as described.
        await db.execute(
            text("UPDATE story_threads SET narrative_hash = NULL WHERE id = ANY(:ids)"),
            {"ids": list(stale)},
        )
    return {"pruned": len(dropped), "reconciled": len(stale)}


async def assign_entries(db: AsyncSession, limit: int = 500, new_only: bool = False) -> dict:
    """One incremental pass: join, seed, or leave alone. Returns run stats.

    ``new_only`` limits the pass to entries no pass has looked at yet (see
    ``_candidate_entries``).
    """
    window_days = int(_knob("thread_window_days", 21))
    dormancy_days = int(_knob("thread_dormancy_days", 14))
    join_sim = _knob("thread_join_similarity", 0.84)
    join_sim_no_entity = _knob("thread_join_similarity_no_entity", 0.90)
    seed_sim = _knob("thread_seed_similarity", 0.84)
    dup_sim = _knob("thread_duplicate_similarity", 0.90)
    min_entries = int(_knob("thread_min_entries", 3))
    min_sources = int(_knob("thread_min_sources", 2))
    gap_days = int(_knob("thread_gap_days", 7))
    span_days = int(_knob("thread_max_span_days", 30))
    min_body = int(_knob("thread_min_body_chars", 400))

    now = datetime.now(UTC)
    cutoff = now - timedelta(days=window_days)
    dormant_cutoff = now - timedelta(days=dormancy_days)

    candidates = await _candidate_entries(db, cutoff, limit, min_body, gap_days, new_only=new_only)
    stats = {"considered": len(candidates), "joined": 0, "echoed": 0, "seeded": 0, "unthreaded": 0}
    if not candidates:
        return stats

    touched: set[uuid.UUID] = set()
    claimed_in_pass: set[uuid.UUID] = set()
    ambient = await ambient_entities(db, cutoff, min_body=min_body)
    entity_map = {
        entry_id: ents - ambient for entry_id, ents in (await entry_entities(db, [c["id"] for c in candidates])).items()
    }

    for entry in candidates:
        # A neighbor processed earlier in this same pass may already have taken
        # this entry into a seeded thread.
        if entry["id"] in claimed_in_pass:
            continue

        entry_ents = entity_map.get(entry["id"], set())
        entry_source = _source_key(entry.get("url"), entry.get("feed_id"))
        joined = False

        # A story is bursty. An article three weeks after the thread's last one
        # is a new story about an old subject, not the same story continuing.
        gap_cutoff = (entry["published_at"] or now) - timedelta(days=gap_days)
        span_cutoff = (entry["published_at"] or now) - timedelta(days=span_days)

        for thread in await _nearest_threads(db, entry, dormant_cutoff, gap_cutoff, entry_source, span_cutoff):
            thread_ents = _key_entity_set(thread.get("key_entities"), ambient)
            shared = entry_ents & thread_ents
            # Entity-dense on both sides but barely overlapping: a catalog,
            # not a continuation.
            if _is_roundup_join(entry_ents, thread_ents):
                continue
            # A digest: names a great deal and shares little of it.
            if _is_digest_join(entry_ents, thread_ents):
                continue
            # Another vulnerability in the same product.
            if _different_vulnerability(entry_ents, thread_ents):
                continue
            # One outlet's own back catalog. Past the cap it contributes
            # nothing further, not even as an echo: an echo exemption let six
            # unrelated Red Hat errata chain into one story.
            if int(thread["same_source_members"] or 0) >= source_limit(int(thread["entry_count"] or 0)):
                continue
            centroid_similarity = float(thread["similarity"] or 0)
            # Past this size a thread has accumulated enough vocabulary to look
            # similar to every article in its field, and its key entities are
            # mostly the field's tools and products. From here on only a shared
            # actor, malware family or CVE earns the lower bar; anything else
            # has to be near-identical to an article already in the story.
            if int(thread["entry_count"] or 0) >= ENTITY_REQUIRED_ABOVE:
                evidence = bool(_of_types(shared, STRONG_IDENTITY_TYPES))
            else:
                evidence = bool(shared)
            required = join_sim if evidence else join_sim_no_entity
            # The centroid test first: it needs no query, and it turns away
            # most candidates before the closest-article lookup.
            if centroid_similarity < required - CENTROID_MARGIN:
                continue
            closest = await _closest_member(db, thread["id"], entry["id"])
            similarity = float(closest["similarity"] or 0) if closest else 0.0
            if similarity < required:
                continue

            is_echo = False
            if similarity >= dup_sim:
                original_ents = (await entry_entities(db, [closest["entry_id"]])).get(closest["entry_id"], set())
                is_echo = _is_echo(
                    similarity,
                    dup_sim,
                    entry_ents,
                    original_ents - ambient,
                    thread_ents,
                    entry["published_at"],
                    closest["published_at"],
                )

            role, duplicate_of = ("echo", closest["entry_id"]) if is_echo else ("beat", None)

            await _add_member(db, thread["id"], entry, similarity, role, duplicate_of)
            claimed_in_pass.add(entry["id"])
            touched.add(thread["id"])
            stats["echoed" if role == "echo" else "joined"] += 1
            joined = True
            break

        if joined:
            continue

        # Nothing to continue — is this the start of something?
        anchor_at = entry["published_at"] or now
        seed_floor = anchor_at - timedelta(days=gap_days)
        seed_ceiling = anchor_at + timedelta(days=gap_days)
        nearby = await _nearest_unthreaded(db, entry["id"], max(cutoff, seed_floor), seed_ceiling, min_body)
        close = [n for n in nearby if n["id"] not in claimed_in_pass and float(n["similarity"] or 0) >= seed_sim]
        if len(close) + 1 < min_entries:
            # Too few neighbors to start a story, whatever they name.
            stats["unthreaded"] += 1
            continue
        member_ents = {
            entry_id: ents - ambient for entry_id, ents in (await entry_entities(db, [n["id"] for n in close])).items()
        }
        neighbors = _cap_by_source(
            entry,
            # A neighbor about a different vulnerability is a different story,
            # however alike the two read.
            [n for n in close if not _different_vulnerability(member_ents.get(n["id"], set()), entry_ents)],
        )
        members = [entry, *neighbors]
        source_counts = Counter(_source_key(m.get("url"), m.get("feed_id")) for m in members)
        # A publisher's own series clears every similarity bar there is, so the
        # seed gate is about independence, not closeness: enough distinct
        # outlets, and no single one carrying the thread on its own.
        dominant_share = max(source_counts.values()) / len(members)
        if len(members) < min_entries or len(source_counts) < min_sources or dominant_share > DOMINANT_SOURCE_SHARE:
            stats["unthreaded"] += 1
            continue

        # Entity-dense, entity-disjoint: installments of a format rather than
        # coverage of one event.
        if _is_roundup_seed([entry_ents, *(member_ents.get(n["id"], set()) for n in neighbors)]):
            stats["unthreaded"] += 1
            continue

        thread_id = await _create_thread(db, entry)
        await _add_member(db, thread_id, entry, 1.0, "origin")
        claimed_in_pass.add(entry["id"])
        for neighbor in neighbors:
            similarity = float(neighbor["similarity"] or 0)
            is_echo = _is_echo(
                similarity,
                dup_sim,
                member_ents.get(neighbor["id"], set()),
                entry_ents,
                set(),
                neighbor["published_at"],
                entry["published_at"],
            )
            await _add_member(
                db,
                thread_id,
                neighbor,
                similarity,
                "echo" if is_echo else "beat",
                entry["id"] if is_echo else None,
            )
            claimed_in_pass.add(neighbor["id"])
            stats["echoed" if is_echo else "joined"] += 1
        # Give the new thread its centroid now, not at the end of the pass.
        # ``_nearest_threads`` and ``merge_overlapping`` both skip threads
        # without one, so until this ran a thread seeded early in a pass was
        # invisible to every later candidate in the same pass: articles the
        # seed's fanout or source cap left behind could not join it and seeded
        # a sibling instead, and the sibling could not be merged either.
        await refresh_thread(db, thread_id)
        touched.add(thread_id)
        stats["seeded"] += 1

    stats["merged"] = await merge_overlapping(db, touched=touched, ambient=ambient)

    # Rescored since they joined: a re-report that now outscores its original takes its place.
    promoted = await promote_stronger_echoes(db)
    touched.update(promoted)
    stats["promoted"] = len(promoted)

    # Every candidate has now been looked at, threaded or not. Without this the
    # next pass re-offers the same articles and never reaches the rest of the
    # window.
    await db.execute(
        text("UPDATE entry_embeddings SET threaded_checked_at = now() WHERE entry_id = ANY(:ids)"),
        {"ids": [c["id"] for c in candidates]},
    )

    for thread_id in touched:
        await refresh_thread(db, thread_id)

    stats.update(await prune_threads(db, since=now))

    # Whose score is now out of date. An article is always scored before the
    # platform knows which story it belongs to, and a thread gaining a member
    # changes the outlet count every other member was scored against.
    stats["touched_thread_ids"] = [str(t) for t in touched]

    # A thread that went quiet stops competing for new articles, but keeps its
    # page and its history.
    quiet = (
        await db.execute(
            text(
                "UPDATE story_threads SET status = 'dormant', updated_at = now() "
                "WHERE status = 'open' AND last_seen IS NOT NULL AND last_seen < :cutoff "
                "RETURNING id, title, slug, entry_count, source_count, last_seen"
            ),
            {"cutoff": dormant_cutoff},
        )
    ).all()
    for row in quiet:
        await emit_event(
            db,
            "thread.went_dormant",
            subject_type="thread",
            subject_id=row.id,
            audience="all",
            payload={
                "title": row.title,
                "slug": row.slug,
                "entry_count": row.entry_count,
                "source_count": row.source_count,
                "last_seen": row.last_seen.isoformat() if row.last_seen else None,
            },
        )
    await db.commit()
    return stats


async def awaiting_thread_check(db: AsyncSession, entry_ids: list[uuid.UUID]) -> set[uuid.UUID]:
    """Which of ``entry_ids`` no story pass has looked at yet, but one will.

    An article is scored at ingest, before it is embedded and offered to the
    story pass, so for a few minutes a new article about a running story looks
    like a standalone one. Alerting on it then (the Android app checks every 15
    minutes) is one alert per article instead of one per story. These are the
    entries a consumer should wait on: unthreaded, not yet checked (or not yet
    embedded), and eligible for a pass at all — the same filters as
    ``_candidate_entries``, so a template row the pass never offers is never
    reported as waiting.
    """
    if not entry_ids:
        return set()
    from app.services.system_settings import get_setting

    # Through get_setting, not settings.get: this runs in the api, whose cache
    # may be cold, and a cold settings.get() silently reads the env default. It
    # also warms the cache the _knob reads below go through.
    if not await get_setting("embeddings_enabled", db):
        return set()
    rows = await db.execute(
        text(
            """
            SELECT e.id
            FROM entries e
            LEFT JOIN entry_embeddings ee ON ee.entry_id = e.id
            LEFT JOIN story_thread_entries ste ON ste.entry_id = e.id
            WHERE e.id = ANY(:ids)
              AND ste.entry_id IS NULL
              AND ee.threaded_checked_at IS NULL
              AND e.published_at IS NOT NULL
              AND e.published_at >= :cutoff
              AND length(COALESCE(e.content_text, e.summary, '')) >= :min_body
              AND e.title !~* :bulletin_re
            """
        ),
        {
            "ids": list(entry_ids),
            "cutoff": datetime.now(UTC) - timedelta(days=int(_knob("thread_window_days", 21))),
            "min_body": int(_knob("thread_min_body_chars", 400)),
            "bulletin_re": BULLETIN_TITLE_RE,
        },
    )
    return set(rows.scalars().all())


async def fold_by_thread(db: AsyncSession, entries: list) -> tuple[list, dict]:
    """Collapse articles that are the same story into one, carrying its coverage.

    A briefing over 30 articles where 8 of them are the same PaperCut story
    spends most of the model's attention — and most of the reader's — saying
    that story eight times. The model has no way to know they are one event; it
    sees eight titles. Threads already know, so the batch is folded before the
    prompt is built: one article per story, the strongest one, plus how many
    outlets carried it.

    Takes anything with ``id`` and ``priority_raw`` (ORM rows in both call
    sites). Returns the kept items in their original order and a coverage map
    keyed by the id of each representative. Items no thread holds pass through
    untouched and appear in neither map.
    """
    entry_ids = [e.id for e in entries]
    if not entry_ids:
        return entries, {}
    rows = (
        (
            await db.execute(
                text(
                    """
                SELECT ste.entry_id, ste.role, t.id AS thread_id, t.title, t.source_count
                FROM story_thread_entries ste
                JOIN story_threads t ON t.id = ste.thread_id
                WHERE ste.entry_id = ANY(:ids)
                """
                ),
                {"ids": entry_ids},
            )
        )
        .mappings()
        .all()
    )
    by_entry = {r["entry_id"]: dict(r) for r in rows}
    if not by_entry:
        return entries, {}

    groups: dict[tuple, list] = {}
    order: list[tuple] = []
    for entry in entries:
        row = by_entry.get(entry.id)
        key = ("thread", row["thread_id"]) if row else ("entry", entry.id)
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(entry)

    kept: list = []
    coverage: dict = {}
    for key in order:
        members = groups[key]
        # The story's strongest article represents it, and a folded re-report
        # never represents the story it re-reports.
        representative = max(
            members,
            key=lambda e: (by_entry.get(e.id, {}).get("role") != "echo", e.priority_raw or 0),
        )
        kept.append(representative)
        row = by_entry.get(representative.id)
        if row is None:
            continue  # no thread holds it, so it has no coverage entry
        coverage[representative.id] = {
            "thread_title": row["title"] or "",
            "outlet_count": int(row["source_count"] or 0),
            "also_reported_by": len(members) - 1,
        }
    return kept, coverage


# --------------------------------------------------------------------- reads


async def list_threads(
    db: AsyncSession,
    user_id: uuid.UUID,
    status: str = "open",
    limit: int = 40,
    q: str | None = None,
    starred: bool | None = None,
    bookmarked: bool | None = None,
    tag_id: uuid.UUID | None = None,
) -> list[dict]:
    """Threads for the reading surfaces, most recently active first.

    ``word_count`` is the sum of the members' word counts: the story's read
    time, which the read-time sorts place it by.

    ``top_score`` is the priority score of the best non-echo member, read or
    not, so reading an article never changes the story's score. ``top_raw`` is
    that member's raw signal sum, which the queue ranks by, and ``top_entry_id``
    is that member. ``top_unread_*`` describe the strongest unread non-echo
    member in a feed the reader can see (id, title, outlet, score): the article
    a row names as what is new. ``unread_count`` counts every unread member including
    echoes, since those are the rows the thread folds, but only members in feeds
    the reader can see; ``unread_beats`` counts
    the unread non-echo ones, which decide whether the thread gets a queue row.

    ``q`` filters on title, for the pickers that need to *find* a named story
    rather than read the most recent ones — following one onto a campaign, say.

    ``starred``, ``bookmarked`` and ``tag_id`` keep only the threads this
    reader starred, bookmarked or tagged (a tag counts when the reader can see
    it: a global tag's shared row or their own personal one). A visitor has
    none of those, so any of them returns nothing. Every row carries the
    reader's ``is_starred`` / ``is_bookmarked`` flags and the thread's
    ``tags`` as the reader sees them.
    """
    from app.core.public_access import viewer_is_anonymous

    visitor = viewer_is_anonymous()
    if visitor and (starred is not None or bookmarked is not None or tag_id is not None):
        return []
    needle = q.strip().lower() if visitor and q and q.strip() else None
    if visitor:
        # Filtering drops threads, so read past the page; the title match
        # happens after the rebuild.
        q, limit, page = None, max(limit * 3, 120), limit
    # Unread counts cover only members in feeds this reader can see. A member
    # from a feed they don't follow is never shown to them and can't be marked
    # read (mark-all-read is scoped to the same feeds), so counting it would
    # keep the story unread forever. A visitor's rows are rebuilt from visible
    # members below, so they need no filter here.
    feed_ids: list[uuid.UUID] | None = None
    if not visitor:
        from app.services.feed_visibility import subscriptions_enabled, visible_feed_ids_query

        feed_query = visible_feed_ids_query(user_id, enabled=await subscriptions_enabled(db), include_muted=True)
        feed_ids = [row[0] for row in (await db.execute(feed_query)).all()]
    rows = await db.execute(
        text(
            """
            SELECT t.id, t.slug, t.title, t.summary, t.status, t.entry_count, t.source_count,
                   t.echo_count, t.first_seen, t.last_seen, t.peak_at, t.key_entities,
                   t.narrated_at,
                   uts.last_opened_at,
                   COALESCE(uts.is_starred, false) AS is_starred,
                   COALESCE(uts.is_bookmarked, false) AS is_bookmarked,
                   m.unread_count, m.unread_beats, m.top_score, m.top_raw, m.top_entry_id,
                   m.top_unread_entry_id, m.top_unread_title, m.top_unread_source, m.top_unread_score,
                   m.new_since_opened, m.entry_ids, m.word_count
            FROM (
                SELECT id, slug, title, summary, status, entry_count, source_count,
                       echo_count, first_seen, last_seen, peak_at, key_entities,
                       narrated_at
                FROM story_threads
                WHERE (:status = 'any' OR status = :status)
                  AND (CAST(:q AS text) IS NULL OR title ILIKE CAST(:q AS text))
                  AND (
                      CAST(:starred AS boolean) IS NULL
                      OR COALESCE((
                          SELECT s.is_starred FROM user_thread_states s
                          WHERE s.thread_id = story_threads.id AND s.user_id = :user_id
                      ), false) = CAST(:starred AS boolean)
                  )
                  AND (
                      CAST(:bookmarked AS boolean) IS NULL
                      OR COALESCE((
                          SELECT s.is_bookmarked FROM user_thread_states s
                          WHERE s.thread_id = story_threads.id AND s.user_id = :user_id
                      ), false) = CAST(:bookmarked AS boolean)
                  )
                  AND (
                      CAST(:tag_id AS uuid) IS NULL
                      OR EXISTS (
                          SELECT 1 FROM thread_tags tt
                          JOIN tags g ON g.id = tt.tag_id
                          WHERE tt.thread_id = story_threads.id
                            AND tt.tag_id = CAST(:tag_id AS uuid)
                            AND (tt.user_id = :user_id OR (tt.user_id IS NULL AND g.is_global))
                      )
                  )
                ORDER BY last_seen DESC NULLS LAST
                LIMIT :limit
            ) t
            LEFT JOIN user_thread_states uts ON uts.thread_id = t.id AND uts.user_id = :user_id
            JOIN LATERAL (
                SELECT COUNT(*) FILTER (WHERE ues.is_read IS NOT TRUE AND v.visible) AS unread_count,
                       COUNT(*) FILTER (
                           WHERE ues.is_read IS NOT TRUE AND v.visible AND ste.role <> 'echo'
                       ) AS unread_beats,
                       MAX(e.priority_score) FILTER (WHERE ste.role <> 'echo') AS top_score,
                       MAX(e.priority_raw) FILTER (WHERE ste.role <> 'echo') AS top_raw,
                       (ARRAY_AGG(e.id ORDER BY e.priority_raw DESC NULLS LAST)
                        FILTER (WHERE ste.role <> 'echo'))[1] AS top_entry_id,
                       (ARRAY_AGG(e.id
                                  ORDER BY e.priority_raw DESC NULLS LAST, e.published_at DESC NULLS LAST)
                        FILTER (WHERE ues.is_read IS NOT TRUE AND v.visible AND ste.role <> 'echo'))[1]
                           AS top_unread_entry_id,
                       (ARRAY_AGG(e.title
                                  ORDER BY e.priority_raw DESC NULLS LAST, e.published_at DESC NULLS LAST)
                        FILTER (WHERE ues.is_read IS NOT TRUE AND v.visible AND ste.role <> 'echo'))[1]
                           AS top_unread_title,
                       (ARRAY_AGG(ste.source_key
                                  ORDER BY e.priority_raw DESC NULLS LAST, e.published_at DESC NULLS LAST)
                        FILTER (WHERE ues.is_read IS NOT TRUE AND v.visible AND ste.role <> 'echo'))[1]
                           AS top_unread_source,
                       (ARRAY_AGG(e.priority_score
                                  ORDER BY e.priority_raw DESC NULLS LAST, e.published_at DESC NULLS LAST)
                        FILTER (WHERE ues.is_read IS NOT TRUE AND v.visible AND ste.role <> 'echo'))[1]
                           AS top_unread_score,
                       COUNT(*) FILTER (
                           WHERE uts.last_opened_at IS NULL OR ste.added_at > uts.last_opened_at
                       ) AS new_since_opened,
                       ARRAY_AGG(e.id) AS entry_ids,
                       COALESCE(SUM(e.word_count), 0) AS word_count
                FROM story_thread_entries ste
                JOIN entries e ON e.id = ste.entry_id
                LEFT JOIN user_entry_states ues ON ues.entry_id = e.id AND ues.user_id = :user_id
                CROSS JOIN LATERAL (
                    SELECT (
                        CAST(:feed_ids AS uuid[]) IS NULL OR e.feed_id = ANY(CAST(:feed_ids AS uuid[]))
                    ) AS visible
                ) v
                WHERE ste.thread_id = t.id
            ) m ON true
            ORDER BY t.last_seen DESC NULLS LAST
            """
        ),
        {
            "user_id": user_id,
            "status": status,
            "limit": limit,
            "feed_ids": feed_ids,
            "q": f"%{q.strip()}%" if q and q.strip() else None,
            "starred": starred,
            "bookmarked": bookmarked,
            "tag_id": tag_id,
        },
    )
    out = [dict(r) for r in rows.mappings().all()]
    if not visitor:
        from app.services.thread_tags import load_thread_tags

        tags = await load_thread_tags(db, [r["id"] for r in out], user_id)
        for r in out:
            r["tags"] = tags.get(r["id"], [])
    if visitor:
        out = await visitor_thread_rows(db, out)
        if needle:
            # The stored title may be a hidden article's headline: a visitor's
            # search matches the title they are shown instead.
            out = [r for r in out if needle in (r["title"] or "").lower()]
        out = out[:page]
    return out


def visitor_slug(thread_id: uuid.UUID) -> str:
    """The name a visitor knows a thread by. A stored slug is made from its
    seed article's headline, which can be a hidden feed's."""
    return f"t-{thread_id.hex}"


_VISITOR_SLUG = re.compile(r"^t-([0-9a-f]{32})$")


async def visitor_thread_rows(db: AsyncSession, rows: list[dict]) -> list[dict]:
    """Thread rows as a visitor may see them (see public_view.visitor_thread_view).

    A thread with no visible member is dropped. The rest are rebuilt from
    their visible members: everything stored on the thread row was built from
    every member, so the title is the earliest visible one's, the slug an
    alias, the AI summary is not shown, the counts, dates and ranking cover
    visible members only, and the entity chips keep only entities the visitor
    can see. A visitor has read nothing, so every visible member counts as
    unread (which keeps the priority queue folding threads for them), and
    nothing is "new since opened" for someone who never opens one.
    """
    from app.services.public_view import entities_shown, visitor_thread_view

    view = await visitor_thread_view(db, [r["id"] for r in rows])
    chips = [
        (chip, (chip.get("entity_type"), _as_uuid(chip.get("entity_id"))))
        for r in rows
        if r["id"] in view
        for chip in (r.get("key_entities") or [])
    ]
    shown = await entities_shown(db, {ref for _chip, ref in chips if ref[1] is not None})
    shaped = []
    for row in rows:
        seen = view.get(row["id"])
        if seen is None:
            continue
        visible = len(seen["entry_ids"])
        shaped.append(
            {
                **row,
                "slug": visitor_slug(row["id"]),
                "title": thread_title(seen["first_title"]),
                "summary": None,
                "narrated_at": None,
                "entry_count": visible,
                "entry_ids": seen["entry_ids"],
                "top_entry_id": seen["top_entry_id"] or seen["entry_ids"][0],
                "top_score": seen["top_score"],
                "top_raw": seen["top_raw"],
                "source_count": seen["source_count"],
                "echo_count": seen["echo_count"],
                "first_seen": seen["first_seen"],
                "last_seen": seen["last_seen"],
                "word_count": seen["word_count"],
                "peak_at": None,
                "key_entities": [
                    chip
                    for chip in (row.get("key_entities") or [])
                    if (chip.get("entity_type"), _as_uuid(chip.get("entity_id"))) in shown
                ],
                "unread_count": visible,
                "unread_beats": seen["beat_count"],
                "new_since_opened": 0,
                # A visitor has no read state, so no article is "the new one".
                "top_unread_entry_id": None,
            }
        )
    return shaped


def _as_uuid(value) -> uuid.UUID | None:
    try:
        return uuid.UUID(str(value))
    except (TypeError, ValueError):
        return None


async def get_thread(db: AsyncSession, slug: str, user_id: uuid.UUID) -> dict | None:
    """One thread by its slug, a slug it used to have, or the alias visitors see (``t-<id hex>``)."""
    alias = _VISITOR_SLUG.match(slug)
    rows = await db.execute(
        text(
            """
            SELECT t.*, uts.last_opened_at,
                   COALESCE(uts.is_starred, false) AS is_starred,
                   COALESCE(uts.is_bookmarked, false) AS is_bookmarked
            FROM story_threads t
            LEFT JOIN user_thread_states uts ON uts.thread_id = t.id AND uts.user_id = :user_id
            WHERE t.slug = :slug OR t.id = CAST(:thread_id AS uuid)
               -- An address the story had before a retitle or a merge.
               OR t.id = (SELECT s.thread_id FROM story_thread_slugs s WHERE s.slug = :slug)
            ORDER BY (t.slug = :slug) DESC
            LIMIT 1
            """
        ),
        {"slug": slug, "user_id": user_id, "thread_id": str(uuid.UUID(alias.group(1))) if alias else None},
    )
    row = rows.mappings().first()
    if not row:
        return None
    out = dict(row)
    if user_id is not None:
        from app.services.thread_tags import load_thread_tags

        out["tags"] = (await load_thread_tags(db, [out["id"]], user_id)).get(out["id"], [])
    return out


async def thread_members(db: AsyncSession, thread_id: uuid.UUID, user_id: uuid.UUID) -> list[dict]:
    rows = await db.execute(
        text(
            """
            SELECT ste.entry_id, ste.role, ste.similarity, ste.duplicate_of_entry_id, ste.source_key,
                   ste.added_at,
                   e.title, e.url, e.published_at, e.priority_score, e.priority_raw, e.feed_id,
                   COALESCE(f.title, '') AS feed_title,
                   COALESCE(ues.is_read, false) AS is_read
            FROM story_thread_entries ste
            JOIN entries e ON e.id = ste.entry_id
            LEFT JOIN feeds f ON f.id = e.feed_id
            LEFT JOIN user_entry_states ues ON ues.entry_id = e.id AND ues.user_id = :user_id
            WHERE ste.thread_id = :thread_id
            ORDER BY e.published_at ASC NULLS LAST
            """
        ),
        {"thread_id": thread_id, "user_id": user_id},
    )
    return [dict(r) for r in rows.mappings().all()]


async def thread_beats(db: AsyncSession, thread_id: uuid.UUID) -> list[dict]:
    rows = await db.execute(
        text(
            """
            SELECT id, position, occurred_at, kind, headline, body, lead_entry_id,
                   entry_ids, collapsed_count, is_ai
            FROM story_thread_beats
            WHERE thread_id = :thread_id
            ORDER BY position ASC
            """
        ),
        {"thread_id": thread_id},
    )
    return [dict(r) for r in rows.mappings().all()]


async def thread_yield(db: AsyncSession, thread_id: uuid.UUID, entry_ids: list[uuid.UUID] | None = None) -> dict:
    """What the thread has produced: techniques, CVEs, products, rules, echoes folded.

    The counts a reader uses to decide whether the story is worth working —
    every one of them from junction rows the platform already writes.
    ``entry_ids`` limits them to those members (a visitor's visible ones).
    """
    row = (
        (
            await db.execute(
                text(
                    """
                WITH members AS (
                    SELECT entry_id, role FROM story_thread_entries
                    WHERE thread_id = :t AND (CAST(:only AS uuid[]) IS NULL OR entry_id = ANY(:only))
                )
                SELECT
                    (SELECT COUNT(DISTINCT ttp_id) FROM entry_ttps WHERE entry_id IN (SELECT entry_id FROM members))
                        AS techniques,
                    (SELECT COUNT(DISTINCT cve_id) FROM entry_cves WHERE entry_id IN (SELECT entry_id FROM members))
                        AS cves,
                    (SELECT COUNT(DISTINCT product_id) FROM entry_products
                     WHERE entry_id IN (SELECT entry_id FROM members)) AS products,
                    (SELECT COUNT(*) FROM detection_rules
                     WHERE entry_id IN (SELECT entry_id FROM members)) AS rules,
                    (SELECT COUNT(*) FROM members WHERE role = 'echo') AS echoes_folded
                """
                ),
                {"t": thread_id, "only": entry_ids},
            )
        )
        .mappings()
        .first()
    )
    return dict(row or {})


async def nearest_threads(db: AsyncSession, thread_id: uuid.UUID, limit: int = 3) -> list[dict]:
    """Other stories this one resembles — the sideways pivot off a thread page."""
    rows = await db.execute(
        text(
            """
            WITH anchor AS (SELECT centroid FROM story_threads WHERE id = :t AND centroid IS NOT NULL)
            SELECT s.slug, s.title, s.status, s.entry_count,
                   1 - (s.centroid <=> anchor.centroid) AS similarity
            FROM story_threads s
            CROSS JOIN anchor
            WHERE s.id <> :t AND s.centroid IS NOT NULL
            ORDER BY s.centroid <=> anchor.centroid
            LIMIT :limit
            """
        ),
        {"t": thread_id, "limit": limit},
    )
    return [dict(r) for r in rows.mappings().all()]


# A neighbor below this cosine is not "more like this", it is merely the
# closest thing in the index — every entry has eight nearest neighbors whether
# or not any of them is related. The keyword search this replaced required a
# term in common; this is the equivalent bar.
SIMILAR_FLOOR = 0.7


async def similar_entries(
    db: AsyncSession,
    entry_id: uuid.UUID,
    limit: int = 8,
    min_similarity: float = SIMILAR_FLOOR,
    exclude_ids: list[uuid.UUID] | None = None,
) -> list[dict]:
    """ "More like this" — nearest neighbors across the whole embedded corpus.

    Not window-limited on purpose: the useful answer to "have we seen this
    before" is frequently a year old. ``exclude_ids`` carries the entry's own
    content-hash duplicates: the same article syndicated twice is a 1.0 match
    and tells the reader nothing.
    """
    from app.core.public_access import viewer_is_anonymous
    from app.services.public_view import VISIBLE_FEED_SQL

    # Raw SQL, outside the visitor filter: a visitor's neighbors come from
    # the feeds they can see.
    visible = f"AND {VISIBLE_FEED_SQL}" if viewer_is_anonymous() else ""
    rows = await db.execute(
        text(
            f"""
            WITH anchor AS (SELECT embedding FROM entry_embeddings WHERE entry_id = :entry_id)
            SELECT e.id AS entry_id, e.title, e.url, e.published_at, e.priority_score,
                   COALESCE(f.title, '') AS feed_title,
                   ste.thread_id,
                   1 - (ee.embedding <=> anchor.embedding) AS similarity
            FROM entry_embeddings ee
            JOIN entries e ON e.id = ee.entry_id
            LEFT JOIN feeds f ON f.id = e.feed_id
            LEFT JOIN story_thread_entries ste ON ste.entry_id = e.id
            CROSS JOIN anchor
            WHERE e.id <> ALL(:exclude) {visible}
            ORDER BY ee.embedding <=> anchor.embedding
            LIMIT :limit
            """
        ),
        {"entry_id": entry_id, "limit": limit, "exclude": [entry_id, *(exclude_ids or [])]},
    )
    # Filtered after the index scan rather than inside it: a predicate on the
    # distance expression turns the HNSW lookup into a filtered scan.
    return [dict(r) for r in rows.mappings().all() if float(r["similarity"] or 0) >= min_similarity]


async def mark_opened(db: AsyncSession, thread_id: uuid.UUID, user_id: uuid.UUID) -> None:
    await db.execute(
        text(
            """
            INSERT INTO user_thread_states (id, user_id, thread_id, last_opened_at)
            VALUES (:id, :user_id, :thread_id, now())
            ON CONFLICT (user_id, thread_id) DO UPDATE SET last_opened_at = now()
            """
        ),
        {"id": uuid.uuid4(), "user_id": user_id, "thread_id": thread_id},
    )
    await db.commit()


_TOGGLE_FLAGS = frozenset({"is_starred", "is_bookmarked"})


async def toggle_flag(db: AsyncSession, thread_id: uuid.UUID, user_id: uuid.UUID, flag: str) -> bool:
    """Flip this analyst's star or bookmark on the thread itself. Returns the new value.

    The flag lives on the story, not on its members: starring a story stars
    none of its articles.
    """
    if flag not in _TOGGLE_FLAGS:
        raise ValueError(f"unknown thread flag {flag!r}")
    result = await db.execute(
        text(  # noqa: S608 — flag is checked against _TOGGLE_FLAGS above
            f"""
            INSERT INTO user_thread_states (id, user_id, thread_id, {flag})
            VALUES (:id, :user_id, :thread_id, true)
            ON CONFLICT (user_id, thread_id) DO UPDATE SET {flag} = NOT user_thread_states.{flag}
            RETURNING {flag}
            """
        ),
        {"id": uuid.uuid4(), "user_id": user_id, "thread_id": thread_id},
    )
    value = bool(result.scalar_one())
    await db.commit()
    return value


async def thread_entities(db: AsyncSession, entry_ids: list[uuid.UUID]) -> list[dict]:
    """Every entity linked to any of these member articles, with how many mention it.

    Covers every entity type with an entry junction (``ENTITY_CONFIG``), not
    only the identity types the sweeper clusters on. Sorted by member count,
    then label. Entities are loaded through the ORM, so for a visitor the
    visitor filter drops any they may not see; the caller passes only the
    members the reader may see.
    """
    from sqlalchemy import func, select

    from app.intelligence.correlation import ENTITY_CONFIG, _entity_label

    if not entry_ids:
        return []
    out: list[dict] = []
    for etype, (model, junction, fk_col) in ENTITY_CONFIG.items():
        counts = dict(
            (
                await db.execute(
                    select(fk_col, func.count(func.distinct(junction.entry_id)))
                    .where(junction.entry_id.in_(entry_ids))
                    .group_by(fk_col)
                )
            ).all()
        )
        if not counts:
            continue
        for entity in (await db.execute(select(model).where(model.id.in_(list(counts))))).scalars():
            out.append(
                {
                    "entity_type": etype,
                    "entity_id": str(entity.id),
                    "label": _entity_label(etype, entity),
                    "count": int(counts[entity.id]),
                }
            )
    out.sort(key=lambda e: (-e["count"], e["label"].lower()))
    return out
