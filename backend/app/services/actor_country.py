"""A threat actor's origin country: the one way to write it.

The country is stored twice: ``country`` (the text the profile chip shows) and
``origin_country_id`` (the link the chip opens, and what a country profile
lists its actors by). Every writer goes through here, so the two always name
the same country, and a value that is not a country IntelFeed knows (a code
like "CN" resolves; a region like "West Africa" or a placeholder like
"Unknown" does not) is never stored.

Who may fill a blank country:

* an analyst, always (the profile edit);
* ingest, only when independent articles agree (``settle_country_from_claims``):
  one article's guess is recorded as a claim, never stored, because the usual
  wrong answer is the victim's country, and a later article cannot replace a
  stored value;
* reference sources and the AI gap-fill job, which fill a blank as before.

None of them refills a country an analyst cleared (``analyst_cleared``).
"""

from __future__ import annotations

import uuid
from collections import defaultdict

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app import entity_types
from app.models.entity_field_claim import EntityFieldClaim
from app.models.entry import Entry

#: Ingest stores a country only when at least this many different articles,
#: from at least this many different feeds, name it, and no other country is
#: named as often.
CONSENSUS_ARTICLES = 2
CONSENSUS_FEEDS = 2


async def resolve_country(db: AsyncSession, value):
    """The Country a name, alias or ISO code refers to, or None."""
    from app.enrichment.entity_updater import existing_country

    if not value or not isinstance(value, str):
        return None
    return await existing_country(db, value)


async def set_actor_country(db: AsyncSession, actor, value: str | None) -> bool:
    """Store ``value`` as the actor's country (text and link together), or
    clear both when it is empty. Returns False, changing nothing, when the
    value names no country IntelFeed has."""
    if not (value or "").strip():
        actor.country = None
        actor.origin_country_id = None
        return True
    country = await resolve_country(db, value)
    if country is None:
        return False
    actor.country = country.name
    actor.origin_country_id = country.id
    return True


async def sync_actor_country(db: AsyncSession, actor) -> None:
    """Make the link follow the text after a writer that set only one of them.

    The text wins when it names a country, and is left as written; with no
    text, a link alone is turned into its country's name. Text that names no
    country (a region) keeps no link."""
    from app.models.country import Country

    if actor.country:
        country = await resolve_country(db, actor.country)
        actor.origin_country_id = country.id if country else None
    elif actor.origin_country_id:
        country = await db.get(Country, actor.origin_country_id)
        name = country.name if country else None
        if name and (await resolve_country(db, name)) is not None:
            actor.country = name
        else:
            # A link to a country that is not one (the "Unknown" entity).
            actor.origin_country_id = None


async def analyst_cleared(db: AsyncSession, entity_type: str, entity_id: uuid.UUID, field: str) -> bool:
    """True when an analyst's latest word on ``field`` was to clear it."""
    latest = (
        await db.execute(
            select(EntityFieldClaim.value_text)
            .where(
                EntityFieldClaim.entity_type == entity_type,
                EntityFieldClaim.entity_id == entity_id,
                EntityFieldClaim.field == field,
                EntityFieldClaim.source_kind == "analyst",
            )
            .order_by(EntityFieldClaim.last_asserted_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    return latest == ""


async def settle_country_from_claims(db: AsyncSession, actor) -> bool:
    """Fill a blank country from the articles' claims when they agree.

    Counts the ingest claims (``ai_extraction``) by the country they resolve
    to, so "RU" and "Russia" agree. Stores the leader only when it has
    ``CONSENSUS_ARTICLES`` articles from ``CONSENSUS_FEEDS`` feeds and no
    other country ties it. Never replaces a stored value, and never fills a
    country an analyst cleared. Returns True when it stored one."""
    if actor.country or actor.origin_country_id:
        return False
    if await analyst_cleared(db, entity_types.THREAT_ACTOR, actor.id, "country"):
        return False

    rows = (
        await db.execute(
            select(EntityFieldClaim.value_text, EntityFieldClaim.entry_id, Entry.feed_id)
            .join(Entry, Entry.id == EntityFieldClaim.entry_id)
            .where(
                EntityFieldClaim.entity_type == entity_types.THREAT_ACTOR,
                EntityFieldClaim.entity_id == actor.id,
                EntityFieldClaim.field == "country",
                EntityFieldClaim.source_kind == "ai_extraction",
            )
        )
    ).all()
    if not rows:
        return False

    resolved: dict[str, object] = {}
    articles: dict[uuid.UUID, set] = defaultdict(set)
    feeds: dict[uuid.UUID, set] = defaultdict(set)
    countries: dict[uuid.UUID, object] = {}
    for value, entry_id, feed_id in rows:
        key = value.casefold()
        if key not in resolved:
            resolved[key] = await resolve_country(db, value)
        country = resolved[key]
        if country is None:
            continue
        countries[country.id] = country
        articles[country.id].add(entry_id)
        feeds[country.id].add(feed_id)

    if not articles:
        return False
    ranked = sorted(articles, key=lambda cid: len(articles[cid]), reverse=True)
    leader = ranked[0]
    if len(ranked) > 1 and len(articles[ranked[1]]) == len(articles[leader]):
        return False
    if len(articles[leader]) < CONSENSUS_ARTICLES or len(feeds[leader]) < CONSENSUS_FEEDS:
        return False
    actor.country = countries[leader].name
    actor.origin_country_id = leader
    return True
