"""A threat actor's country: one article's guess is not stored, independent
articles that agree are, text and link always match, and an analyst's clear
sticks (Rhysida was stored as "United States" from a US victim's leak post)."""

import uuid

import pytest_asyncio
from sqlalchemy import select

from app import entity_types
from app.models.country import Country
from app.models.entity_field_claim import EntityFieldClaim
from app.models.entry import Entry
from app.models.feed import Feed
from app.models.threat_actor import ThreatActor
from app.services.actor_country import (
    analyst_cleared,
    set_actor_country,
    settle_country_from_claims,
    sync_actor_country,
)
from app.services.claim_provenance import record_analyst_value, record_claim


@pytest_asyncio.fixture
async def countries(db_session) -> dict[str, Country]:
    out = {}
    for name, iso in (("Russia", "RU"), ("United States", "US")):
        row = (await db_session.execute(select(Country).where(Country.name == name))).scalar()
        if row is None:
            row = Country(name=name, iso_code=iso)
            db_session.add(row)
        out[name] = row
    await db_session.flush()
    return out


@pytest_asyncio.fixture
async def actor(db_session) -> ThreatActor:
    row = ThreatActor(name=f"Actor {uuid.uuid4().hex[:8]}")
    db_session.add(row)
    await db_session.flush()
    return row


async def _entry(db_session, feed: Feed | None = None) -> Entry:
    if feed is None:
        feed = Feed(title="Feed", url=f"https://f{uuid.uuid4().hex[:8]}.example/rss", feed_type="rss")
        db_session.add(feed)
        await db_session.flush()
    entry = Entry(
        feed_id=feed.id,
        title="t",
        guid=f"g-{uuid.uuid4()}",
        url=f"https://example.com/{uuid.uuid4()}",
        content_text="body",
    )
    db_session.add(entry)
    await db_session.flush()
    return entry


async def _claim(db_session, actor, value, entry):
    await record_claim(
        db_session,
        entity_type=entity_types.THREAT_ACTOR,
        entity_id=actor.id,
        field="country",
        value=value,
        source_kind="ai_extraction",
        entry_id=entry.id,
    )


# ── the shared writer ─────────────────────────────────────────────


async def test_set_writes_text_and_link_together(db_session, countries, actor):
    assert await set_actor_country(db_session, actor, "RU")
    assert (actor.country, actor.origin_country_id) == ("Russia", countries["Russia"].id)

    assert await set_actor_country(db_session, actor, "")
    assert (actor.country, actor.origin_country_id) == (None, None)


async def test_set_refuses_what_is_not_a_country(db_session, countries, actor):
    for value in ("West Africa", "Unknown"):
        assert await set_actor_country(db_session, actor, value) is False
    assert (actor.country, actor.origin_country_id) == (None, None)


async def test_sync_points_the_link_at_the_text(db_session, countries, actor):
    actor.country = "Russia"
    actor.origin_country_id = countries["United States"].id
    await sync_actor_country(db_session, actor)
    assert actor.origin_country_id == countries["Russia"].id


# ── ingest: agreement, not first write ────────────────────────────


async def test_one_article_is_only_a_claim(db_session, countries, actor):
    await _claim(db_session, actor, "United States", await _entry(db_session))
    assert await settle_country_from_claims(db_session, actor) is False
    assert actor.country is None


async def test_two_articles_in_one_feed_are_not_independent(db_session, countries, actor):
    first = await _entry(db_session)
    feed = await db_session.get(Feed, first.feed_id)
    await _claim(db_session, actor, "Russia", first)
    await _claim(db_session, actor, "Russia", await _entry(db_session, feed))
    assert await settle_country_from_claims(db_session, actor) is False


async def test_articles_from_different_feeds_that_agree_settle_it(db_session, countries, actor):
    await _claim(db_session, actor, "Russia", await _entry(db_session))
    await _claim(db_session, actor, "RU", await _entry(db_session))  # a code agrees with the name
    assert await settle_country_from_claims(db_session, actor)
    assert (actor.country, actor.origin_country_id) == ("Russia", countries["Russia"].id)


async def test_a_tie_settles_nothing(db_session, countries, actor):
    for value in ("Russia", "Russia", "United States", "United States"):
        await _claim(db_session, actor, value, await _entry(db_session))
    assert await settle_country_from_claims(db_session, actor) is False


async def test_placeholders_do_not_count(db_session, countries, actor):
    for value in ("unknown", "Unknown"):
        await _claim(db_session, actor, value, await _entry(db_session))
    assert await settle_country_from_claims(db_session, actor) is False


# ── an analyst's clear sticks ─────────────────────────────────────


async def test_an_analyst_clear_blocks_ingest(db_session, countries, actor, test_user):
    await record_analyst_value(db_session, entity_types.THREAT_ACTOR, actor.id, "country", None, test_user.id)
    assert await analyst_cleared(db_session, entity_types.THREAT_ACTOR, actor.id, "country")
    for _ in range(3):
        await _claim(db_session, actor, "United States", await _entry(db_session))
    assert await settle_country_from_claims(db_session, actor) is False
    assert actor.country is None


async def test_clearing_on_the_profile_is_recorded_and_unlinks(client, db_session, countries, actor, auth_headers):
    actor.country = "United States"
    actor.origin_country_id = countries["United States"].id
    await db_session.flush()

    res = await client.put(f"/api/entities/threat-actors/{actor.id}", json={"country": ""}, headers=auth_headers)
    assert res.status_code == 200
    await db_session.refresh(actor)
    assert (actor.country, actor.origin_country_id) == (None, None)
    assert await analyst_cleared(db_session, entity_types.THREAT_ACTOR, actor.id, "country")

    res = await client.put(f"/api/entities/threat-actors/{actor.id}", json={"country": "RU"}, headers=auth_headers)
    assert res.status_code == 200
    await db_session.refresh(actor)
    assert (actor.country, actor.origin_country_id) == ("Russia", countries["Russia"].id)
    # Setting a value again lifts the clear.
    assert not await analyst_cleared(db_session, entity_types.THREAT_ACTOR, actor.id, "country")


async def test_the_profile_refuses_what_is_not_a_country(client, db_session, countries, actor, auth_headers):
    res = await client.put(
        f"/api/entities/threat-actors/{actor.id}", json={"country": "West Africa"}, headers=auth_headers
    )
    assert res.status_code == 422
    rows = (await db_session.execute(select(EntityFieldClaim).where(EntityFieldClaim.entity_id == actor.id))).all()
    assert rows == []


# ── an ISO code names the catalog country, not a duplicate ────────


async def test_a_code_shared_by_a_state_resolves_to_the_country(db_session):
    """Prod held "Hawaii", "Wisconsin" and a bare "US" row with code US; the
    first row the database returned took the victims ransomware.live sent."""
    from app.intelligence.actor_attributes import country_by_iso

    tag = uuid.uuid4().hex[:2].upper()  # a code no seeded row uses
    code = "Q" + tag[0]
    state = Country(name=f"State {tag}", iso_code=code, aliases=[])
    real = Country(name=f"Country {tag}", iso_code=code, aliases=["The Country", "TC"])
    bare = Country(name=code, iso_code=code, aliases=[])
    db_session.add_all([state, bare, real])
    await db_session.flush()

    assert (await country_by_iso(db_session, code.lower())).id == real.id
