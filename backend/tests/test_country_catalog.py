"""What may become a country, an actor or a tool: prod held "Wisconsin" and
"Hawaii" with code US, "Middle East" with Montenegro's ME, an "Unknown"
country, an actor named "Trim" from code samples and one named after an
OpenAI model."""

import uuid

import pytest
from sqlalchemy import select

from app.config import settings
from app.intelligence.country_catalog import (
    ISO_3166_ALPHA2,
    country_creation_reason,
    country_name_reason,
)
from app.intelligence.enrichment import store_countries
from app.intelligence.entity_resolution import generic_name_reason, resolve_entity_creation
from app.models.country import Country, EntryCountry
from app.models.entry import Entry
from app.models.feed import Feed


@pytest.fixture
def gates_on(monkeypatch):
    monkeypatch.setattr(settings, "entity_creation_gates", "on")


async def _entry(db_session) -> Entry:
    feed = Feed(title="Feed", url=f"https://f{uuid.uuid4().hex[:8]}.example/rss", feed_type="rss")
    db_session.add(feed)
    await db_session.flush()
    entry = Entry(
        feed_id=feed.id, title="t", guid=f"g-{uuid.uuid4()}", url=f"https://e.example/{uuid.uuid4()}", content_text="b"
    )
    db_session.add(entry)
    await db_session.flush()
    return entry


async def _country(db_session, name: str, iso: str) -> Country:
    row = (await db_session.execute(select(Country).where(Country.name == name))).scalar()
    if row is None:
        row = Country(name=name, iso_code=iso, aliases=[])
        db_session.add(row)
        await db_session.flush()
    return row


# ── names ─────────────────────────────────────────────────────────


def test_the_code_list_is_iso_3166_alpha2():
    assert len(ISO_3166_ALPHA2) == 249
    assert {"US", "CN", "SA", "ME", "NA", "HK", "TW", "PS"} <= ISO_3166_ALPHA2
    assert not {"EU", "UK", "XK"} & ISO_3166_ALPHA2


@pytest.mark.parametrize(
    ("name", "reason"),
    [
        ("Unknown", "placeholder"),
        ("Middle East", "region_name"),
        ("NATO", "region_name"),
        ("Wisconsin", "us_state"),
        ("South Carolina", "us_state"),
        ("US", "bare_code"),
        ("CN", "bare_code"),
    ],
)
def test_names_that_are_not_countries(name, reason):
    assert country_name_reason(name) == reason
    # The resolver may name an earlier check ("US" is also too short).
    assert generic_name_reason("country", name) is not None


@pytest.mark.parametrize("name", ["Hong Kong", "Taiwan", "Georgia", "Jordan", "Iran"])
def test_country_names_pass(name):
    assert country_name_reason(name) is None


async def test_a_new_country_needs_a_free_assigned_code(db_session):
    await _country(db_session, "United States", "US")
    assert await country_creation_reason(db_session, "Hawaii", "US") == "us_state"
    assert await country_creation_reason(db_session, "Freedonia", "US") == "iso_code_taken"
    assert await country_creation_reason(db_session, "Freedonia", "EU") == "invalid_iso_code"
    assert await country_creation_reason(db_session, "Freedonia", None) == "no_iso_code"


# ── ingest ────────────────────────────────────────────────────────


async def test_ingest_links_the_catalog_country_and_creates_nothing_else(db_session):
    usa = await _country(db_session, "United States", "US")
    entry = await _entry(db_session)
    before = len((await db_session.execute(select(Country.id))).all())

    stored = await store_countries(
        db_session,
        entry.id,
        [
            {"name": "United States", "iso_code": "US"},
            {"name": "Wisconsin", "iso_code": "US", "region": "North America"},
            {"name": "Middle East", "iso_code": "ME"},
            {"name": "Unknown"},
        ],
    )

    assert [c.id for c, _ in stored] == [usa.id]
    assert len((await db_session.execute(select(Country.id))).all()) == before
    links = (await db_session.execute(select(EntryCountry.country_id).where(EntryCountry.entry_id == entry.id))).all()
    assert [r[0] for r in links] == [usa.id]


async def test_ingest_never_writes_the_models_code_onto_a_catalog_row(db_session):
    row = Country(name=f"Codeless {uuid.uuid4().hex[:6]}", aliases=[])
    db_session.add(row)
    await db_session.flush()
    await store_countries(db_session, (await _entry(db_session)).id, [{"name": row.name, "iso_code": "ME"}])
    assert row.iso_code is None


async def test_ingest_creates_a_real_country_the_catalog_lacks(db_session):
    entry = await _entry(db_session)
    taken = (await db_session.execute(select(Country.iso_code).where(Country.iso_code.is_not(None)))).scalars().all()
    code = next(c for c in sorted(ISO_3166_ALPHA2) if c not in set(taken))
    stored = await store_countries(db_session, entry.id, [{"name": f"Place {code}", "iso_code": code.lower()}])
    assert len(stored) == 1 and stored[0][1] is True
    assert stored[0][0].iso_code == code


# ── manual create ─────────────────────────────────────────────────


async def test_manual_create_refuses_a_region_and_a_taken_code(client, db_session, auth_headers):
    await _country(db_session, "United States", "US")
    res = await client.post("/api/entities/countries", json={"name": "Middle East"}, headers=auth_headers)
    assert res.status_code == 422
    res = await client.post(
        "/api/entities/countries", json={"name": "Freedonia", "iso_code": "US"}, headers=auth_headers
    )
    assert res.status_code == 409


# ── actors ────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "name", ["OpenAI GPT-5.6 Sol Model Agent", "ChatGPT", "Claude Opus Agent", "Gemini 3 Pro", "GPT-5 Agent"]
)
def test_ai_models_are_not_threat_actors(name):
    assert generic_name_reason("threat_actor", name) == "ai_model"


@pytest.mark.parametrize("name", ["APT29", "Scattered Spider", "Gamaredon", "Sandworm Team"])
def test_real_actor_names_are_not_ai_models(name):
    assert generic_name_reason("threat_actor", name) != "ai_model"


async def test_an_ordinary_word_is_created_but_flagged(db_session, gates_on):
    decision = await resolve_entity_creation(db_session, "threat_actor", "Trim")
    assert decision.action == "create"
    assert decision.shadow_reason == "common_word"


# ── merge keeps every link ────────────────────────────────────────


async def test_merging_a_country_moves_victims_origins_and_targets(client, db_session, admin_headers):
    """The merge used to move article links only, then delete the row: the
    victims, actor origins and target countries went with it."""
    from app.models.country_junction import ThreatActorTargetCountry
    from app.models.ransomware import RansomwareVictim
    from app.models.threat_actor import ThreatActor

    tag = uuid.uuid4().hex[:6]
    keeper = Country(name=f"Keeper {tag}", aliases=[])
    dupe = Country(name=f"Dupe {tag}", aliases=[])
    db_session.add_all([keeper, dupe])
    await db_session.flush()
    victim = RansomwareVictim(name=f"Victim {tag}", country_id=dupe.id)
    actor = ThreatActor(name=f"Actor {tag}", origin_country_id=dupe.id)
    db_session.add_all([victim, actor])
    await db_session.flush()
    db_session.add(ThreatActorTargetCountry(threat_actor_id=actor.id, country_id=dupe.id))
    await db_session.flush()

    res = await client.post(
        "/api/entities/country/merge",
        json={"keeper_id": str(keeper.id), "merge_ids": [str(dupe.id)]},
        headers=admin_headers,
    )
    assert res.status_code == 200, res.text

    await db_session.refresh(victim)
    await db_session.refresh(actor)
    assert victim.country_id == keeper.id
    assert actor.origin_country_id == keeper.id
    targets = (
        (
            await db_session.execute(
                select(ThreatActorTargetCountry.country_id).where(ThreatActorTargetCountry.threat_actor_id == actor.id)
            )
        )
        .scalars()
        .all()
    )
    assert targets == [keeper.id]
