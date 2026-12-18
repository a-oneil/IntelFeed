"""Story threads in cross-entity search.

The header search sends plain text to /search/unified, which looks for entity
matches with `search_all_entities`. Stories come back there as one `story`
result type, carrying the slug the reader opens them by.

Stories are not entities (the search page lists them with the articles), so
`search_all_entities` only returns them when the caller asks (`include_stories`,
or `story` in `entity_types`). The workbench's entity search,
/intelligence/search, does not.
"""

from datetime import UTC, datetime, timedelta
from unittest.mock import patch

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.public_access import set_viewer_anonymous
from app.intelligence.correlation import search_all_entities
from app.models.story_thread import StoryThread
from app.models.threat_actor import ThreatActor


def _story(slug: str, title: str, **kw) -> StoryThread:
    return StoryThread(
        slug=slug,
        title=title,
        status=kw.pop("status", "open"),
        entry_count=kw.pop("entry_count", 3),
        source_count=kw.pop("source_count", 2),
        **kw,
    )


def _stories(results: list[dict]) -> list[dict]:
    return [r for r in results if r["type"] == "story"]


async def _search(db: AsyncSession, query: str, **kw) -> list[dict]:
    """The search the search page runs: entities plus stories."""
    return await search_all_entities(db, query, include_stories=True, **kw)


@pytest.mark.asyncio
async def test_title_match_carries_what_the_reader_needs(db_session: AsyncSession):
    now = datetime.now(UTC)
    db_session.add(
        _story(
            "zylophant-npm-worm",
            "Zylophant npm worm spreads through stolen tokens",
            summary="A self-propagating worm in the npm registry.",
            entry_count=7,
            source_count=5,
            first_seen=now - timedelta(days=3),
            last_seen=now,
        )
    )
    await db_session.flush()

    results = await _search(db_session, "zylophant")

    assert len(results) == 1
    story = results[0]
    assert story["type"] == "story"
    assert story["slug"] == "zylophant-npm-worm"
    assert story["title"] == "Zylophant npm worm spreads through stolen tokens"
    assert story["summary"] == "A self-propagating worm in the npm registry."
    assert story["status"] == "open"
    assert story["article_count"] == 7
    assert story["source_count"] == 5
    assert story["last_seen"] is not None
    assert story["match_field"] == "title"
    # A headline that opens with the query is the story the analyst named.
    assert story["match_kind"] == "direct"


@pytest.mark.asyncio
async def test_title_mid_sentence_is_a_mention(db_session: AsyncSession):
    """A headline is a sentence, so it follows the same prefix rule as rule and report titles."""
    db_session.add(_story("hospital-breach", "Hospital breach traced to Zylophant affiliates"))
    await db_session.flush()

    [story] = _stories(await _search(db_session, "zylophant"))

    assert story["match_field"] == "title"
    assert story["match_kind"] == "mention"


@pytest.mark.asyncio
async def test_summary_match_is_a_mention(db_session: AsyncSession):
    db_session.add(
        _story(
            "payroll-outage",
            "Payroll provider outage enters second week",
            summary="Investigators attribute the intrusion to the Zylophant crew.",
        )
    )
    await db_session.flush()

    [story] = _stories(await _search(db_session, "zylophant"))

    assert story["match_field"] == "summary"
    assert story["match_kind"] == "mention"


@pytest.mark.asyncio
async def test_key_entity_match_finds_a_story_its_title_does_not_name(db_session: AsyncSession):
    db_session.add(
        _story(
            "retailer-ransom",
            "Retailer confirms ransomware attack",
            key_entities=[
                {"entity_type": "threat_actor", "entity_id": "x", "label": "Zylophant", "count": 4},
            ],
        )
    )
    # A key entity's other fields are not searched: "threat_actor" is a field
    # value on every chip, not something the story is about.
    db_session.add(
        _story(
            "unrelated",
            "Unrelated story",
            key_entities=[{"entity_type": "threat_actor", "entity_id": "y", "label": "Qilin", "count": 2}],
        )
    )
    await db_session.flush()

    [story] = _stories(await _search(db_session, "zylophant"))
    assert story["slug"] == "retailer-ransom"
    assert story["match_field"] == "key_entities"
    assert story["match_kind"] == "mention"

    assert _stories(await _search(db_session, "threat_actor")) == []


@pytest.mark.asyncio
async def test_like_wildcards_in_the_query_are_literal(db_session: AsyncSession):
    db_session.add(
        _story(
            "plain",
            "Plain story",
            key_entities=[{"entity_type": "cve", "entity_id": "z", "label": "CVE-2026-1234", "count": 1}],
        )
    )
    await db_session.flush()

    # `%` and `_` would match any label if they reached ILIKE unescaped.
    assert _stories(await _search(db_session, "%")) == []
    assert _stories(await _search(db_session, "CVE_2026")) == []


@pytest.mark.asyncio
async def test_title_matches_rank_above_other_matches_then_newest_first(db_session: AsyncSession):
    now = datetime.now(UTC)
    db_session.add(
        _story(
            "summary-newest",
            "Supply chain incident",
            summary="Linked to Zylophant.",
            last_seen=now,
        )
    )
    db_session.add(_story("title-older", "Zylophant returns", last_seen=now - timedelta(days=10)))
    db_session.add(_story("title-newer", "Zylophant leak site relaunches", last_seen=now - timedelta(days=1)))
    await db_session.flush()

    slugs = [s["slug"] for s in _stories(await _search(db_session, "zylophant"))]

    assert slugs == ["title-newer", "title-older", "summary-newest"]


@pytest.mark.asyncio
async def test_every_status_is_searchable(db_session: AsyncSession):
    """A story that went quiet months ago is still the one an analyst may be looking for."""
    db_session.add(_story("old-story", "Zylophant campaign of last spring", status="closed"))
    await db_session.flush()

    [story] = _stories(await _search(db_session, "zylophant"))
    assert story["status"] == "closed"


@pytest.mark.asyncio
async def test_stories_are_opt_in(db_session: AsyncSession):
    """An entity search that does not ask for stories gets none: they are not entities."""
    db_session.add(_story("zylophant-story", "Zylophant story"))
    db_session.add(ThreatActor(name="Zylophant Group"))
    await db_session.flush()

    plain = await search_all_entities(db_session, "zylophant")
    assert [r["type"] for r in plain] == ["threat_actor"]


@pytest.mark.asyncio
async def test_stories_do_not_count_against_the_entity_limit(db_session: AsyncSession):
    """A query that fills the limit with entities still returns its stories, after them."""
    db_session.add(_story("zylophant-story", "Zylophant story"))
    db_session.add_all([ThreatActor(name=f"Zylophant {n}") for n in range(3)])
    await db_session.flush()

    results = await _search(db_session, "zylophant", limit=2)
    assert [r["type"] for r in results] == ["threat_actor", "threat_actor", "story"]


@pytest.mark.asyncio
async def test_stories_follow_the_type_filter(db_session: AsyncSession):
    db_session.add(_story("zylophant-story", "Zylophant story"))
    db_session.add(ThreatActor(name="Zylophant Group"))
    await db_session.flush()

    # A type filter wins over include_stories: it names exactly what to search.
    results = await _search(db_session, "zylophant", entity_types=["threat_actor"])
    assert [r["type"] for r in results] == ["threat_actor"]

    # Naming `story` asks for stories without include_stories.
    only_stories = await search_all_entities(db_session, "zylophant", entity_types=["story"])
    assert [r["type"] for r in only_stories] == ["story"]


@pytest.mark.asyncio
async def test_visitors_get_no_stories(db_session: AsyncSession):
    """A visitor's story is rebuilt from the articles they may read; the stored title is written from all of them."""
    db_session.add(_story("zylophant-story", "Zylophant story"))
    await db_session.flush()

    set_viewer_anonymous(True)
    try:
        assert _stories(await _search(db_session, "zylophant")) == []
    finally:
        set_viewer_anonymous(False)


@pytest.mark.asyncio
async def test_unified_search_returns_stories(client: AsyncClient, auth_headers: dict, db_session: AsyncSession):
    """The header search's results page: plain text finds the story and counts it."""
    db_session.add(_story("zylophant-npm-worm", "Zylophant npm worm"))
    await db_session.flush()

    def no_entries(plan, entry_id_constraint=None, limit=20, offset=0, attributes_to_retrieve=None):
        return {"hits": [], "estimatedTotalHits": 0, "processingTimeMs": 0}

    with patch("app.search.meili_builder.execute_entry_search", no_entries):
        resp = await client.post("/api/search/unified", json={"q": "zylophant"}, headers=auth_headers)

    assert resp.status_code == 200
    entities = resp.json()["entities"]
    assert entities["counts"] == {"story": 1}
    [story] = entities["items"]
    assert story["type"] == "story"
    assert story["slug"] == "zylophant-npm-worm"


@pytest.mark.asyncio
async def test_workbench_entity_search_leaves_stories_out(
    client: AsyncClient, auth_headers: dict, db_session: AsyncSession
):
    """/intelligence/search backs entity pickers, copilot @-mentions and the browser extension.

    None of them can do anything with a story, so it returns one only when
    `story` is asked for by type.
    """
    db_session.add(_story("zylophant-story", "Zylophant story"))
    db_session.add(ThreatActor(name="Zylophant Group"))
    await db_session.flush()

    resp = await client.get("/api/intelligence/search", params={"q": "zylophant"}, headers=auth_headers)
    assert resp.status_code == 200
    assert [r["type"] for r in resp.json()["results"]] == ["threat_actor"]

    resp = await client.get(
        "/api/intelligence/search", params={"q": "zylophant", "entity_types": "story"}, headers=auth_headers
    )
    assert resp.status_code == 200
    assert [r["type"] for r in resp.json()["results"]] == ["story"]


@pytest.mark.asyncio
async def test_search_entities_tool_finds_stories(db_session: AsyncSession, test_user):
    """The AI's lookup tool searches stories, as its description says."""
    from app.tools.search import _search_entities

    db_session.add(_story("zylophant-story", "Zylophant story"))
    await db_session.flush()

    out = await _search_entities(db_session, test_user.id, "zylophant")
    assert [r["type"] for r in out["results"]] == ["story"]
