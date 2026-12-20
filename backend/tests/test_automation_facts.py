"""Entry facts for flow filter nodes (app/api/automation_facts.py)."""

import uuid

from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.entry import Entry
from app.models.feed import Feed
from app.models.user import User


async def test_entry_facts_shape(client: AsyncClient, auth_headers: dict, test_entry: Entry, test_feed: Feed):
    resp = await client.get(f"/api/automation/entries/{test_entry.id}/facts", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    facts = resp.json()
    assert facts["entry_id"] == str(test_entry.id)
    assert facts["feed"]["id"] == str(test_feed.id)
    assert facts["feed"]["title"] == test_feed.title
    assert facts["is_read"] is False and facts["tags"] == []
    assert "content_text" not in facts

    with_content = (
        await client.get(f"/api/automation/entries/{test_entry.id}/facts?include_content=true", headers=auth_headers)
    ).json()
    assert "content_text" in with_content


async def test_entry_facts_reflect_owner_state(
    client: AsyncClient, auth_headers: dict, test_entry: Entry, db_session: AsyncSession, test_user: User
):
    from app.models.entry_state import UserEntryState

    db_session.add(UserEntryState(user_id=test_user.id, entry_id=test_entry.id, is_read=True, is_starred=True))
    await db_session.flush()
    facts = (await client.get(f"/api/automation/entries/{test_entry.id}/facts", headers=auth_headers)).json()
    assert facts["is_read"] is True and facts["is_starred"] is True


async def test_entry_facts_404(client: AsyncClient, auth_headers: dict):
    resp = await client.get(f"/api/automation/entries/{uuid.uuid4()}/facts", headers=auth_headers)
    assert resp.status_code == 404


async def test_facts_batch(client: AsyncClient, auth_headers: dict, test_entry: Entry):
    resp = await client.post(
        "/api/automation/facts/batch",
        json={"entry_ids": [str(test_entry.id), str(uuid.uuid4())]},
        headers=auth_headers,
    )
    assert resp.status_code == 200
    body = resp.json()
    assert list(body.keys()) == [str(test_entry.id)]


async def test_facts_give_the_source_the_filter_matches_on(
    client: AsyncClient, auth_headers: dict, db_session: AsyncSession, test_entry
):
    """has_observable matches the article's link source (ai, ttp, manual, publisher, sighting)."""
    from app.models.observable import EntryObservable, Observable

    seen = Observable(kind="domain", value=f"c2-{uuid.uuid4().hex[:8]}.example", created_via="ai_extraction")
    db_session.add(seen)
    await db_session.flush()
    db_session.add(EntryObservable(entry_id=test_entry.id, observable_id=seen.id, source="ai"))
    await db_session.flush()

    facts = (await client.get(f"/api/automation/entries/{test_entry.id}/facts", headers=auth_headers)).json()
    assert [(o["value"], o["source"], o["created_via"]) for o in facts["observables"]] == [
        (seen.value, "ai", "ai_extraction")
    ]
