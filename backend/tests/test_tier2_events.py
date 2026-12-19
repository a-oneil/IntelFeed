"""Tier-2 outbox events: the analyst-action and lifecycle emits added for
Node-RED flows. Each test drives the real endpoint and reads outbox_events."""

import uuid

import pytest
from sqlalchemy import select

from app.models.entry import Entry
from app.models.feed import Feed
from app.models.outbox_event import OutboxEvent


async def _entry(db):
    feed = Feed(title="t", url=f"https://t.example/{uuid.uuid4()}", feed_type="rss")
    db.add(feed)
    await db.flush()
    e = Entry(feed_id=feed.id, guid=str(uuid.uuid4()), title="e", content_text="x")
    db.add(e)
    await db.flush()
    return e


async def _events_of(db, type_: str) -> list[OutboxEvent]:
    return (await db.execute(select(OutboxEvent).where(OutboxEvent.type == type_))).scalars().all()


@pytest.mark.asyncio
async def test_star_emits_owner_event(client, auth_headers, db_session):
    entry = await _entry(db_session)
    await db_session.commit()
    resp = await client.put(f"/api/entries/{entry.id}/star", headers=auth_headers)
    assert resp.status_code == 200 and resp.json()["is_starred"] is True
    events = await _events_of(db_session, "entry.starred")
    assert len(events) == 1
    assert events[0].audience == "owner"
    # Un-star emits nothing.
    await client.put(f"/api/entries/{entry.id}/star", headers=auth_headers)
    assert len(await _events_of(db_session, "entry.starred")) == 1


@pytest.mark.asyncio
async def test_comment_and_mention_events(client, auth_headers, admin_user, db_session):
    entry = await _entry(db_session)
    await db_session.commit()
    resp = await client.post(
        "/api/comments",
        json={
            "commentable_type": "entry",
            "commentable_id": str(entry.id),
            "content": f"ping @{admin_user.username}",
        },
        headers=auth_headers,
    )
    assert resp.status_code in (200, 201)
    assert len(await _events_of(db_session, "comment.created")) == 1
    mentions = await _events_of(db_session, "user.mentioned")
    assert len(mentions) == 1
    assert mentions[0].owner_user_id == admin_user.id


@pytest.mark.asyncio
async def test_note_emits_event(client, auth_headers, db_session):
    entry = await _entry(db_session)
    await db_session.commit()
    resp = await client.post(
        f"/api/notes/entry/{entry.id}",
        json={"title": "note", "content_markdown": "note body"},
        headers=auth_headers,
    )
    assert resp.status_code in (200, 201)
    assert len(await _events_of(db_session, "entry.noted")) == 1


@pytest.mark.asyncio
async def test_requirement_fulfilled_event(client, admin_headers, db_session):
    made = await client.post(
        "/api/requirements",
        json={"title": "Watch the sector", "description": "d", "priority": "medium"},
        headers=admin_headers,
    )
    assert made.status_code in (200, 201), made.text
    rid = made.json()["id"]
    resp = await client.post(f"/api/requirements/{rid}/fulfill", json={}, headers=admin_headers)
    assert resp.status_code == 200, resp.text
    events = await _events_of(db_session, "requirement.fulfilled")
    assert len(events) == 1
    assert events[0].payload["title"] == "Watch the sector"
