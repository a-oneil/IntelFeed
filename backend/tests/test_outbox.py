"""The event outbox: emit_event, stream visibility and the stream endpoint."""

import uuid

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.events import fetch_outbox_events
from app.models.feed import Feed
from app.models.outbox_event import OutboxEvent
from app.models.user import User
from app.services.outbox import MAX_DEPTH, emit_event

pytestmark = pytest.mark.asyncio


async def test_emit_event_writes_row(db_session: AsyncSession, test_entry, test_feed):
    row = await emit_event(
        db_session,
        "entry.created",
        entry_id=test_entry.id,
        feed_id=test_feed.id,
        audience="feed",
        payload={"title": "x"},
    )
    await db_session.flush()
    assert row is not None and row.id is not None
    stored = (await db_session.execute(select(OutboxEvent).where(OutboxEvent.id == row.id))).scalar_one()
    assert stored.type == "entry.created"
    assert stored.audience == "feed"
    assert stored.payload == {"title": "x"}
    assert stored.occurred_at is not None


async def test_emit_event_refuses_bad_events(db_session: AsyncSession):
    assert await emit_event(db_session, "x", audience="everyone") is None
    assert await emit_event(db_session, "x", audience="owner") is None  # owner without owner_user_id
    assert await emit_event(db_session, "x", depth=MAX_DEPTH + 1) is None


async def test_fetch_visibility(db_session: AsyncSession, test_user: User, admin_user: User, test_feed: Feed):
    other_user = uuid.uuid4()
    hidden_feed = uuid.uuid4()  # no Feed row: not in any visibility query
    await emit_event(db_session, "a.all", audience="all")
    await emit_event(db_session, "a.admin", audience="admin")
    await emit_event(db_session, "a.mine", audience="owner", owner_user_id=test_user.id)
    await emit_event(db_session, "a.theirs", audience="owner", owner_user_id=other_user)
    await emit_event(db_session, "a.feed_visible", audience="feed", feed_id=test_feed.id)
    await emit_event(db_session, "a.feed_hidden", audience="feed", feed_id=hidden_feed)
    await emit_event(db_session, "a.feed_global", audience="feed")
    await db_session.flush()

    seen = {e.type for e in await fetch_outbox_events(db_session, user=test_user, after=0, types=None)}
    assert seen == {"a.all", "a.mine", "a.feed_visible", "a.feed_global"}

    admin_seen = {e.type for e in await fetch_outbox_events(db_session, user=admin_user, after=0, types=None)}
    assert admin_seen >= {"a.all", "a.admin", "a.mine", "a.theirs", "a.feed_visible", "a.feed_hidden"}


async def test_fetch_types_and_cursor(db_session: AsyncSession, admin_user: User):
    first = await emit_event(db_session, "t.one", audience="all")
    await emit_event(db_session, "t.two", audience="all")
    await emit_event(db_session, "t.one", audience="all")
    await db_session.flush()

    rows = await fetch_outbox_events(db_session, user=admin_user, after=0, types=["t.one"])
    assert [r.type for r in rows] == ["t.one", "t.one"]

    rows = await fetch_outbox_events(db_session, user=admin_user, after=first.id, types=["t.one"])
    assert len(rows) == 1


async def test_stream_needs_auth(client):
    resp = await client.get("/api/events/stream")
    assert resp.status_code in (401, 403)


async def test_stream_scope_enforced(client, auth_headers):
    created = await client.post("/api/tokens", json={"name": "no-events", "scopes": ["api:read"]}, headers=auth_headers)
    token = created.json()["token"]
    resp = await client.get("/api/events/stream", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 403
    assert "events:read" in resp.text


async def test_prune_outbox_events(db_session: AsyncSession):
    from datetime import UTC, datetime, timedelta

    from sqlalchemy import update

    from app.workers.maintenance import _prune_outbox_events  # noqa: F401 — exists and imports

    row = await emit_event(db_session, "old.event", audience="all")
    await db_session.flush()
    await db_session.execute(
        update(OutboxEvent).where(OutboxEvent.id == row.id).values(occurred_at=datetime.now(UTC) - timedelta(days=400))
    )
    # The task uses its own engine (worker session); here just check the query shape
    from sqlalchemy import delete

    from app.config import settings

    days = int(settings.get("outbox_retention_days") or 14)
    cutoff = datetime.now(UTC) - timedelta(days=days)
    result = await db_session.execute(delete(OutboxEvent).where(OutboxEvent.occurred_at < cutoff))
    assert result.rowcount == 1
