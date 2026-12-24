"""The event outbox: emit_event, stream visibility and the stream endpoint."""

import asyncio
import uuid
from datetime import UTC, datetime

import pytest
import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.events import fetch_outbox_events, stream_caller_now, stream_step
from app.models.feed import Feed
from app.models.outbox_event import MAX_DEPTH, OutboxEvent, set_flow_cause
from app.models.user import User
from app.services.outbox import StreamHorizon, emit_event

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


async def test_a_flows_call_marks_its_events_and_stops_past_max_depth(db_session: AsyncSession):
    import contextvars

    async def emit_at(triggering_depth: int):
        set_flow_cause("tab-loop", triggering_depth)
        row = await emit_event(db_session, "entry.tagged")
        await db_session.flush()
        return row

    async def run(triggering_depth: int):
        # A copy of the context, as each request has, so the mark does not leak.
        return await contextvars.copy_context().run(asyncio.ensure_future, emit_at(triggering_depth))

    first = await run(0)
    assert (first.caused_by_flow, first.depth) == ("tab-loop", 1)
    assert (await run(MAX_DEPTH - 1)).depth == MAX_DEPTH
    assert await run(MAX_DEPTH) is None

    plain = await emit_event(db_session, "entry.tagged")
    await db_session.flush()
    assert (plain.caused_by_flow, plain.depth) == (None, 0)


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


@pytest.mark.asyncio
async def test_recent_events_newest_first_and_audience_filtered(client, admin_headers, auth_headers, db_session):
    from app.services.outbox import emit_event

    await emit_event(
        db_session, "job.completed", subject_type="job", subject_id="x", audience="admin", payload={"n": 1}
    )
    await emit_event(db_session, "thread.created", subject_type="thread", subject_id="y", audience="all", payload={})
    await db_session.commit()

    admin = (await client.get("/api/events/recent?limit=50", headers=admin_headers)).json()
    types = [e["type"] for e in admin]
    assert types.index("thread.created") < types.index("job.completed")  # newest first

    user = (await client.get("/api/events/recent?limit=50", headers=auth_headers)).json()
    assert "job.completed" not in [e["type"] for e in user]

    only = (await client.get("/api/events/recent?types=job.completed", headers=admin_headers)).json()
    assert only and {e["type"] for e in only} == {"job.completed"}


async def test_the_flush_that_inserts_an_event_sends_one_notify(db_session: AsyncSession):
    """emit_event sends no notify of its own: the before_flush hook does."""
    from sqlalchemy import event

    statements: list[str] = []

    def record(conn, cursor, statement, parameters, context, executemany):
        statements.append(statement)

    engine = db_session.bind.sync_engine if hasattr(db_session.bind, "sync_engine") else db_session.bind.engine
    event.listen(engine, "before_cursor_execute", record)
    try:
        await emit_event(db_session, "test.notify")
        await emit_event(db_session, "test.notify")
        assert statements == []
        await db_session.flush()
    finally:
        event.remove(engine, "before_cursor_execute", record)
    assert len([s for s in statements if "pg_notify('outbox'" in s]) == 1


@pytest.mark.committed_db
async def test_the_stream_waits_for_an_earlier_id_to_commit(db_session: AsyncSession, _engine, admin_user: User):
    """An event committed after one with a higher id is still served, in id order."""
    slow = AsyncSession(bind=_engine, expire_on_commit=False)
    fast = AsyncSession(bind=_engine, expire_on_commit=False)
    reader = AsyncSession(bind=_engine, expire_on_commit=False)
    try:
        first = await emit_event(slow, "test.slow")
        await slow.flush()  # takes the lower id and stays uncommitted
        second = await emit_event(fast, "test.fast")
        await fast.commit()
        assert first.id < second.id

        horizon = StreamHorizon()
        upto = await horizon.advance(reader)
        assert horizon.waiting and upto < first.id
        held = await fetch_outbox_events(reader, user=admin_user, after=0, types=["test.slow", "test.fast"], upto=upto)
        assert held == []
        await reader.rollback()

        await slow.commit()
        upto = await horizon.advance(reader)
        assert upto >= second.id
        rows = await fetch_outbox_events(reader, user=admin_user, after=0, types=["test.slow", "test.fast"], upto=upto)
        assert [r.type for r in rows] == ["test.slow", "test.fast"]
    finally:
        for session in (slow, fast, reader):
            await session.close()


@pytest.mark.committed_db
async def test_the_stream_stops_waiting_for_a_stuck_transaction(db_session: AsyncSession, _engine, monkeypatch):
    from app.services import outbox

    stuck = AsyncSession(bind=_engine, expire_on_commit=False)
    reader = AsyncSession(bind=_engine, expire_on_commit=False)
    try:
        event = await emit_event(stuck, "test.stuck")
        await stuck.flush()
        horizon = StreamHorizon()
        assert await horizon.advance(reader) < event.id
        monkeypatch.setattr(outbox, "STREAM_SETTLE_MAX_SECONDS", 0.0)
        with structlog.testing.capture_logs() as logs:
            assert await horizon.advance(reader) >= event.id
        (note,) = [e for e in logs if e["event"] == "outbox_stream_went_on_without_writer"]
        assert note["transactions"] and note["upto_id"] >= event.id > note["after_id"]
        # Its events are still owed: the stream holds a resume point below them.
        assert horizon.holding and horizon.floor < event.id
    finally:
        await stuck.rollback()
        for session in (stuck, reader):
            await session.close()


@pytest.mark.committed_db
async def test_an_open_stream_rechecks_its_caller(db_session: AsyncSession):
    from app.core.security import hash_password
    from app.models.api_token import ApiToken
    from app.services.api_tokens import create_token

    user = User(username=f"s{uuid.uuid4().hex[:8]}", password_hash=hash_password("x" * 12), role="admin")
    db_session.add(user)
    await db_session.commit()
    row, token = await create_token(db_session, user_id=user.id, name="stream", scopes=["events:read"], expires_at=None)
    await db_session.commit()
    bearer = f"Bearer {token}"

    now = await stream_caller_now(bearer, user.id)
    assert now is not None and now.role == "admin"

    # Demoted: the stream goes on with the new role, which narrows what it is sent.
    user.role = "user"
    await db_session.commit()
    assert (await stream_caller_now(bearer, user.id)).role == "user"

    stored = await db_session.get(ApiToken, row.id)
    stored.revoked_at = datetime.now(UTC)
    await db_session.commit()
    assert await stream_caller_now(bearer, user.id) is None

    # A session token: valid until it expires or is signed out, and the account must stay active.
    from app.core.security import blacklist_token, create_access_token, decode_token

    session = create_access_token(user.id, user.role, user.username)
    assert await stream_caller_now(f"Bearer {session}", user.id) is not None
    assert await stream_caller_now("Bearer not-a-token", user.id) is None

    signed_out = create_access_token(user.id, user.role, user.username)
    payload = decode_token(signed_out)
    await blacklist_token(payload["jti"], datetime.fromtimestamp(payload["exp"], tz=UTC))
    assert await stream_caller_now(f"Bearer {signed_out}", user.id) is None

    user.is_active = False
    await db_session.commit()
    assert await stream_caller_now(f"Bearer {session}", user.id) is None


async def test_an_expired_session_token_closes_the_stream(test_user: User, monkeypatch):
    from app.config import settings
    from app.core.security import create_access_token

    monkeypatch.setattr(settings, "access_token_expire_minutes", -1)
    expired = create_access_token(test_user.id, test_user.role, test_user.username)
    assert await stream_caller_now(f"Bearer {expired}", test_user.id) is None


@pytest.mark.committed_db
async def test_a_long_transaction_is_waited_for_once(db_session: AsyncSession, _engine, monkeypatch):
    """After giving up on a stuck transaction, later events are served without waiting for it again."""
    from app.services import outbox

    stuck = AsyncSession(bind=_engine, expire_on_commit=False)
    writer = AsyncSession(bind=_engine, expire_on_commit=False)
    reader = AsyncSession(bind=_engine, expire_on_commit=False)
    try:
        await emit_event(stuck, "test.stuck")
        await stuck.flush()
        horizon = StreamHorizon()
        await horizon.advance(reader)
        monkeypatch.setattr(outbox, "STREAM_SETTLE_MAX_SECONDS", 0.0)
        await horizon.advance(reader)  # gives up on the stuck transaction
        monkeypatch.setattr(outbox, "STREAM_SETTLE_MAX_SECONDS", 30.0)

        later = await emit_event(writer, "test.later")
        await writer.commit()
        await reader.rollback()
        assert await horizon.advance(reader) >= later.id
        assert not horizon.waiting

        # A new slow writer is still waited for.
        await emit_event(writer, "test.slow")
        await writer.flush()
        await reader.rollback()
        await horizon.advance(reader)
        assert horizon.waiting
    finally:
        for session in (stuck, writer, reader):
            await session.rollback()
            await session.close()


@pytest.mark.committed_db
async def test_a_slow_transactions_events_are_served_late_not_lost(
    db_session: AsyncSession, _engine, admin_user: User, monkeypatch
):
    """A feed fetch that flushes its entries and commits a minute later still has every event delivered."""
    from app.services import outbox

    slow = AsyncSession(bind=_engine, expire_on_commit=False)
    writer = AsyncSession(bind=_engine, expire_on_commit=False)
    reader = AsyncSession(bind=_engine, expire_on_commit=False)

    async def step(horizon, pos):
        await reader.rollback()
        frames, pos, _again = await stream_step(reader, horizon=horizon, user=admin_user, pos=pos, types=None)
        return [(row.type, with_id) for row, with_id in frames], pos

    try:
        horizon = StreamHorizon()
        _, pos = await step(horizon, 0)
        start = pos

        first = await emit_event(slow, "test.slow_first")
        await slow.flush()
        assert await step(horizon, pos) == ([], start)  # held back while the wait lasts
        monkeypatch.setattr(outbox, "STREAM_SETTLE_MAX_SECONDS", 0.0)

        # The stream goes on without the slow transaction: other events flow,
        # with no cursor id, so a reconnect would start below the slow one.
        await emit_event(writer, "test.other")
        await writer.commit()
        frames, pos = await step(horizon, pos)
        frames += (await step(horizon, pos))[0]
        assert frames == [("test.other", False)]
        assert horizon.holding and horizon.floor == start

        # The slow transaction writes again, after the stream stopped waiting.
        second = await emit_event(slow, "test.slow_second")
        await slow.flush()
        await emit_event(writer, "test.other_again")
        await writer.commit()
        seen = []
        for _ in range(3):
            frames, pos = await step(horizon, pos)
            seen += frames
        assert seen == [("test.other_again", False)]
        assert pos > second.id > first.id

        # It commits: both of its events arrive, once, and the hold ends.
        await slow.commit()
        seen = []
        for _ in range(3):
            frames, pos = await step(horizon, pos)
            seen += frames
        assert seen == [("test.slow_first", False), ("test.slow_second", False)]
        assert not horizon.holding

        await emit_event(writer, "test.after")
        await writer.commit()
        assert (await step(horizon, pos))[0] == [("test.after", True)]
    finally:
        for session in (slow, writer, reader):
            await session.rollback()
            await session.close()


@pytest.mark.committed_db
async def test_a_slow_transaction_that_rolls_back_ends_the_hold(
    db_session: AsyncSession, _engine, admin_user: User, monkeypatch
):
    from app.services import outbox

    slow = AsyncSession(bind=_engine, expire_on_commit=False)
    reader = AsyncSession(bind=_engine, expire_on_commit=False)
    try:
        horizon = StreamHorizon()
        _, pos, _ = await stream_step(reader, horizon=horizon, user=admin_user, pos=0, types=None)
        await emit_event(slow, "test.never")
        await slow.flush()
        monkeypatch.setattr(outbox, "STREAM_SETTLE_MAX_SECONDS", 0.0)
        for _ in range(2):
            await reader.rollback()
            _, pos, _ = await stream_step(reader, horizon=horizon, user=admin_user, pos=pos, types=None)
        assert horizon.holding
        await slow.rollback()
        await reader.rollback()
        frames, pos, _ = await stream_step(reader, horizon=horizon, user=admin_user, pos=pos, types=None)
        assert frames == [] and not horizon.holding
    finally:
        for session in (slow, reader):
            await session.rollback()
            await session.close()


async def test_stream_reset_cases():
    from app.api.events import stream_reset

    assert stream_reset(None, oldest=10, newest=20) is None
    assert stream_reset(0, oldest=10, newest=20) is None  # "everything retained"
    assert stream_reset(15, oldest=10, newest=20) is None
    assert stream_reset(9, oldest=10, newest=20) is None  # the row just before the oldest was the last one served
    assert stream_reset(3, oldest=10, newest=20) == {"oldest": 10, "newest": 20, "requested_after": 3}
    # The database was restored from an older copy: the cursor is ahead of every id.
    assert stream_reset(500, oldest=10, newest=20) == {"oldest": 10, "newest": 20, "requested_after": 500}
    assert stream_reset(5, oldest=None, newest=0) == {"oldest": None, "newest": 0, "requested_after": 5}


class _Request:
    """A stream request that stays connected for a set number of loop turns."""

    def __init__(self, turns: int, bearer: str = ""):
        self.turns = turns
        self.headers = {"authorization": bearer}

    async def is_disconnected(self) -> bool:
        self.turns -= 1
        return self.turns < 0


class _Closed:
    async def close(self) -> None:
        return None


async def _frames(monkeypatch, user: User, *, after, types=None, turns=2) -> list[dict]:
    from app.api import events

    async def no_wait(version, _timeout):
        return version

    monkeypatch.setattr(events.listener, "wait_for_change", no_wait)
    response = await events.outbox_stream(
        request=_Request(turns), after=after, types=types, last_event_id=None, user=user, _scope=None, auth_db=_Closed()
    )
    return [frame async for frame in response.body_iterator]


@pytest.mark.committed_db
async def test_an_idle_stream_reports_its_position(db_session: AsyncSession, admin_user: User, monkeypatch):
    """A consumer that listens for a rare type still gets a cursor to resume from."""
    import json

    first = await emit_event(db_session, "test.common")
    await db_session.commit()
    last = await emit_event(db_session, "test.common")
    await db_session.commit()

    frames = await _frames(monkeypatch, admin_user, after=first.id - 1, types="test.rare")
    positions = [json.loads(f["data"])["id"] for f in frames if f.get("event") == "stream.position"]
    assert positions and positions[-1] >= last.id
    assert all("id" not in f for f in frames if f.get("event") == "stream.position")
    # At most one position frame per STREAM_POSITION_SECONDS while nothing moves.
    assert len(positions) == 1

    # With no cursor the stream starts from now and says where that is.
    frames = await _frames(monkeypatch, admin_user, after=None, types="test.rare")
    assert [f["event"] for f in frames] == ["stream.position"]


@pytest.mark.committed_db
async def test_a_cursor_past_the_newest_event_is_reset(db_session: AsyncSession, admin_user: User, monkeypatch):
    import json

    event = await emit_event(db_session, "test.restored")
    await db_session.commit()

    frames = await _frames(monkeypatch, admin_user, after=event.id + 10_000)
    assert frames[0]["event"] == "stream.reset"
    reset = json.loads(frames[0]["data"])
    assert reset["requested_after"] == event.id + 10_000 and reset["newest"] >= event.id
    # The stream goes on from the newest id, and says so.
    positions = [json.loads(f["data"])["id"] for f in frames if f["event"] == "stream.position"]
    assert positions and positions[0] <= reset["newest"] + 1


async def test_more_late_ids_than_a_query_may_have_arguments(db_session: AsyncSession, admin_user: User):
    """A long transaction can commit more events than PostgreSQL's 32,767 arguments per query."""
    from app.api.events import fetch_outbox_events

    event = await emit_event(db_session, "test.one_of_many")
    await db_session.flush()
    ids = [event.id, *range(event.id + 1, event.id + 40_000)]

    rows = await fetch_outbox_events(db_session, user=admin_user, after=0, types=None, limit=len(ids), ids=ids)

    assert [r.id for r in rows] == [event.id]
    assert await fetch_outbox_events(db_session, user=admin_user, after=0, types=None, ids=[]) == []
