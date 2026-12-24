import asyncio
import json
import logging
import secrets
import time
from datetime import UTC, datetime

import redis as sync_redis
import redis.asyncio as aioredis
from fastapi import APIRouter, Depends, Header, Query, Request
from sqlalchemy import BigInteger, any_, cast, func, or_, select
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.ext.asyncio import AsyncSession
from sse_starlette.sse import EventSourceResponse

from app.config import settings
from app.core.exceptions import AppError
from app.core.security import get_current_user
from app.database import async_session, get_db
from app.models.outbox_event import OutboxEvent
from app.models.user import User
from app.services.api_tokens import SCOPE_EVENTS_READ, require_scope
from app.services.feed_visibility import subscriptions_enabled, visible_feed_ids_query
from app.services.outbox import StreamHorizon, last_event_id_taken
from app.services.outbox_listener import listener

logger = logging.getLogger(__name__)
router = APIRouter()

SSE_CHANNEL_PREFIX = "sse:"
SSE_TICKET_PREFIX = "sse_ticket:"
SSE_TICKET_TTL = 30  # seconds — short-lived, single-use


def publish_event(user_id: str, event_type: str, data: dict) -> None:
    """Publish an SSE event via Redis pub/sub.

    Uses sync Redis so it can be called from any context (API server, Celery worker).
    """
    payload = json.dumps({"event": event_type, "data": data})
    try:
        r = sync_redis.from_url(settings.redis_url, decode_responses=True)
        r.publish(f"{SSE_CHANNEL_PREFIX}{user_id}", payload)
        r.close()
    except Exception:
        logger.debug("Failed to publish SSE event for user %s", user_id, exc_info=True)


def broadcast_event(event_type: str, data: dict) -> None:
    """Publish an SSE event to the broadcast channel (all connected clients).

    Convenience wrapper around publish_event for system-wide notifications.
    """
    publish_event("broadcast", event_type, data)


@router.post("/ticket")
async def create_sse_ticket(user: User = Depends(get_current_user)):
    """Issue a short-lived, single-use ticket for SSE connection.

    This avoids putting the JWT in the EventSource query string where it
    would leak into browser history, server logs, and referer headers.
    """
    ticket = secrets.token_urlsafe(32)
    r = aioredis.from_url(settings.redis_url, decode_responses=True)
    try:
        await r.set(f"{SSE_TICKET_PREFIX}{ticket}", str(user.id), ex=SSE_TICKET_TTL)
    finally:
        await r.aclose()
    return {"ticket": ticket}


@router.get("")
async def event_stream(
    ticket: str = Query(..., description="Single-use SSE ticket obtained from POST /api/events/ticket"),
):
    """SSE endpoint. Authenticates via a short-lived ticket from POST /ticket."""
    r = aioredis.from_url(settings.redis_url, decode_responses=True)
    try:
        key = f"{SSE_TICKET_PREFIX}{ticket}"
        user_id = await r.get(key)
        if not user_id:
            raise AppError(code="unauthorized", message="Invalid or expired ticket", status_code=401)
        # Single-use: delete after claim
        await r.delete(key)
    finally:
        await r.aclose()

    return EventSourceResponse(_subscribe(user_id))


# ── The outbox stream ─────────────────────────────────────────────────
#
# GET /api/events/stream replays outbox_events rows after a cursor and then
# follows new ones, so a consumer (Node-RED's intelfeed in node, a SIEM
# shipper) can resume after a restart. Unlike GET /api/events above, which
# is fire-and-forget Redis pub/sub for the SPA, every event here has an id
# and nothing is lost between connections.

STREAM_BATCH = 500
STREAM_PING_SECONDS = 15.0
# How often an open stream checks that its caller may still read it.
STREAM_RECHECK_SECONDS = 60.0
# The least time between two stream.position frames on one stream.
STREAM_POSITION_SECONDS = 15.0
# How soon the stream looks again while a transaction that may hold an
# unserved event is still open.
STREAM_SETTLE_POLL_SECONDS = 1.0


async def stream_caller_now(bearer: str | None, user_id) -> User | None:
    """The stream's caller as they are now, or None when the stream must close.

    A stream stays open for hours, so the sign-in check made when it opened
    goes stale: the account can be deactivated or demoted, a personal access
    token revoked, a session token expired or signed out. The returned copy
    carries the current role, which is what decides the events the caller
    sees.
    """
    from fastapi import HTTPException

    from app.core.public_access import bearer_credential
    from app.core.security import decode_token, is_token_blacklisted
    from app.models.api_token import ApiToken
    from app.services.api_tokens import hash_token, is_pat

    token = bearer_credential(bearer)
    async with async_session() as db:
        if token and is_pat(token):
            row = (
                await db.execute(select(ApiToken).where(ApiToken.token_hash == hash_token(token)))
            ).scalar_one_or_none()
            expired = row is not None and row.expires_at is not None and row.expires_at <= datetime.now(UTC)
            if row is None or row.revoked_at is not None or expired or SCOPE_EVENTS_READ not in (row.scopes or ()):
                return None
        else:
            try:
                payload = decode_token(token or "")
            except HTTPException:
                return None
            jti = payload.get("jti")
            if jti and await is_token_blacklisted(jti):
                return None
        user = await db.get(User, user_id)
        if user is None or not user.is_active:
            return None
        return User(id=user.id, role=user.role, username=user.username)


def stream_reset(cursor: int | None, *, oldest: int | None, newest: int) -> dict | None:
    """The ``stream.reset`` frame's data when ``cursor`` cannot be resumed from, else None.

    ``oldest`` is the lowest id still kept, ``newest`` the last id taken.
    """
    if cursor is None:
        return None
    pruned_past = bool(cursor) and oldest is not None and cursor < oldest - 1
    if pruned_past or cursor > newest:
        return {"oldest": oldest, "newest": newest, "requested_after": cursor}
    return None


def outbox_visibility_filters(user: User, *, feed_visibility=None) -> list:
    """WHERE clauses limiting outbox rows to what ``user`` may see.

    Admins (and the system service account) see everything. Everyone else:
    ``all`` events, their own ``owner`` events, and ``feed`` events from
    feeds they can see (``feed_visibility``: a Select of feed ids).
    """
    if user.role in ("admin", "system"):
        return []
    allowed = [
        OutboxEvent.audience == "all",
        (OutboxEvent.audience == "owner") & (OutboxEvent.owner_user_id == user.id),
    ]
    feed_clause = (OutboxEvent.audience == "feed") & (
        OutboxEvent.feed_id.is_(None)
        if feed_visibility is None
        else OutboxEvent.feed_id.is_(None) | OutboxEvent.feed_id.in_(feed_visibility)
    )
    allowed.append(feed_clause)
    return [or_(*allowed)]


async def fetch_outbox_events(
    db: AsyncSession,
    *,
    user: User,
    after: int,
    types: list[str] | None,
    limit: int = STREAM_BATCH,
    upto: int | None = None,
    ids: list[int] | None = None,
) -> list[OutboxEvent]:
    """The next batch of visible events past the cursor, oldest first.

    ``upto`` is the stream's horizon (app.services.outbox.StreamHorizon):
    ids above it wait until no earlier id can still commit. ``ids`` limits
    the batch to those rows.
    """
    feed_visibility = None
    if user.role not in ("admin", "system"):
        feed_visibility = visible_feed_ids_query(user.id, enabled=await subscriptions_enabled(db), include_muted=True)
    q = (
        select(OutboxEvent)
        .where(OutboxEvent.id > after, *outbox_visibility_filters(user, feed_visibility=feed_visibility))
        .order_by(OutboxEvent.id)
        .limit(limit)
    )
    if types:
        q = q.where(OutboxEvent.type.in_(types))
    if upto is not None:
        q = q.where(OutboxEvent.id <= upto)
    if ids is not None:
        # One array argument: IN sends one per id, and a long transaction's
        # late events can outnumber the 32,767 a query may have.
        q = q.where(OutboxEvent.id == any_(cast(ids, ARRAY(BigInteger))))
    return list((await db.execute(q)).scalars().all())


async def stream_step(
    db: AsyncSession, *, horizon: StreamHorizon, user: User, pos: int, types: list[str] | None
) -> tuple[list[tuple[OutboxEvent, bool]], int, bool]:
    """One turn of a stream: the events to send, the new position, and whether to turn again at once.

    Each event comes with whether its id may be sent as the SSE ``id:``,
    which a consumer saves as its cursor. While the horizon is holding (it
    went on without a slow transaction, see StreamHorizon) events are sent
    without one, so the consumer's cursor stays below that transaction's
    events and a reconnect replays them. The events of a transaction that
    has now ended are sent first, late.
    """
    upto = await horizon.advance(db)
    out: list[tuple[OutboxEvent, bool]] = []
    ended = horizon.take_ended()
    if ended is not None:
        visible = (
            (
                await db.execute(
                    select(OutboxEvent.id).where(OutboxEvent.id > ended, OutboxEvent.id <= pos).order_by(OutboxEvent.id)
                )
            )
            .scalars()
            .all()
        )
        late = [i for i in visible if not horizon.was_passed(i)]
        if late:
            rows = await fetch_outbox_events(db, user=user, after=ended, types=types, limit=len(late), ids=late)
            out.extend((row, False) for row in rows)
        horizon.passed(late)
        horizon.late_done()
    if not horizon.holding:
        rows = await fetch_outbox_events(db, user=user, after=pos, types=types, upto=upto)
        out.extend((row, True) for row in rows)
        return out, (rows[-1].id if rows else max(pos, upto)), bool(rows)
    # Holding: read the ids this turn can see first, then only those rows, so
    # what is recorded as passed is exactly what was offered to the caller.
    seen = list(
        (
            await db.execute(
                select(OutboxEvent.id)
                .where(OutboxEvent.id > pos, OutboxEvent.id <= upto)
                .order_by(OutboxEvent.id)
                .limit(STREAM_BATCH)
            )
        )
        .scalars()
        .all()
    )
    if seen:
        rows = await fetch_outbox_events(db, user=user, after=pos, types=types, ids=seen)
        out.extend((row, False) for row in rows)
    horizon.passed(seen)
    full = len(seen) == STREAM_BATCH
    return out, (seen[-1] if full else max(pos, upto)), full or bool(out)


def _event_data(row: OutboxEvent) -> str:
    return json.dumps(
        {
            "id": row.id,
            "type": row.type,
            "occurred_at": row.occurred_at.isoformat() if row.occurred_at else None,
            "entry_id": str(row.entry_id) if row.entry_id else None,
            "feed_id": str(row.feed_id) if row.feed_id else None,
            "subject_type": row.subject_type,
            "subject_id": row.subject_id,
            "audience": row.audience,
            "caused_by_flow": row.caused_by_flow,
            "depth": row.depth,
            "payload": row.payload or {},
        }
    )


@router.get("/stream")
async def outbox_stream(
    request: Request,
    after: int | None = Query(None, ge=0, description="Replay events with an id greater than this"),
    types: str | None = Query(None, description="Comma-separated event types to include"),
    last_event_id: str | None = Header(None, alias="Last-Event-ID"),
    user: User = Depends(get_current_user),
    _scope: None = Depends(require_scope(SCOPE_EVENTS_READ)),
    auth_db: AsyncSession = Depends(get_db),
):
    """The resumable event stream (SSE).

    Auth: a session JWT, or a personal access token with ``events:read``.
    An event carries an ``id:``; reconnect with ``?after=<id>`` or the
    ``Last-Event-ID`` header. No cursor starts from now; ``?after=0``
    replays everything retained.

    Delivery is at least once. A transaction that stays open more than a
    few seconds after writing an event (a slow feed fetch) is not waited
    for: later events are sent meanwhile, and its own when it commits, out
    of id order. Until then events are sent with no ``id:``, so the
    caller's cursor stays where a reconnect replays all of them; the
    event's own id is in its data for a consumer to drop repeats by.

    Two frames carry no event and no ``id:``:

    - ``stream.reset`` comes first when the cursor cannot be resumed from:
      it predates the oldest kept row (retention pruned past it), or it is
      above the newest id (the database was restored from an older copy).
      In the second case the stream goes on from the newest id.
    - ``stream.position`` (``{"id": n}``) is sent while the stream is idle
      and its position has moved past events the caller did not receive
      (other types, other audiences). A consumer saves it as its cursor, so
      one that listens for rare events still resumes from a recent id.

    The stream closes when the caller's account is deactivated, their
    personal access token is revoked or expires, or their session token
    expires or is signed out (checked every STREAM_RECHECK_SECONDS). A
    changed role changes which events they are sent.
    """
    cursor = after
    if cursor is None and last_event_id:
        try:
            cursor = int(last_event_id)
        except ValueError:
            cursor = None
    type_list = [t.strip() for t in types.split(",") if t.strip()] if types else None
    # The request's session looked the user up and would keep its pooled
    # connection until the stream ends. Release it now: only id and role
    # are read from ``user`` after this.
    user_view = User(id=user.id, role=user.role, username=user.username)
    bearer = request.headers.get("authorization")
    await auth_db.close()

    async def gen():
        caller = user_view
        checked_at = time.monotonic()
        horizon = StreamHorizon()
        pos = cursor
        # Sessions are short-lived, one per batch: a stream open for hours
        # must not hold a pooled connection the whole time.
        async with async_session() as db:
            oldest = (await db.execute(select(func.min(OutboxEvent.id)))).scalar()
            newest = await last_event_id_taken(db)
            if pos is None:
                # From now: the newest committed id. An id taken but not yet
                # committed is above it and is still served.
                pos = (await db.execute(select(func.max(OutboxEvent.id)))).scalar() or 0
        reset = stream_reset(cursor, oldest=oldest, newest=newest)
        if reset is not None:
            yield {"event": "stream.reset", "data": json.dumps(reset)}
        if pos > newest:
            pos = newest
        # The cursor the caller already has: what it sent, or nothing.
        announced = cursor if cursor is not None and cursor <= newest else None
        announced_at = float("-inf")
        version = listener.version
        while not await request.is_disconnected():
            if time.monotonic() - checked_at >= STREAM_RECHECK_SECONDS:
                caller = await stream_caller_now(bearer, caller.id)
                if caller is None:
                    return
                checked_at = time.monotonic()
            was_holding = horizon.holding
            async with async_session() as db:
                frames, pos, again = await stream_step(db, horizon=horizon, user=caller, pos=pos, types=type_list)
            for row, with_id in frames:
                frame = {"event": row.type, "data": _event_data(row)}
                if with_id:
                    frame["id"] = str(row.id)
                    announced = row.id
                yield frame
            if was_holding and not horizon.holding:
                # The held events are out: let the caller's cursor catch up now.
                announced_at = float("-inf")
            if again:
                continue
            # Nothing more for this caller up to the horizon: tell it where
            # the stream now stands. Not while holding: its cursor has to
            # stay below the events still to come.
            if horizon.holding:
                pass
            elif pos != announced and time.monotonic() - announced_at >= STREAM_POSITION_SECONDS:
                yield {"event": "stream.position", "data": json.dumps({"id": pos})}
                announced = pos
                announced_at = time.monotonic()
            # A rollback sends no notification, so poll while a writer is
            # being waited for or held for.
            wait = STREAM_SETTLE_POLL_SECONDS if horizon.waiting or horizon.holding else STREAM_PING_SECONDS
            version = await listener.wait_for_change(version, wait)

    return EventSourceResponse(gen(), ping=int(STREAM_PING_SECONDS))


@router.get("/recent")
async def recent_events(
    after: int | None = Query(None, ge=0, description="Only events with an id greater than this"),
    types: str | None = Query(None, description="Comma-separated event types to include"),
    limit: int = Query(200, ge=1, le=500),
    user: User = Depends(get_current_user),
    _scope: None = Depends(require_scope(SCOPE_EVENTS_READ)),
    db: AsyncSession = Depends(get_db),
):
    """The newest events the caller may see, newest first: the Automation
    page's Events tab polls this (a browser can't send its token on an SSE
    connection). Same visibility as the stream."""
    type_list = [t.strip() for t in types.split(",") if t.strip()] if types else None
    feed_visibility = None
    if user.role not in ("admin", "system"):
        feed_visibility = visible_feed_ids_query(user.id, enabled=await subscriptions_enabled(db), include_muted=True)
    q = (
        select(OutboxEvent)
        .where(*outbox_visibility_filters(user, feed_visibility=feed_visibility))
        .order_by(OutboxEvent.id.desc())
        .limit(limit)
    )
    if after is not None:
        q = q.where(OutboxEvent.id > after)
    if type_list:
        q = q.where(OutboxEvent.type.in_(type_list))
    rows = (await db.execute(q)).scalars().all()
    return [json.loads(_event_data(row)) for row in rows]


async def _subscribe(user_id: str):
    """Async generator that subscribes to user + broadcast Redis channels and yields SSE events."""
    r = aioredis.from_url(settings.redis_url, decode_responses=True)
    pubsub = r.pubsub()
    user_channel = f"{SSE_CHANNEL_PREFIX}{user_id}"
    broadcast_channel = f"{SSE_CHANNEL_PREFIX}broadcast"
    await pubsub.subscribe(user_channel, broadcast_channel)

    try:
        while True:
            try:
                message = await asyncio.wait_for(
                    pubsub.get_message(ignore_subscribe_messages=True, timeout=1.0),
                    timeout=30.0,
                )
                if message and message["type"] == "message":
                    payload = json.loads(message["data"])
                    yield {
                        "event": payload["event"],
                        "data": json.dumps(payload["data"]),
                    }
            except TimeoutError:
                # Send keepalive ping every 30s
                yield {"event": "ping", "data": ""}
    finally:
        await pubsub.unsubscribe(user_channel, broadcast_channel)
        await pubsub.aclose()
        await r.aclose()
