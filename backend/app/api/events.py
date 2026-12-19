import asyncio
import json
import logging
import secrets

import redis as sync_redis
import redis.asyncio as aioredis
from fastapi import APIRouter, Depends, Header, Query, Request
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sse_starlette.sse import EventSourceResponse

from app.config import settings
from app.core.exceptions import AppError
from app.core.security import get_current_user
from app.database import async_session
from app.models.outbox_event import OutboxEvent
from app.models.user import User
from app.services.api_tokens import SCOPE_EVENTS_READ, require_scope
from app.services.feed_visibility import subscriptions_enabled, visible_feed_ids_query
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
) -> list[OutboxEvent]:
    """The next batch of visible events past the cursor, oldest first."""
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
    return list((await db.execute(q)).scalars().all())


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
):
    """The resumable event stream (SSE).

    Auth: a session JWT, or a personal access token with ``events:read``.
    Every event carries an ``id:``; reconnect with ``?after=<id>`` or the
    ``Last-Event-ID`` header. No cursor starts from now; ``?after=0``
    replays everything retained. When the cursor predates the oldest kept
    row (retention pruned past it), a ``stream.reset`` event comes first.
    """
    cursor = after
    if cursor is None and last_event_id:
        try:
            cursor = int(last_event_id)
        except ValueError:
            cursor = None
    type_list = [t.strip() for t in types.split(",") if t.strip()] if types else None

    async def gen():
        pos = cursor
        # Sessions are short-lived, one per batch: a stream open for hours
        # must not hold a pooled connection the whole time.
        async with async_session() as db:
            oldest = (await db.execute(select(func.min(OutboxEvent.id)))).scalar()
            if pos is None:
                pos = (await db.execute(select(func.max(OutboxEvent.id)))).scalar() or 0
        if pos and oldest is not None and pos < oldest - 1:
            yield {"event": "stream.reset", "data": json.dumps({"oldest": oldest, "requested_after": pos})}
        version = listener.version
        while not await request.is_disconnected():
            async with async_session() as db:
                rows = await fetch_outbox_events(db, user=user, after=pos, types=type_list)
            if rows:
                for row in rows:
                    yield {"id": str(row.id), "event": row.type, "data": _event_data(row)}
                    pos = row.id
                continue
            version = await listener.wait_for_change(version, STREAM_PING_SECONDS)

    return EventSourceResponse(gen(), ping=int(STREAM_PING_SECONDS))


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
