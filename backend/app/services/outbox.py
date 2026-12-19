"""The event outbox: emit domain events in the caller's transaction.

emit_event adds an OutboxEvent row to the caller's session, so the event
commits or rolls back with the change it describes, and sends
``pg_notify('outbox', '')``, which Postgres delivers on commit. The stream
endpoint (GET /api/events/stream) replays rows by id and wakes on the
notification, so nothing is lost between a consumer's restarts.

Payload discipline (docs/automation.md): ids, labels, scores and hashes
only. Never article bodies, tool arguments, tokens, keys or other secret
values; a changed secret ships as ``changed: true``.
"""

import uuid
from typing import Any

import structlog
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.outbox_event import OutboxEvent

logger = structlog.get_logger("app.outbox")

OUTBOX_CHANNEL = "outbox"

AUDIENCE_FEED = "feed"
AUDIENCE_OWNER = "owner"
AUDIENCE_ADMIN = "admin"
AUDIENCE_ALL = "all"
AUDIENCES = frozenset({AUDIENCE_FEED, AUDIENCE_OWNER, AUDIENCE_ADMIN, AUDIENCE_ALL})

# An event caused by an automation flow's own call carries depth + 1; past
# this, emit_event drops the event, like the old engine's chain guard.
MAX_DEPTH = 5


async def emit_event(
    db: AsyncSession,
    type: str,
    *,
    entry_id: uuid.UUID | None = None,
    feed_id: uuid.UUID | None = None,
    subject_type: str | None = None,
    subject_id: str | uuid.UUID | None = None,
    audience: str = AUDIENCE_ALL,
    owner_user_id: uuid.UUID | None = None,
    payload: dict[str, Any] | None = None,
    caused_by_flow: str | None = None,
    depth: int = 0,
) -> OutboxEvent | None:
    """Queue one event on the caller's transaction; returns the row, or None if dropped.

    Never raises for a malformed event: the change being committed matters
    more than its event, so a bad emit is logged and dropped.
    """
    if audience not in AUDIENCES:
        logger.error("outbox_bad_audience", type=type, audience=audience)
        return None
    if audience == AUDIENCE_OWNER and owner_user_id is None:
        logger.error("outbox_owner_event_without_owner", type=type)
        return None
    if depth > MAX_DEPTH:
        logger.warning("outbox_depth_exceeded", type=type, depth=depth, flow=caused_by_flow)
        return None
    event = OutboxEvent(
        type=type,
        entry_id=entry_id,
        feed_id=feed_id,
        subject_type=subject_type,
        subject_id=str(subject_id) if subject_id is not None else None,
        audience=audience,
        owner_user_id=owner_user_id,
        caused_by_flow=caused_by_flow,
        depth=depth,
        payload=payload or {},
    )
    db.add(event)
    # Delivered on commit; identical notifications in one transaction collapse,
    # so a batch of emits costs one wake-up.
    await db.execute(text(f"SELECT pg_notify('{OUTBOX_CHANNEL}', '')"))
    return event


async def emit_event_standalone(
    type: str,
    *,
    entry_id: uuid.UUID | None = None,
    feed_id: uuid.UUID | None = None,
    subject_type: str | None = None,
    subject_id: str | uuid.UUID | None = None,
    audience: str = AUDIENCE_ALL,
    owner_user_id: uuid.UUID | None = None,
    payload: dict[str, Any] | None = None,
) -> None:
    """Emit on a session of its own, committed at once.

    For refusals and middleware: an audit event about a request that is being
    rejected must not ride the request's transaction, which rolls back with
    the error. Never raises.
    """
    from app.database import async_session

    try:
        async with async_session() as db:
            await emit_event(
                db,
                type,
                entry_id=entry_id,
                feed_id=feed_id,
                subject_type=subject_type,
                subject_id=subject_id,
                audience=audience,
                owner_user_id=owner_user_id,
                payload=payload,
            )
            await db.commit()
    except Exception:
        logger.warning("standalone outbox emit failed", type=type, exc_info=True)
