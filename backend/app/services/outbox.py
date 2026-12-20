"""The event outbox: emit domain events in the caller's transaction.

emit_event adds an OutboxEvent row to the caller's session, so the event
commits or rolls back with the change it describes. The flush that inserts
the row sends ``pg_notify('outbox', '')`` (app/models/outbox_hooks.py),
which Postgres delivers on commit. The stream endpoint (GET
/api/events/stream) replays rows by id and wakes on the notification, so
nothing is lost between a consumer's restarts.

Payload discipline (docs/automation.md): ids, labels, scores and hashes
only. Never article bodies, tool arguments, tokens, keys or other secret
values; a changed secret ships as ``changed: true``.
"""

import time
import uuid
from typing import Any

import structlog
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.outbox_event import MAX_DEPTH, SUBJECT_ID_MAX, WRITER_LOCK, OutboxEvent, past_max_depth

logger = structlog.get_logger("app.outbox")

OUTBOX_CHANNEL = "outbox"

AUDIENCE_FEED = "feed"
AUDIENCE_OWNER = "owner"
AUDIENCE_ADMIN = "admin"
AUDIENCE_ALL = "all"
AUDIENCES = frozenset({AUDIENCE_FEED, AUDIENCE_OWNER, AUDIENCE_ADMIN, AUDIENCE_ALL})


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
    depth: int | None = None,
) -> OutboxEvent | None:
    """Queue one event on the caller's transaction; returns the row, or None if dropped.

    Never raises for a malformed event: the change being committed matters
    more than its event, so a bad emit is logged and dropped. An event a
    flow's call would write past the loop-protection depth is dropped too
    (app.models.outbox_event).

    ``subject_id`` is cut to the column's length. ``caused_by_flow`` and
    ``depth`` are for a worker reporting on work a flow's call queued: the
    request's context is gone by then, so the worker passes what the call
    recorded. Everywhere else they come from the request's context.
    """
    if audience not in AUDIENCES:
        logger.error("outbox_bad_audience", type=type, audience=audience)
        return None
    if audience == AUDIENCE_OWNER and owner_user_id is None:
        logger.error("outbox_owner_event_without_owner", type=type)
        return None
    if past_max_depth() or (depth is not None and depth > MAX_DEPTH):
        logger.warning("outbox_depth_exceeded", type=type)
        return None
    if audience == AUDIENCE_FEED and feed_id is None and entry_id is not None:
        # A feed-audience event is shown to readers who can see its feed, so
        # one that names only the entry takes the entry's feed.
        from app.models.entry import Entry

        feed_id = (await db.execute(select(Entry.feed_id).where(Entry.id == entry_id))).scalar_one_or_none()
    event = OutboxEvent(
        type=type,
        entry_id=entry_id,
        feed_id=feed_id,
        subject_type=subject_type,
        subject_id=str(subject_id)[:SUBJECT_ID_MAX] if subject_id is not None else None,
        audience=audience,
        owner_user_id=owner_user_id,
        payload=payload or {},
    )
    if caused_by_flow is not None:
        event.caused_by_flow = caused_by_flow[:64]
    if depth is not None:
        event.depth = depth
    # The before_flush hook in app/models/outbox_hooks.py sends the pg_notify.
    db.add(event)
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

    Two kinds of caller use it. Refusals and middleware: an audit event about
    a request that is being rejected must not use the request's transaction,
    which rolls back with the error. Workers: an event about work whose own
    transaction is already committed.

    A failure is logged as a warning and swallowed: this never raises, and
    the event is not written.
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


# How long the stream holds every later event back for a transaction that has
# taken an event id but not committed. Past this the stream goes on without
# it and delivers that transaction's events late, when it commits
# (StreamHorizon), so a slow transaction delays other events by this much at
# most and loses none.
STREAM_SETTLE_MAX_SECONDS = 5.0

# The most ids a stream remembers while it waits for slow transactions to
# end. One that stays open past this many events is no longer tracked, and
# its events can then be missed.
STREAM_LATE_MAX_IDS = 200_000


async def last_event_id_taken(db: AsyncSession) -> int:
    value = (
        await db.execute(text("SELECT pg_sequence_last_value(pg_get_serial_sequence('outbox_events', 'id')::regclass)"))
    ).scalar()
    return int(value or 0)


async def _open_writers(db: AsyncSession) -> frozenset[str]:
    """The transactions holding the outbox writer lock: each may have an uncommitted event."""
    rows = await db.execute(
        text(
            "SELECT virtualtransaction FROM pg_locks "
            "WHERE locktype = 'advisory' AND granted AND classid = :a AND objid = :b AND objsubid = 2 "
            "AND database = (SELECT oid FROM pg_database WHERE datname = current_database())"
        ),
        {"a": WRITER_LOCK[0], "b": WRITER_LOCK[1]},
    )
    return frozenset(r[0] for r in rows)


class StreamHorizon:
    """The highest event id a stream may serve without skipping a later commit.

    Event ids are taken at INSERT, but rows become visible at COMMIT, so a
    row with a lower id can appear after a higher one. A cursor that had
    already passed it would never serve it. Each stream keeps one of these
    and serves only ids up to ``advance()``.

    How it works: note the last id taken and the transactions holding the
    writer lock at that moment. Every id up to that one belongs to a
    transaction that is one of those or has already ended, so once those
    have all ended every id up to it is final. With no writer open the
    horizon moves at once.

    A transaction still open after STREAM_SETTLE_MAX_SECONDS (a feed fetch
    that inserts its entries and then downloads their full text before it
    commits) is not waited for again: it would hold every stream back for
    as long as it runs. The stream goes on past it and is ``holding`` until
    it ends. While holding, the stream records each id it passes that it
    could see (``passed``). When the transaction ends, ``take_ended`` gives
    the id it was let go at, and the rows above that id which are visible
    now and were not passed before are its events: the stream serves them
    then, late and out of order (app/api/events.py).
    """

    def __init__(self) -> None:
        self.safe = 0
        self._pending: tuple[int, frozenset[str]] | None = None
        self._since = 0.0
        # Each transaction the stream stopped waiting for, with the horizon
        # at that moment: none of its events has an id at or below it.
        self._let_go: dict[str, int] = {}
        self._ended_floor: int | None = None
        self._passed: set[int] = set()

    @property
    def waiting(self) -> bool:
        """True while a transaction that may hold an unserved event is still open."""
        return self._pending is not None

    @property
    def holding(self) -> bool:
        """True while a transaction the stream went on without may still commit events."""
        return bool(self._let_go) or self._ended_floor is not None

    @property
    def floor(self) -> int | None:
        """While holding: the id a consumer resumes after to miss none of those events."""
        floors = list(self._let_go.values())
        if self._ended_floor is not None:
            floors.append(self._ended_floor)
        return min(floors) if floors else None

    def passed(self, ids) -> None:
        """Record ids the stream could see as it moved past them while holding."""
        floor = self.floor
        if floor is None:
            return
        self._passed.update(i for i in ids if i > floor)
        if len(self._passed) > STREAM_LATE_MAX_IDS:
            logger.warning(
                "outbox_stream_stopped_tracking_writers",
                transactions=sorted(self._let_go),
                after_id=floor,
                tracked_ids=len(self._passed),
            )
            self._let_go.clear()
            self._ended_floor = None
            self._passed.clear()

    def was_passed(self, event_id: int) -> bool:
        return event_id in self._passed

    def take_ended(self) -> int | None:
        """The id to look above for late events, once: set when a let-go transaction has ended."""
        floor = self._ended_floor
        self._ended_floor = None
        return floor

    def late_done(self) -> None:
        """The caller has served what take_ended pointed at: forget the passed ids once nothing is held."""
        if not self.holding:
            self._passed.clear()

    async def advance(self, db: AsyncSession) -> int:
        now = time.monotonic()
        if self._pending is not None:
            upto, writers = self._pending
            still_open = writers & await _open_writers(db)
            if still_open and now - self._since < STREAM_SETTLE_MAX_SECONDS:
                return self.safe
            if still_open:
                logger.info(
                    "outbox_stream_went_on_without_writer",
                    transactions=sorted(still_open),
                    waited_seconds=round(now - self._since, 1),
                    after_id=self.safe,
                    upto_id=upto,
                )
                for writer in still_open:
                    self._let_go.setdefault(writer, self.safe)
            self.safe = upto
            self._pending = None
        # The id first, then the writers: a transaction takes the lock before
        # its id, so any id up to this one has its transaction in the set
        # read next, unless it has already ended.
        upto = await last_event_id_taken(db)
        open_now = await _open_writers(db)
        for writer in [w for w in self._let_go if w not in open_now]:
            floor = self._let_go.pop(writer)
            self._ended_floor = floor if self._ended_floor is None else min(self._ended_floor, floor)
        writers = open_now - self._let_go.keys()
        if writers:
            self._pending = (upto, writers)
            self._since = now
        else:
            self.safe = upto
        return self.safe
