import uuid
from contextvars import ContextVar
from datetime import datetime

from sqlalchemy import BigInteger, DateTime, Index, SmallInteger, String, func
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base

# An event more than this many flow calls away from an event no flow caused
# is not written, so flows that trigger each other stop.
MAX_DEPTH = 5

# The length of outbox_events.subject_id; emit_event cuts longer values to it.
SUBJECT_ID_MAX = 64

# Every transaction that inserts an outbox row holds this advisory lock
# (shared) until it ends; outbox_hooks takes it before the INSERT. The
# stream reads pg_locks for its holders to learn which rows may still be
# uncommitted (app.services.outbox.StreamHorizon).
WRITER_LOCK = (1869968495, 1)

# The flow whose call this request is serving and how deep in a chain of
# flow-caused events it is; None for everything that is not a flow's call.
_flow_cause: ContextVar[tuple[str, int] | None] = ContextVar("outbox_flow_cause", default=None)


def set_flow_cause(flow_id: str, triggering_depth: int) -> None:
    """Mark this request as a flow's call, made in response to an event at ``triggering_depth``."""
    _flow_cause.set((flow_id, max(0, triggering_depth) + 1))


def clear_flow_cause() -> None:
    """Mark this request as not a flow's call."""
    _flow_cause.set(None)


def current_flow_id() -> str | None:
    """The tab id of the flow this request is a call from, or None."""
    cause = _flow_cause.get()
    return cause[0] if cause else None


def _depth() -> int:
    cause = _flow_cause.get()
    return cause[1] if cause else 0


def current_flow_depth() -> int:
    """The depth events written by this request carry: 0 unless it is a flow's call."""
    return _depth()


def in_flow_call() -> bool:
    """True while serving a call the Node-RED runtime made for a flow."""
    return _flow_cause.get() is not None


def past_max_depth() -> bool:
    """True when this request's events would exceed MAX_DEPTH and must not be written."""
    return _depth() > MAX_DEPTH


class OutboxEvent(Base):
    """One row per domain event, written in the same transaction as the change.

    The bigserial ``id`` is the stream cursor: GET /api/events/stream replays
    rows after a cursor, so a consumer that restarts picks up where it left
    off. ``pg_notify('outbox', '')`` (sent by the before_flush hook in
    outbox_hooks.py, delivered on commit) wakes the stream's listeners; the
    rows themselves are the source of truth.

    ``audience`` scopes who may see the event: ``feed`` (filtered by the
    reader's feed visibility, via ``feed_id``), ``owner`` (only
    ``owner_user_id``, plus admins), ``admin`` or ``all`` (any signed-in
    user). Payloads carry ids, labels and scores, never article bodies or
    secret values.

    ``caused_by_flow`` and ``depth`` are loop protection for automation. An
    event written while serving a flow's call carries that flow's tab id
    and a depth one higher than the event the flow was reacting to. A
    flow's trigger node skips events its own flow caused, and no event is
    written past MAX_DEPTH. Both are filled in from the request's context,
    so they cover what the call changes directly. A run the call queues
    with queue_task carries them to its job.completed or job.failed event
    (app/services/task_runs.py); the other events that run emits are
    ordinary events.
    """

    __tablename__ = "outbox_events"
    __table_args__ = (
        Index("ix_outbox_events_type_id", "type", "id"),
        Index("ix_outbox_events_occurred_at", "occurred_at"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    type: Mapped[str] = mapped_column(String(64), nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    entry_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    feed_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    subject_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    subject_id: Mapped[str | None] = mapped_column(String(SUBJECT_ID_MAX), nullable=True)
    audience: Mapped[str] = mapped_column(String(8), nullable=False, default="all")
    owner_user_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    caused_by_flow: Mapped[str | None] = mapped_column(String(64), nullable=True, default=current_flow_id)
    depth: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=_depth)
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
