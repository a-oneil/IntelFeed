import uuid
from datetime import datetime

from sqlalchemy import BigInteger, DateTime, Index, SmallInteger, String, func
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class OutboxEvent(Base):
    """One row per domain event, written in the same transaction as the change.

    The bigserial ``id`` is the stream cursor: GET /api/events/stream replays
    rows after a cursor, so a consumer that restarts picks up where it left
    off. ``pg_notify('outbox', …)`` (sent by emit_event, delivered on commit)
    wakes the stream's listeners; the rows themselves are the source of truth.

    ``audience`` scopes who may see the event: ``feed`` (filtered by the
    reader's feed visibility, via ``feed_id``), ``owner`` (only
    ``owner_user_id``, plus admins), ``admin`` or ``all`` (any signed-in
    user). Payloads carry ids, labels and scores, never article bodies or
    secret values.

    ``caused_by_flow`` and ``depth`` are loop protection for automation: an
    event caused by a flow's own call carries the flow id and a depth one
    higher than the event that triggered it, and emits stop past MAX_DEPTH.
    """

    __tablename__ = "outbox_events"
    __table_args__ = (Index("ix_outbox_events_type_id", "type", "id"),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    type: Mapped[str] = mapped_column(String(64), nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    entry_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    feed_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    subject_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    subject_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    audience: Mapped[str] = mapped_column(String(8), nullable=False, default="all")
    owner_user_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    caused_by_flow: Mapped[str | None] = mapped_column(String(64), nullable=True)
    depth: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=0)
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
