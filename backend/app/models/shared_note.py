"""Public share links for notes: the note counterpart of SharedReport.

A note lives in one of three tables (``notes`` for article, story and
standalone notes, ``entity_notes``, ``telemetry_source_notes``), so a link
carries exactly one of three foreign keys. Each cascades, so deleting a note
deletes its links.
"""

import uuid
from datetime import datetime

from sqlalchemy import Boolean, CheckConstraint, DateTime, ForeignKey, String, func
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base
from app.models.shared_entry import _generate_token


class SharedNote(Base):
    __tablename__ = "shared_notes"
    __table_args__ = (
        CheckConstraint(
            "num_nonnulls(note_id, entity_note_id, telemetry_note_id) = 1",
            name="ck_shared_notes_one_note",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    note_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("notes.id", ondelete="CASCADE"), index=True
    )
    entity_note_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("entity_notes.id", ondelete="CASCADE"), index=True
    )
    telemetry_note_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("telemetry_source_notes.id", ondelete="CASCADE"), index=True
    )
    token: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, default=_generate_token)
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
