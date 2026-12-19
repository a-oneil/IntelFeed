import uuid
from datetime import datetime

from sqlalchemy import DateTime, String, func
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class PendingFlowImport(Base):
    """A converted automation rule waiting to become a Node-RED tab.

    The cut-over migration writes one row per old rule; the Node-RED
    plugin posts each as a disabled tab on startup and acknowledges it.
    The migration's downgrade recreates automation_rules from these rows,
    so reverting the release restores the old engine's rules.
    """

    __tablename__ = "pending_flow_imports"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    owner_user_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    label: Mapped[str] = mapped_column(String(200), nullable=False)
    flow_json: Mapped[list] = mapped_column(JSONB, nullable=False)
    # The old rule, verbatim, so downgrade can restore it.
    source_rule: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    imported_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
