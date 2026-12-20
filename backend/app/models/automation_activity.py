import uuid
from datetime import datetime

from sqlalchemy import DateTime, Index, Integer, String, Text, func
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class AutomationActivity(Base):
    """One row per action an automation flow took through IntelFeed.

    Four endpoints write a row when the Node-RED runtime calls them with
    X-IntelFeed-Flow set: POST /api/tools/execute (a tool call, which
    includes webhook and email sends), POST /api/ai/runs (when the run
    finishes) and POST /api/automation/files (a stored file). A public
    download of a flow's file also writes one. A flow's call to any other
    REST route writes no row. The Automation page's Activity tab and the
    triage weight read it. Rows are deleted after engine_run_retention_days
    by prune_automation_history.
    """

    __tablename__ = "automation_activity"
    __table_args__ = (Index("ix_automation_activity_flow_created", "flow_id", "created_at"),)

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    flow_id: Mapped[str] = mapped_column(String(64), nullable=False)
    node_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    owner_user_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    kind: Mapped[str] = mapped_column(String(12), nullable=False)  # tool | ai_run | webhook | email | file
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    status: Mapped[str] = mapped_column(String(12), nullable=False, default="success")  # success | error
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    entry_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)
