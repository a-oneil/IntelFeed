import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, String, func
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class AutomationFlow(Base):
    """IntelFeed's record of one Node-RED tab: its label, owner and state.

    Node-RED owns the flow JSON; this row carries what IntelFeed needs — the
    Automation page's Flows list, and the owner whose rights and attribution
    a tab's IntelFeed calls use. The owner is the last person who changed
    the tab (docs/automation.md): deploys reported by the editor's audit
    hook update it.
    """

    __tablename__ = "automation_flows"

    tab_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    label: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    owner_user_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    disabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )
