import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, String, func
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class AutomationFlow(Base):
    """IntelFeed's record of one Node-RED tab: its label, owner and state.

    Node-RED owns the flow JSON; this row carries what IntelFeed needs: the
    Automation page's Flows list, and the tab's owner. The owner is the last
    person who changed the tab. A deploy from the editor saves every tab,
    so each report carries a hash of every tab's contents
    (``content_hash``), and only a tab whose hash differs from the stored
    one changes owner. The owner is who a flow's IntelFeed calls are attributed to:
    they use the owner's tags, read state and watches, and AI runs and
    activity rows carry the owner's name. The owner's role is never
    checked; a flow's rights are the node-red account's (docs/automation.md).
    """

    __tablename__ = "automation_flows"

    tab_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    label: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    owner_user_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    disabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    content_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )
