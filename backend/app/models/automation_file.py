import uuid
from datetime import UTC, datetime

from sqlalchemy import BigInteger, Boolean, CheckConstraint, DateTime, ForeignKey, Integer, String, func
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base
from app.models.shared_entry import generate_token


class AutomationFile(Base):
    """A file an automation flow produced and handed to IntelFeed.

    Stored on disk by id (never by the sent filename) under the automation
    files volume; downloads are always Content-Disposition: attachment with
    nosniff, so a flow can't plant script on IntelFeed's origin. Pruned
    after automation_file_retention_days unless pinned.
    """

    __tablename__ = "automation_files"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    flow_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    node_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    owner_user_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True, index=True)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    content_type: Mapped[str] = mapped_column(String(100), nullable=False)
    size: Mapped[int] = mapped_column(BigInteger, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    visibility: Mapped[str] = mapped_column(String(8), nullable=False, default="owner")  # owner | all
    pinned: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    # Stamped in Python (not only by now(), the transaction's start time) so two
    # files saved in one transaction still order newest-first for slot links.
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), server_default=func.now(), index=True
    )
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AutomationFileLink(Base):
    """A public link to an automation file: a token anyone holding it can download with.

    A file is never public itself; it gets zero or more links, each with its own
    token, expiry and revoke. A link points either at one file (``file_id``) or
    at a slot (``flow_id`` + ``node_id``), which always serves the newest
    unexpired file that node saved, so a URL a firewall pulls never changes.
    Revoked and expired rows are kept for the audit trail.
    """

    __tablename__ = "automation_file_links"
    __table_args__ = (
        CheckConstraint(
            "(file_id IS NOT NULL) OR (flow_id IS NOT NULL AND node_id IS NOT NULL)",
            name="ck_automation_file_links_target",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    file_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("automation_files.id", ondelete="CASCADE"), nullable=True, index=True
    )
    flow_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    node_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    token: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False, default=generate_token)
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    max_downloads: Mapped[int | None] = mapped_column(Integer, nullable=True)
    allowed_cidrs: Mapped[list[str] | None] = mapped_column(JSONB, nullable=True)
    download_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    last_downloaded_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_downloaded_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
