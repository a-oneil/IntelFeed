import uuid
from datetime import datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class InboundWebhook(Base):
    """An address an outside system may POST to, to start automation flows.

    The receiver (POST /api/hooks/{public_id}) verifies each request the way
    ``auth_mode`` says, stores the request as an InboundWebhookDelivery and
    writes a ``webhook.received`` event that flows listen for. ``public_id``
    is the random part of the URL. The secret is stored encrypted, because
    HMAC and Slack verification need its value:

      secret  the sender sends the secret in a header
      hmac    the sender signs the body with the secret (``signature_header``)
      slack   Slack request signing; the secret is the Slack app's signing secret
      url     no secret: knowing the URL is the only credential

    Names are unique whatever their letter case, because flows pick their
    webhook by name.
    """

    __tablename__ = "inbound_webhooks"
    __table_args__ = (
        CheckConstraint("auth_mode IN ('secret', 'hmac', 'slack', 'url')", name="ck_inbound_webhooks_auth_mode"),
        Index("uq_inbound_webhooks_name_lower", text("lower(name)"), unique=True),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    public_id: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    auth_mode: Mapped[str] = mapped_column(String(8), nullable=False)
    signature_header: Mapped[str | None] = mapped_column(String(64), nullable=True)
    secret_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=text("true"))
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    last_received_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    received_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")


class InboundWebhookDelivery(Base):
    """One verified request an inbound webhook received.

    The ``webhook.received`` event carries this row's id, not the body, so
    the event stream stays small. A flow reads the body with
    GET /api/automation/webhooks/deliveries/{id}. ``body`` is the raw request
    body; ``headers`` is the subset of request headers named in
    EVENT_HEADERS (app/services/inbound_webhooks.py). Rows are deleted after
    ``outbox_retention_days``, together with the events that point at them.
    """

    __tablename__ = "inbound_webhook_deliveries"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    webhook_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("inbound_webhooks.id", ondelete="CASCADE"), nullable=False, index=True
    )
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False, index=True
    )
    content_type: Mapped[str] = mapped_column(String(200), nullable=False, default="", server_default="")
    size: Mapped[int] = mapped_column(BigInteger, nullable=False)
    headers: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb"))
    body: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
