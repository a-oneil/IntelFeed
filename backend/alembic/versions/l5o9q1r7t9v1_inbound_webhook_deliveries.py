"""Inbound webhook deliveries.

Revision ID: l5o9q1r7t9v1
Revises: k4m8o0q6s8u0
Create Date: 2026-12-20

inbound_webhook_deliveries holds each verified request an inbound webhook
received: its raw body, content type, size and a few headers. The
webhook.received event carries the delivery's id, and a flow reads the body
with GET /api/automation/webhooks/deliveries/{id}. Rows are deleted with the
webhook, and by the event prune after outbox_retention_days.
"""

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "l5o9q1r7t9v1"
down_revision = "k4m8o0q6s8u0"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "inbound_webhook_deliveries",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "webhook_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("inbound_webhooks.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("received_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("content_type", sa.String(200), nullable=False, server_default=""),
        sa.Column("size", sa.BigInteger(), nullable=False),
        sa.Column("headers", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("body", sa.LargeBinary(), nullable=False),
    )
    op.create_index("ix_inbound_webhook_deliveries_webhook_id", "inbound_webhook_deliveries", ["webhook_id"])
    op.create_index("ix_inbound_webhook_deliveries_received_at", "inbound_webhook_deliveries", ["received_at"])


def downgrade() -> None:
    op.drop_index("ix_inbound_webhook_deliveries_received_at", table_name="inbound_webhook_deliveries")
    op.drop_index("ix_inbound_webhook_deliveries_webhook_id", table_name="inbound_webhook_deliveries")
    op.drop_table("inbound_webhook_deliveries")
