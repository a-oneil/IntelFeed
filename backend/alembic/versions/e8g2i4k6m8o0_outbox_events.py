"""Event outbox.

Revision ID: e8g2i4k6m8o0
Revises: d7f1h3j5l7n9
Create Date: 2026-12-19

outbox_events holds one row per domain event, written in the same
transaction as the change it describes. The bigserial id is the cursor for
GET /api/events/stream; audience and owner_user_id scope who may read each
row. Pruned nightly after outbox_retention_days.
"""

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "e8g2i4k6m8o0"
down_revision = "d7f1h3j5l7n9"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "outbox_events",
        sa.Column("id", sa.BigInteger(), sa.Identity(), primary_key=True),
        sa.Column("type", sa.String(length=64), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("entry_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("feed_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("subject_type", sa.String(length=32), nullable=True),
        sa.Column("subject_id", sa.String(length=64), nullable=True),
        sa.Column("audience", sa.String(length=8), nullable=False, server_default="all"),
        sa.Column("owner_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("caused_by_flow", sa.String(length=64), nullable=True),
        sa.Column("depth", sa.SmallInteger(), nullable=False, server_default="0"),
        sa.Column("payload", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
    )
    op.create_index("ix_outbox_events_type_id", "outbox_events", ["type", "id"])
    op.create_index("ix_outbox_events_occurred_at", "outbox_events", ["occurred_at"])


def downgrade() -> None:
    op.drop_index("ix_outbox_events_occurred_at", table_name="outbox_events")
    op.drop_index("ix_outbox_events_type_id", table_name="outbox_events")
    op.drop_table("outbox_events")
