"""Inbound webhooks.

Revision ID: k4m8o0q6s8u0
Revises: j3l7n9p5r7t9
Create Date: 2026-12-20

inbound_webhooks holds the addresses outside systems may POST to
(/api/hooks/{public_id}) and how each request is verified. A verified
request becomes a webhook.received event that automation flows listen for.
"""

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "k4m8o0q6s8u0"
down_revision = "j3l7n9p5r7t9"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "inbound_webhooks",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("public_id", sa.String(64), nullable=False),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("auth_mode", sa.String(8), nullable=False),
        sa.Column("signature_header", sa.String(64), nullable=True),
        sa.Column("secret_encrypted", sa.Text(), nullable=True),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("last_received_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("received_count", sa.Integer(), nullable=False, server_default="0"),
        sa.CheckConstraint("auth_mode IN ('secret', 'hmac', 'slack', 'url')", name="ck_inbound_webhooks_auth_mode"),
    )
    op.create_index("ix_inbound_webhooks_public_id", "inbound_webhooks", ["public_id"], unique=True)
    # Flows pick a webhook by name, so names are unique whatever their case.
    op.create_index("uq_inbound_webhooks_name_lower", "inbound_webhooks", [sa.text("lower(name)")], unique=True)


def downgrade() -> None:
    op.drop_index("uq_inbound_webhooks_name_lower", table_name="inbound_webhooks")
    op.drop_index("ix_inbound_webhooks_public_id", table_name="inbound_webhooks")
    op.drop_table("inbound_webhooks")
