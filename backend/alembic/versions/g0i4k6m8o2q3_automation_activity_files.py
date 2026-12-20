"""Automation activity log and stored files.

Revision ID: g0i4k6m8o2q3
Revises: f9h3j5l7n9p1
Create Date: 2026-12-19

automation_activity records every action a flow takes through IntelFeed
(tool, gateway run, webhook, email, file); automation_files holds the files
flows hand over, stored by id and downloaded attachment-only.
"""

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "g0i4k6m8o2q3"
down_revision = "f9h3j5l7n9p1"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "automation_activity",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("flow_id", sa.String(length=64), nullable=False),
        sa.Column("node_id", sa.String(length=64), nullable=True),
        sa.Column("owner_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("kind", sa.String(length=12), nullable=False),
        sa.Column("name", sa.String(length=100), nullable=False),
        sa.Column("status", sa.String(length=12), nullable=False, server_default="success"),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("duration_ms", sa.Integer(), nullable=True),
        sa.Column("entry_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_automation_activity_flow_created", "automation_activity", ["flow_id", "created_at"])
    op.create_index("ix_automation_activity_entry_id", "automation_activity", ["entry_id"])
    op.create_index("ix_automation_activity_created_at", "automation_activity", ["created_at"])

    op.create_table(
        "automation_files",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("flow_id", sa.String(length=64), nullable=True),
        sa.Column("node_id", sa.String(length=64), nullable=True),
        sa.Column("owner_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("filename", sa.String(length=255), nullable=False),
        sa.Column("content_type", sa.String(length=100), nullable=False),
        sa.Column("size", sa.BigInteger(), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("visibility", sa.String(length=8), nullable=False, server_default="owner"),
        sa.Column("pinned", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_automation_files_owner_user_id", "automation_files", ["owner_user_id"])
    op.create_index("ix_automation_files_created_at", "automation_files", ["created_at"])


def downgrade() -> None:
    op.drop_index("ix_automation_files_created_at", table_name="automation_files")
    op.drop_index("ix_automation_files_owner_user_id", table_name="automation_files")
    op.drop_table("automation_files")
    op.drop_index("ix_automation_activity_created_at", table_name="automation_activity")
    op.drop_index("ix_automation_activity_entry_id", table_name="automation_activity")
    op.drop_index("ix_automation_activity_flow_created", table_name="automation_activity")
    op.drop_table("automation_activity")
