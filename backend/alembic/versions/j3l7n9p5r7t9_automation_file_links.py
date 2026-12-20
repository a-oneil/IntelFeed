"""Public links for automation files.

Revision ID: j3l7n9p5r7t9
Revises: i2k6m8o4q6s8
Create Date: 2026-12-19

automation_file_links holds the tokens that let anyone holding one download a
flow-produced file without signing in: one file, or a slot (flow + node) that
always serves that node's newest file.
"""

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "j3l7n9p5r7t9"
down_revision = "i2k6m8o4q6s8"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "automation_file_links",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "file_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("automation_files.id", ondelete="CASCADE"),
            nullable=True,
        ),
        sa.Column("flow_id", sa.String(64), nullable=True),
        sa.Column("node_id", sa.String(64), nullable=True),
        sa.Column("token", sa.String(64), nullable=False),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_by", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("max_downloads", sa.Integer(), nullable=True),
        sa.Column("allowed_cidrs", postgresql.JSONB(), nullable=True),
        sa.Column("download_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("last_downloaded_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_downloaded_ip", sa.String(45), nullable=True),
        sa.CheckConstraint(
            "(file_id IS NOT NULL) OR (flow_id IS NOT NULL AND node_id IS NOT NULL)",
            name="ck_automation_file_links_target",
        ),
    )
    op.create_index("ix_automation_file_links_token", "automation_file_links", ["token"], unique=True)
    op.create_index("ix_automation_file_links_file_id", "automation_file_links", ["file_id"])
    op.create_index("ix_automation_file_links_created_by", "automation_file_links", ["created_by"])


def downgrade() -> None:
    op.drop_table("automation_file_links")
