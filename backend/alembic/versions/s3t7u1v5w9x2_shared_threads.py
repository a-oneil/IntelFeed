"""shared_threads: public share links for story threads.

Same shape as shared_entries and shared_reports — one row per (story,
sharer), a random token the public URL is keyed on, an is_active switch for
revoking. The link is deleted with its story.

Revision ID: s3t7u1v5w9x2
Revises: n5d0f7b2c4e6
Create Date: 2026-12-13
"""

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "s3t7u1v5w9x2"
down_revision = "n5d0f7b2c4e6"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "shared_threads",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column(
            "thread_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("story_threads.id", ondelete="CASCADE"),
            nullable=False,
            index=True,
        ),
        sa.Column("token", sa.String(64), unique=True, nullable=False),
        sa.Column(
            "created_by", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True
        ),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("shared_threads")
