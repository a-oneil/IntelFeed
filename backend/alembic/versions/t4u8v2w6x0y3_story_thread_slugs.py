"""story_thread_slugs: addresses a story used to have.

A story's address (slug) is made from its title. The nightly pass retitles a
story, and the address follows the title; the address it had before is kept
here so links, bookmarks and follows made under it keep opening the story. A
story folded into another leaves its addresses to the survivor.

Revision ID: t4u8v2w6x0y3
Revises: s3t7u1v5w9x2
Create Date: 2026-12-14
"""

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "t4u8v2w6x0y3"
down_revision = "s3t7u1v5w9x2"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "story_thread_slugs",
        sa.Column("slug", sa.String(120), primary_key=True),
        sa.Column(
            "thread_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("story_threads.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_story_thread_slugs_thread", "story_thread_slugs", ["thread_id"])


def downgrade() -> None:
    op.drop_index("ix_story_thread_slugs_thread", table_name="story_thread_slugs")
    op.drop_table("story_thread_slugs")
