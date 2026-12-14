"""Per-user story state, story tags and story notes.

Revision ID: n5d0f7b2c4e6
Revises: m4c9e6a1b3d5
Create Date: 2026-12-13

A story thread behaves like one article made of many: each analyst can star
or bookmark it (user_thread_states), tag it (thread_tags, the same scope rule
as entry_tags) and write notes on it (notes.thread_id). A note outlives its
thread, so that foreign key sets NULL rather than cascading.
"""

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "n5d0f7b2c4e6"
down_revision = "m4c9e6a1b3d5"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "user_thread_states",
        sa.Column("is_starred", sa.Boolean(), nullable=False, server_default=sa.text("false")),
    )
    op.add_column(
        "user_thread_states",
        sa.Column("is_bookmarked", sa.Boolean(), nullable=False, server_default=sa.text("false")),
    )

    op.create_table(
        "thread_tags",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column(
            "thread_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("story_threads.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "tag_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("tags.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column(
            "user_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=True
        ),
        sa.UniqueConstraint(
            "thread_id",
            "tag_id",
            "user_id",
            name="uq_thread_tags_thread_tag_user",
            postgresql_nulls_not_distinct=True,
        ),
    )
    op.create_index("ix_thread_tags_thread_id", "thread_tags", ["thread_id"])
    op.create_index("ix_thread_tags_tag_id", "thread_tags", ["tag_id"])
    op.create_index("ix_thread_tags_user_id", "thread_tags", ["user_id"])

    op.add_column(
        "notes",
        sa.Column(
            "thread_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("story_threads.id", ondelete="SET NULL", name="notes_thread_id_fkey"),
            nullable=True,
        ),
    )
    op.create_index("ix_notes_thread_id", "notes", ["thread_id"])


def downgrade() -> None:
    op.drop_index("ix_notes_thread_id", table_name="notes")
    op.drop_column("notes", "thread_id")
    op.drop_index("ix_thread_tags_user_id", table_name="thread_tags")
    op.drop_index("ix_thread_tags_tag_id", table_name="thread_tags")
    op.drop_index("ix_thread_tags_thread_id", table_name="thread_tags")
    op.drop_table("thread_tags")
    op.drop_column("user_thread_states", "is_bookmarked")
    op.drop_column("user_thread_states", "is_starred")
