"""shared_notes: public share links for notes.

Same shape as shared_reports, with one foreign key per note table (notes,
entity_notes, telemetry_source_notes) and a check that exactly one is set.

Revision ID: s7n3o1t5e9k2
Revises: u5v9w3x7y1z4
"""

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "s7n3o1t5e9k2"
down_revision = "u5v9w3x7y1z4"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "shared_notes",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column(
            "note_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("notes.id", ondelete="CASCADE"), nullable=True
        ),
        sa.Column(
            "entity_note_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("entity_notes.id", ondelete="CASCADE"),
            nullable=True,
        ),
        sa.Column(
            "telemetry_note_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("telemetry_source_notes.id", ondelete="CASCADE"),
            nullable=True,
        ),
        sa.Column("token", sa.String(64), unique=True, nullable=False),
        sa.Column(
            "created_by", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True
        ),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint(
            "num_nonnulls(note_id, entity_note_id, telemetry_note_id) = 1", name="ck_shared_notes_one_note"
        ),
    )
    op.create_index("ix_shared_notes_note_id", "shared_notes", ["note_id"])
    op.create_index("ix_shared_notes_entity_note_id", "shared_notes", ["entity_note_id"])
    op.create_index("ix_shared_notes_telemetry_note_id", "shared_notes", ["telemetry_note_id"])


def downgrade() -> None:
    op.drop_table("shared_notes")
