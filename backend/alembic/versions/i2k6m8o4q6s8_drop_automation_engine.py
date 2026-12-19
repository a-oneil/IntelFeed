"""The cut-over: the old automation engine's tables go.

Revision ID: i2k6m8o4q6s8
Revises: h1j5l7n9p3r5
Create Date: 2026-12-19

Node-RED replaces the rule engine; nothing in the repo converts old
rules (an operator who wants their rules as flows converts them by hand
before upgrading — this release's PR description shows how). downgrade()
recreates the two tables empty, so the old code can boot after a revert;
restore row data from a backup.
"""

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "i2k6m8o4q6s8"
down_revision = "h1j5l7n9p3r5"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_table("automation_logs")
    op.drop_table("automation_rules")


def downgrade() -> None:
    op.create_table(
        "automation_rules",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("description", sa.Text()),
        sa.Column("is_enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("trigger_type", sa.String(length=50), nullable=False),
        sa.Column("trigger_config", postgresql.JSONB(), server_default=sa.text("'{}'::jsonb")),
        sa.Column("conditions", postgresql.JSONB(), server_default=sa.text("'{}'::jsonb")),
        sa.Column("actions", postgresql.JSONB(), server_default=sa.text("'[]'::jsonb")),
        sa.Column("labels", postgresql.JSONB(), server_default=sa.text("'[]'::jsonb")),
        sa.Column("last_triggered_at", sa.DateTime(timezone=True)),
        sa.Column("run_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_table(
        "automation_logs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "rule_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("automation_rules.id", ondelete="CASCADE"),
            nullable=False,
            index=True,
        ),
        sa.Column("entry_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("entries.id", ondelete="SET NULL")),
        sa.Column("trigger_type", sa.String(length=50), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("actions_executed", postgresql.JSONB(), server_default=sa.text("'[]'::jsonb")),
        sa.Column("error_message", sa.Text()),
        sa.Column("executed_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.CheckConstraint("status IN ('success', 'error', 'skipped')", name="ck_automation_logs_status"),
    )
