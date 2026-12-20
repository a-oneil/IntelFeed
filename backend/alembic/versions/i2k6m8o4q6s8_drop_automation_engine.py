"""Drop the automation rule engine's tables.

Revision ID: i2k6m8o4q6s8
Revises: h1j5l7n9p3r5
Create Date: 2026-12-19

Automation runs in Node-RED, so automation_rules, automation_logs and
webhook_presets have no reader. Their rows are deleted with the tables;
rules are rebuilt as flows by hand (docs/automation.md, "Upgrading from
automation rules"). downgrade() recreates the three tables empty, with the
columns, defaults and indexes they had, so the earlier release can run
after a revert; restore row data from a backup.

The pipeline's "automate" stage ran the rules, so its rows in
entry_pipeline_runs are deleted as well; no stage of that name exists.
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
    op.drop_table("webhook_presets")
    op.execute("DELETE FROM entry_pipeline_runs WHERE stage = 'automate'")


def downgrade() -> None:
    def uuid_pk() -> sa.Column:
        return sa.Column(
            "id", postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")
        )

    def created_by() -> sa.Column:
        return sa.Column("created_by", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="SET NULL"))

    now = sa.func.now()

    def jsonb(name: str, default: str) -> sa.Column:
        return sa.Column(name, postgresql.JSONB(), nullable=False, server_default=sa.text(f"'{default}'::jsonb"))

    op.create_table(
        "automation_rules",
        uuid_pk(),
        created_by(),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("description", sa.Text()),
        sa.Column("is_enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("trigger_type", sa.String(length=50), nullable=False),
        jsonb("trigger_config", "{}"),
        jsonb("conditions", "{}"),
        jsonb("actions", "[]"),
        sa.Column("last_triggered_at", sa.DateTime(timezone=True)),
        sa.Column("run_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=now),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=now),
        jsonb("labels", "[]"),
    )
    op.create_index("ix_automation_rules_user_id", "automation_rules", ["created_by"])
    op.create_table(
        "automation_logs",
        uuid_pk(),
        sa.Column(
            "rule_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("automation_rules.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("entry_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("entries.id", ondelete="SET NULL")),
        sa.Column("trigger_type", sa.String(length=50), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        jsonb("actions_executed", "[]"),
        sa.Column("error_message", sa.Text()),
        sa.Column("executed_at", sa.DateTime(timezone=True), nullable=False, server_default=now),
        sa.CheckConstraint("status IN ('success', 'error', 'skipped')", name="ck_automation_logs_status"),
    )
    op.create_index("ix_automation_logs_rule_id", "automation_logs", ["rule_id"])
    op.create_table(
        "webhook_presets",
        uuid_pk(),
        created_by(),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("url", sa.Text(), nullable=False, server_default=""),
        sa.Column("payload", sa.Text(), nullable=False, server_default="{}"),
        jsonb("headers", "{}"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=now),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=now),
        sa.Column("preset_type", sa.String(30), nullable=False, server_default="webhook"),
        jsonb("config", "{}"),
    )
    op.create_index("ix_webhook_presets_user_id", "webhook_presets", ["created_by"])
