"""Automation flow records.

Revision ID: h1j5l7n9p3r5
Revises: g0i4k6m8o2q3
Create Date: 2026-12-19

automation_flows mirrors Node-RED's tabs: label, disabled, and the owner
(the last editor), whose tags, read state and AI allowance the tab's calls use.
"""

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "h1j5l7n9p3r5"
down_revision = "g0i4k6m8o2q3"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "automation_flows",
        sa.Column("tab_id", sa.String(length=64), primary_key=True),
        sa.Column("label", sa.String(length=200), nullable=False, server_default=""),
        sa.Column("owner_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("disabled", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("automation_flows")
