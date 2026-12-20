"""Content hash on automation flows.

Revision ID: m6p0r2s8u0w2
Revises: l5o9q1r7t9v1
Create Date: 2026-12-20

automation_flows.content_hash is a hash of one Node-RED tab's contents, as
the runtime reports it. A deploy from the editor saves every tab; comparing
hashes tells which tabs the deploy changed, so only those change owner.
"""

import sqlalchemy as sa

from alembic import op

revision = "m6p0r2s8u0w2"
down_revision = "l5o9q1r7t9v1"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("automation_flows", sa.Column("content_hash", sa.String(length=64), nullable=True))


def downgrade() -> None:
    op.drop_column("automation_flows", "content_hash")
