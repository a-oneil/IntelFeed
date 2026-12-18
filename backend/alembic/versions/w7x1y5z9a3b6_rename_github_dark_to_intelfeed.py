"""Rename the built-in GitHub Dark theme to IntelFeed

Only the system theme is renamed; a user's own copy keeps its name. Users and the
instance default point at the theme by id, so their choice carries over.

Revision ID: w7x1y5z9a3b6
Revises: s7n3o1t5e9k2
Create Date: 2026-12-17
"""

import sqlalchemy as sa

from alembic import op

revision = "w7x1y5z9a3b6"
down_revision = "s7n3o1t5e9k2"
branch_labels = None
depends_on = None


def _rename(old: str, new: str) -> None:
    op.get_bind().execute(
        sa.text("UPDATE themes SET name = :new WHERE name = :old AND is_system = TRUE"),
        {"old": old, "new": new},
    )


def upgrade() -> None:
    _rename("GitHub Dark", "IntelFeed")


def downgrade() -> None:
    _rename("IntelFeed", "GitHub Dark")
