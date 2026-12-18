"""Remove the built-in GitHub Light theme

Only the system theme goes; a user's own copy of it is theirs and stays. Users who
had picked it fall back to the instance default, and the instance default is
cleared if it pointed at it, as the delete endpoint does for a custom theme.

Revision ID: y9z3a7b1c5d8
Revises: x8y2z6a0b4c7
Create Date: 2026-12-17
"""

import json

import sqlalchemy as sa

from alembic import op

revision = "y9z3a7b1c5d8"
down_revision = "x8y2z6a0b4c7"
branch_labels = None
depends_on = None

NAME = "GitHub Light"
DEFAULT_THEME_KEY = "_default_theme_id"

# The theme as a9x1z3b5c7d9 seeded it, for the downgrade.
VARIABLES = {
    "bg-primary": "#ffffff",
    "bg-secondary": "#f6f8fa",
    "bg-tertiary": "#eaeef2",
    "bg-hover": "#d8dee4",
    "text-primary": "#1f2328",
    "text-secondary": "#656d76",
    "text-muted": "#8c959f",
    "accent": "#0969da",
    "accent-hover": "#0550ae",
    "accent-text": "#ffffff",
    "border": "#d0d7de",
    "danger": "#cf222e",
    "success": "#1a7f37",
    "warning": "#9a6700",
    "sidebar-bg": "#f6f8fa",
    "sidebar-hover": "#eaeef2",
    "sidebar-active": "#d8dee4",
    "card-bg": "#ffffff",
    "card-border": "#d0d7de",
    "severity-critical": "#cf222e",
    "severity-high": "#bc4c00",
    "severity-medium": "#9a6700",
    "severity-low": "#1a7f37",
    "severity-info": "#0969da",
    "heatmap-empty": "rgba(0,0,0,0.04)",
    "heatmap-1": "#d4e9d4",
    "heatmap-2": "#a3d9a5",
    "heatmap-3": "#6bbf76",
    "heatmap-4": "#3a9b4f",
    "heatmap-5": "#1d6e2c",
}


def upgrade() -> None:
    conn = op.get_bind()
    ids = [
        str(row[0])
        for row in conn.execute(
            sa.text("SELECT id FROM themes WHERE name = :name AND is_system = TRUE"), {"name": NAME}
        )
    ]
    for theme_id in ids:
        conn.execute(sa.text("UPDATE users SET theme_id = NULL WHERE theme_id = CAST(:id AS uuid)"), {"id": theme_id})
        conn.execute(
            sa.text(
                "UPDATE system_settings SET settings = settings - CAST(:key AS text) "
                "WHERE settings ->> CAST(:key AS text) = :id"
            ),
            {"key": DEFAULT_THEME_KEY, "id": theme_id},
        )
        conn.execute(sa.text("DELETE FROM themes WHERE id = CAST(:id AS uuid)"), {"id": theme_id})


def downgrade() -> None:
    conn = op.get_bind()
    exists = conn.execute(
        sa.text("SELECT 1 FROM themes WHERE name = :name AND is_system = TRUE"), {"name": NAME}
    ).first()
    if exists:
        return
    conn.execute(
        sa.text(
            "INSERT INTO themes (id, name, css_variables, is_system, created_at) "
            "VALUES (gen_random_uuid(), :name, :css_variables, TRUE, NOW())"
        ),
        {"name": NAME, "css_variables": json.dumps(VARIABLES)},
    )
