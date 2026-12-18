"""Add three lighter IntelFeed theme variants: Graphite, Slate and Dim

Each keeps the IntelFeed theme's coral accent and its status and severity
colors, on a lighter background: Graphite is neutral grey, Slate is blue-grey,
Dim is the lightest. Each sets nav-bg, so the sidebar and the other nav panels
sit one step below the page background rather than the default mix.

Revision ID: x8y2z6a0b4c7
Revises: w7x1y5z9a3b6
Create Date: 2026-12-17
"""

import json

import sqlalchemy as sa

from alembic import op

revision = "x8y2z6a0b4c7"
down_revision = "w7x1y5z9a3b6"
branch_labels = None
depends_on = None

# Shared with the IntelFeed theme, so the variants differ only in their grounds, text and accent shade.
STATUS = {
    "danger": "#f85149",
    "success": "#3fb950",
    "warning": "#d29922",
    "severity-critical": "#f85149",
    "severity-high": "#f0883e",
    "severity-medium": "#d29922",
    "severity-low": "#3fb950",
    "severity-info": "#58a6ff",
    "heatmap-empty": "rgba(255,255,255,0.04)",
    "heatmap-1": "#0e4429",
    "heatmap-2": "#006d32",
    "heatmap-3": "#26a641",
    "heatmap-4": "#39d353",
    "heatmap-5": "#56e373",
}

THEMES = {
    "IntelFeed - Graphite": {
        "bg-primary": "#1b1d21",
        "bg-secondary": "#222429",
        "bg-tertiary": "#2b2e34",
        "bg-hover": "#353940",
        "text-primary": "#e8eaed",
        "text-secondary": "#a0a6af",
        "text-muted": "#737a84",
        "accent": "#f78166",
        "accent-hover": "#ffa28b",
        "accent-text": "#000000",
        "border": "#383c43",
        "nav-bg": "#151619",
        "sidebar-bg": "#151619",
        "sidebar-hover": "#222429",
        "sidebar-active": "#2b2e34",
        "card-bg": "#222429",
        "card-border": "#383c43",
    },
    "IntelFeed - Slate": {
        "bg-primary": "#19202a",
        "bg-secondary": "#202834",
        "bg-tertiary": "#29323f",
        "bg-hover": "#333d4c",
        "text-primary": "#e6ebf2",
        "text-secondary": "#9ba7b8",
        "text-muted": "#6c7888",
        "accent": "#f78166",
        "accent-hover": "#ffa28b",
        "accent-text": "#000000",
        "border": "#333d4b",
        "nav-bg": "#141a22",
        "sidebar-bg": "#141a22",
        "sidebar-hover": "#202834",
        "sidebar-active": "#29323f",
        "card-bg": "#202834",
        "card-border": "#333d4b",
    },
    "IntelFeed - Dim": {
        "bg-primary": "#24262a",
        "bg-secondary": "#2b2e33",
        "bg-tertiary": "#34373d",
        "bg-hover": "#3e4249",
        "text-primary": "#ececec",
        "text-secondary": "#a9aeb6",
        "text-muted": "#7d828a",
        "accent": "#f78166",
        "accent-hover": "#ffa28b",
        "accent-text": "#000000",
        "border": "#44484f",
        "nav-bg": "#1e2023",
        "sidebar-bg": "#1e2023",
        "sidebar-hover": "#2b2e33",
        "sidebar-active": "#3a3e45",
        "card-bg": "#2b2e33",
        "card-border": "#44484f",
    },
}


def upgrade() -> None:
    conn = op.get_bind()
    for name, variables in THEMES.items():
        exists = conn.execute(
            sa.text("SELECT 1 FROM themes WHERE name = :name AND is_system = TRUE"),
            {"name": name},
        ).first()
        if exists:
            continue
        conn.execute(
            sa.text(
                "INSERT INTO themes (id, name, css_variables, is_system, created_at) "
                "VALUES (gen_random_uuid(), :name, :css_variables, TRUE, NOW())"
            ),
            {"name": name, "css_variables": json.dumps({**variables, **STATUS})},
        )


def downgrade() -> None:
    conn = op.get_bind()
    for name in THEMES:
        conn.execute(
            sa.text("DELETE FROM themes WHERE name = :name AND is_system = TRUE"),
            {"name": name},
        )
