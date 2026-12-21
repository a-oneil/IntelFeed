"""Read aloud: one engine setting (off | gemini | kokoro) replaces tts_enabled

tts_enabled was on by default, and read-aloud ran whenever a Gemini key was set.
The new tts_engine defaults to off, so an install that was using Gemini gets
tts_engine = gemini written into its override row; one that had switched
read-aloud off gets off. The tts_enabled override is dropped either way.

Revision ID: a3c5e7g9i1k3
Revises: m6p0r2s8u0w2
Create Date: 2026-12-19
"""

import json
import os

import sqlalchemy as sa

from alembic import op

revision = "a3c5e7g9i1k3"
down_revision = "m6p0r2s8u0w2"
branch_labels = None
depends_on = None


def _load(conn):
    row = conn.execute(sa.text("SELECT settings, secrets FROM system_settings WHERE id = 1")).first()
    if row is None:
        return None, None
    return dict(row[0] or {}), dict(row[1] or {})


def _save(conn, settings: dict) -> None:
    conn.execute(
        sa.text("UPDATE system_settings SET settings = CAST(:s AS jsonb) WHERE id = 1"),
        {"s": json.dumps(settings)},
    )


def upgrade() -> None:
    conn = op.get_bind()
    settings, secrets = _load(conn)
    if settings is None:
        return
    enabled = settings.pop("tts_enabled", None)
    if "tts_engine" not in settings:
        # The key is stored encrypted; only whether one is there matters here.
        has_key = bool(secrets.get("gemini_tts_api_key")) or bool(os.environ.get("GEMINI_TTS_API_KEY", "").strip())
        if enabled is False:
            settings["tts_engine"] = "off"
        elif has_key:
            settings["tts_engine"] = "gemini"
    _save(conn, settings)


def downgrade() -> None:
    conn = op.get_bind()
    settings, _ = _load(conn)
    if settings is None:
        return
    engine = settings.pop("tts_engine", None)
    settings.pop("kokoro_tts_voice", None)
    settings.pop("kokoro_tts_speed", None)
    # tts_enabled defaulted to on, so only "off" needs writing back.
    if engine in (None, "off", "kokoro"):
        settings["tts_enabled"] = False
    _save(conn, settings)
