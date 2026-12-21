"""Server-side read-aloud orchestration, whichever engine speaks.

An admin picks one engine with ``tts_engine``: ``off``, ``gemini`` (Google
Gemini TTS, billed per character) or ``kokoro`` (Kokoro-82M on the server's own
CPU, in the optional ``kokoro`` compose service). The engine's voice settings
are part of the cache key, so switching engine or voice makes new audio and
never plays the old.

On-demand + cache: the first "Listen" for a given (source, ref, content, voice)
enqueues a Celery synthesis job and returns ``pending``; the frontend polls
until ``ready`` and then plays the cached MP3 via the existing audio player.
Subsequent requests hit the cache and return ``ready`` immediately.

The worker writes the audio as it goes, so a ``pending`` status with a
``duration`` means that many seconds can already be played: the frontend starts
then and fetches the rest as it is made.

The audio bytes live on the ``tts_media`` disk volume keyed by cache_key; the
``tts_audio`` table tracks status/duration and drives LRU eviction.
"""

import asyncio
import hashlib
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy import func as safunc
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.core.exceptions import AppError
from app.models.tts_audio import TTSAudio
from app.services.gemini_tts import QUOTA_MESSAGE, GeminiTTSConfig
from app.services.kokoro_tts import KokoroTTSConfig, clamp_speed
from app.services.system_settings import get_setting
from app.services.tts_pcm import encode_mp3, pcm_duration_seconds

ENGINES = ("off", "gemini", "kokoro")
TTSConfig = GeminiTTSConfig | KokoroTTSConfig

NOT_CONFIGURED = "Server-side read-aloud is not set up. An admin sets it up under Settings > Text to speech."
ENGINE_CHANGED = "The read-aloud engine changed while this audio waited to be made."
# Celery time limits per engine. Kokoro runs on the CPU, so a long article
# takes minutes rather than seconds.
TIME_LIMITS = {"gemini": (900, 960), "kokoro": (2700, 2760)}
ENGINE_STOPPED = (
    "Read-aloud audio can't be made while the engine is stopped. An admin starts it under Settings > Engine."
)


async def _require_engine_running() -> None:
    """Synthesis runs on a Celery worker, and a stopped engine stops every
    worker taking tasks. Say so at once instead of queuing a job no worker will
    take while the browser waits for its poll to time out."""
    from app.services.engine_switch import is_stopped_async

    if await is_stopped_async():
        raise AppError(code="tts_engine_stopped", message=ENGINE_STOPPED, status_code=503)


async def selected_engine(db: AsyncSession) -> str:
    """The engine an admin picked; anything unknown counts as off."""
    engine = str(await get_setting("tts_engine", db) or "off").strip().lower()
    return engine if engine in ENGINES else "off"


async def load_engine_config(db: AsyncSession, engine: str) -> TTSConfig | None:
    """One engine's settings, whether or not it is the selected engine, or None
    when it can't run (Gemini without an API key). Read from system settings,
    so an admin's change applies to the next request without a restart."""
    if engine == "gemini":
        api_key = (await get_setting("gemini_tts_api_key", db) or "").strip()
        if not api_key:
            return None
        return GeminiTTSConfig(
            api_key=api_key,
            model=(await get_setting("gemini_tts_model", db) or settings.gemini_tts_model).strip(),
            voice=(await get_setting("gemini_tts_voice", db) or settings.gemini_tts_voice).strip(),
            style=(await get_setting("gemini_tts_style", db) or "").strip(),
            base_url=settings.gemini_tts_base_url,
            timeout=settings.gemini_tts_timeout_seconds,
        )
    if engine == "kokoro":
        url = (settings.kokoro_tts_url or "").strip()
        if not url:
            return None
        return KokoroTTSConfig(
            base_url=url,
            voice=(await get_setting("kokoro_tts_voice", db) or settings.kokoro_tts_voice).strip(),
            speed=clamp_speed(await get_setting("kokoro_tts_speed", db) or settings.kokoro_tts_speed),
            api_key=(settings.kokoro_tts_api_key or "").strip(),
            timeout=settings.kokoro_tts_timeout_seconds,
        )
    return None


async def load_config(db: AsyncSession) -> TTSConfig | None:
    """The selected engine's settings, or None when read-aloud is off or the
    engine can't run."""
    return await load_engine_config(db, await selected_engine(db))


async def is_available(db: AsyncSession) -> bool:
    return await load_config(db) is not None


async def require_config(db: AsyncSession) -> TTSConfig:
    cfg = await load_config(db)
    if cfg is None:
        raise AppError(code="tts_disabled", message=NOT_CONFIGURED, status_code=503)
    return cfg


async def synthesize_mp3(cfg: TTSConfig, text: str) -> tuple[bytes, float]:
    """Speech for ``text`` as (MP3 bytes, duration in seconds), all at once."""
    parts: list[bytes] = []

    async def keep(pcm: bytes) -> None:
        parts.append(pcm)

    await cfg.synthesize_progressive(text, keep, first_max_chars=None)
    pcm = b"".join(parts)
    # Encoding a long read is a second or two of CPU; keep it off the event loop.
    return await asyncio.to_thread(encode_mp3, pcm), pcm_duration_seconds(pcm)


def compute_cache_key(source: str, ref_id: str | None, text: str, voice: str) -> str:
    """Stable key over source + ref + content + voice.

    Content is hashed so edited articles re-synthesize, and the same entry text
    reused by the authed reader and a public share link maps to one cached file.
    """
    content_hash = hashlib.sha256(text.encode("utf-8")).hexdigest()
    canonical = "|".join([source, ref_id or "", voice, content_hash])
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def speech_text(text: str | None) -> str:
    """The text that is actually synthesized and hashed into the cache key:
    trimmed, and capped at ``tts_max_text_chars``."""
    return (text or "").strip()[: settings.tts_max_text_chars]


def audio_path(cache_key: str) -> Path:
    """On-disk MP3 path for a cache key (2-char shard to keep dirs small)."""
    return Path(settings.tts_media_dir) / cache_key[:2] / f"{cache_key}.mp3"


def partial_audio_path(cache_key: str) -> Path:
    """Where the MP3 grows while it is being made. The ``.tmp`` name means the
    nightly eviction sweep removes one an interrupted task left behind."""
    path = audio_path(cache_key)
    return path.with_name(path.name + ".tmp")


# After the key's quota runs out, a Listen within this long answers with that
# error at once instead of sending Google another request it will refuse.
QUOTA_RETRY_AFTER = timedelta(minutes=15)


def _payload(row: TTSAudio) -> dict:
    return {
        "cache_key": row.cache_key,
        "status": row.status,
        "duration": row.duration_seconds,
        "error": row.error,
    }


def _enqueue(cache_key: str, text: str, cfg: TTSConfig) -> None:
    # Lazy import so the API process doesn't pull in the Celery app at import time.
    from app.workers.tts_tasks import synthesize_tts

    # The voice settings the cache key was computed from ride along, so a
    # settings change between enqueue and run can't file other audio under this
    # key. Secrets do not: the worker reads them itself.
    soft, hard = TIME_LIMITS[cfg.engine]
    synthesize_tts.apply_async(
        args=[cache_key, text, cfg.voice],
        kwargs={"engine": cfg.engine, "pinned": cfg.pinned()},
        soft_time_limit=soft,
        time_limit=hard,
    )


async def get_or_enqueue(
    db: AsyncSession,
    *,
    source: str,
    ref_id: str | None,
    text: str,
    ttl_days: float | None = None,
    retry_failed: bool = True,
) -> dict:
    """Return status for the audio, enqueuing synthesis on a cache miss.

    ``ttl_days`` sets a per-row eviction override on a fresh (or re-synthesized)
    row — e.g. share pre-generation passes ``1.0`` so the audio lapses after ~24h.
    It's only applied when a row is (re)created, so it never *extends* audio the
    reader already cached under the default TTL.

    ``retry_failed=False`` (a client polling for audio it already asked for)
    reports a failed try instead of starting another, so a poll never sends
    Google a request.
    """
    cfg = await require_config(db)
    text = speech_text(text)
    if not text:
        return {"cache_key": None, "status": "error", "duration": None, "error": "no readable text"}

    key = compute_cache_key(source, ref_id, text, cfg.voice_id)
    row = await db.get(TTSAudio, key)

    if row is not None:
        if row.status == "ready" and audio_path(key).exists():
            row.last_accessed_at = safunc.now()
            await db.commit()
            return _payload(row)
        await _require_engine_running()
        if row.status == "pending":
            return _payload(row)
        if row.status == "error" and not retry_failed:
            return _payload(row)
        if (
            row.status == "error"
            and (row.error or "").startswith(QUOTA_MESSAGE)
            and row.last_accessed_at is not None
            and datetime.now(UTC) - row.last_accessed_at < QUOTA_RETRY_AFTER
        ):
            return _payload(row)
        # error, or "ready" but the file was evicted → re-synthesize.
        row.status = "pending"
        row.error = None
        row.byte_size = None
        row.duration_seconds = None
        # Also when this try started, for the quota wait above.
        row.last_accessed_at = safunc.now()
        if ttl_days is not None:
            row.ttl_days = ttl_days
        await db.commit()
        _enqueue(key, text, cfg)
        return _payload(row)

    await _require_engine_running()
    row = TTSAudio(
        cache_key=key, source=source, ref_id=(ref_id or None), voice=cfg.label, status="pending", ttl_days=ttl_days
    )
    db.add(row)
    try:
        await db.commit()
    except IntegrityError:
        # A concurrent request created the row first — treat as pending.
        await db.rollback()
        existing = await db.get(TTSAudio, key)
        if existing is not None:
            return _payload(existing)
        raise
    _enqueue(key, text, cfg)
    return {"cache_key": key, "status": "pending", "duration": None, "error": None}


async def resolve_summary_speech_text(
    db: AsyncSession,
    day_key: str,
    filters: dict | None,
    user_id=None,
) -> str | None:
    """Resolve a daily summary's speech text from the cached AIResult.

    Used by BOTH the morning pre-generation (user_id=None → global scope) and the
    on-click prepare, so they derive identical text → identical cache key → the
    pre-generated audio is a cache hit. Mirrors GET /entries/daily-summary scoping.
    """
    from sqlalchemy import select

    from app.api.entries import GLOBAL_SUMMARY_USER, _daily_summary_target_id, _scope_user_id
    from app.models.ai_result import AIResult
    from app.models.ai_task import AITask
    from app.services.tts_text import text_from_markdown

    filters = filters or {"dedup": True}
    task_id = (await db.execute(select(AITask.id).where(AITask.name == "daily_summary"))).scalar_one_or_none()
    if not task_id:
        return None
    scope = _scope_user_id(user_id, filters) if user_id else GLOBAL_SUMMARY_USER
    target_id = _daily_summary_target_id(scope, day_key, filters)
    row = (
        await db.execute(
            select(AIResult)
            .where(
                AIResult.target_type == "daily_summary",
                AIResult.target_id == target_id,
                AIResult.task_id == task_id,
                AIResult.is_current == True,  # noqa: E712
            )
            .order_by(AIResult.created_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    if not row or not row.parsed_result or "summary" not in (row.parsed_result or {}):
        return None
    return text_from_markdown(row.parsed_result["summary"], None)


async def get_status(db: AsyncSession, cache_key: str) -> dict | None:
    row = await db.get(TTSAudio, cache_key)
    return _payload(row) if row is not None else None


async def touch(db: AsyncSession, cache_key: str) -> None:
    """Bump last_accessed_at so eviction treats served files as hot."""
    row = await db.get(TTSAudio, cache_key)
    if row is not None:
        row.last_accessed_at = safunc.now()
        await db.commit()
