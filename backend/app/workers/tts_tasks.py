"""Celery task: synthesize read-aloud audio with Google Gemini TTS.

Runs on the default ``celery`` queue, off the API request path: a long article
is several speech requests and must not tie up a gunicorn worker.

The MP3 grows as Gemini returns each chunk, in reading order. While it grows it
is the ``.tmp`` sibling of its final path, and the row stays ``pending`` with
``byte_size``/``duration_seconds`` saying how much of it is playable, so the
player can start on the first chunk. When the last chunk is in, the file moves
to its final path and the row turns ``ready``.
"""

import asyncio
import dataclasses
import logging
import time

import httpx

from app.core.metrics import CELERY_TASK_DURATION_SECONDS, CELERY_TASKS_TOTAL
from app.models.tts_audio import TTSAudio
from app.services.gemini_tts import SAMPLE_RATE, mp3_encoder, synthesize_progressive
from app.services.tts import NOT_CONFIGURED, audio_path, load_config, partial_audio_path
from app.workers.celery_app import celery_app
from app.workers.db import run_async, worker_session

logger = logging.getLogger(__name__)

# A network blip between the worker and Google surfaces as these httpx errors —
# retry with backoff and keep the row "pending" rather than failing. Rate limits
# and 5xx responses are retried per request inside the Gemini client. A read
# timeout is not retried here: Google may have generated (and billed) the audio,
# and a retry sends every chunk of the article again.
_TRANSIENT = (
    httpx.ConnectError,
    httpx.ConnectTimeout,
    httpx.RemoteProtocolError,
    httpx.ReadError,
)


@celery_app.task(
    bind=True,
    name="app.workers.tts_tasks.synthesize_tts",
    max_retries=4,
    # A long daily summary (~13 min of audio) is several requests; this runs in
    # the background (pre-generation, or after the user has navigated on).
    soft_time_limit=900,
    time_limit=960,
)
def synthesize_tts(self, cache_key: str, text: str, voice: str, model: str | None = None, style: str | None = None):
    start = time.monotonic()
    try:
        run_async(_synthesize(cache_key, text, voice, model, style))
        CELERY_TASKS_TOTAL.labels(task_name="synthesize_tts", status="success").inc()
    except _TRANSIENT as exc:
        logger.warning("TTS synthesis transient error for %s (retry %d): %s", cache_key, self.request.retries, exc)
        try:
            raise self.retry(exc=exc, countdown=min(2**self.request.retries, 30))
        except self.MaxRetriesExceededError:
            CELERY_TASKS_TOTAL.labels(task_name="synthesize_tts", status="error").inc()
            run_async(_mark_error(cache_key, f"Gemini API unreachable: {str(exc)[:200]}"))
            raise
    except Exception as exc:
        CELERY_TASKS_TOTAL.labels(task_name="synthesize_tts", status="error").inc()
        run_async(_mark_error(cache_key, str(exc)[:400]))
        logger.warning("TTS synthesis failed for %s: %s", cache_key, exc)
        raise
    finally:
        CELERY_TASK_DURATION_SECONDS.labels(task_name="synthesize_tts").observe(time.monotonic() - start)


async def _synthesize(cache_key: str, text: str, voice: str, model: str | None, style: str | None) -> None:
    path = audio_path(cache_key)
    partial = partial_audio_path(cache_key)
    path.parent.mkdir(parents=True, exist_ok=True)

    async with worker_session() as db:
        cfg = await load_config(db)
    if cfg is None:
        raise RuntimeError(NOT_CONFIGURED)
    # Speak with the settings the cache key was computed from, not whatever the
    # settings say by the time the task runs.
    cfg = dataclasses.replace(cfg, voice=voice, model=model or cfg.model, style=cfg.style if style is None else style)

    # A retry starts the file again, so nothing from an earlier try counts as playable.
    await _mark_progress(cache_key, None, None)
    encoder = mp3_encoder()
    written = 0
    samples = 0
    try:
        with partial.open("wb") as out:

            async def on_audio(pcm: bytes) -> None:
                nonlocal written, samples
                data = bytes(await asyncio.to_thread(encoder.encode, pcm))
                out.write(data)
                out.flush()
                written += len(data)
                samples += len(pcm) // 2
                await _mark_progress(cache_key, written, round(samples / SAMPLE_RATE, 1))

            await synthesize_progressive(cfg, text, on_audio)
            tail = bytes(encoder.flush())
            out.write(tail)
            written += len(tail)
        if not written:
            raise ValueError("Gemini returned empty audio")
        partial.replace(path)
    except BaseException:
        partial.unlink(missing_ok=True)
        raise

    async with worker_session() as db:
        row = await db.get(TTSAudio, cache_key)
        if row is not None:
            row.status = "ready"
            row.byte_size = written
            row.duration_seconds = round(samples / SAMPLE_RATE, 1)
            row.error = None
            await db.commit()


async def _mark_progress(cache_key: str, byte_size: int | None, duration: float | None) -> None:
    """How much of a still-growing file can be played: the API serves this many
    bytes of it, and the player starts once it is above zero."""
    async with worker_session() as db:
        row = await db.get(TTSAudio, cache_key)
        if row is not None and row.status == "pending":
            row.byte_size = byte_size
            row.duration_seconds = duration
            await db.commit()


async def _mark_error(cache_key: str, message: str) -> None:
    async with worker_session() as db:
        row = await db.get(TTSAudio, cache_key)
        if row is not None:
            row.status = "error"
            row.error = message
            row.byte_size = None
            row.duration_seconds = None
            await db.commit()
