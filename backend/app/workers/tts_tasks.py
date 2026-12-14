"""Celery task: synthesize read-aloud audio with Google Gemini TTS.

Runs on the default ``celery`` queue, off the API request path: a long article
is several speech requests and must not tie up a gunicorn worker. Writes the
MP3 to the shared tts_media volume atomically and flips the ``tts_audio`` row
to ready/error for the frontend's status poll.
"""

import dataclasses
import logging
import time

import httpx

from app.core.metrics import CELERY_TASK_DURATION_SECONDS, CELERY_TASKS_TOTAL
from app.models.tts_audio import TTSAudio
from app.services.gemini_tts import synthesize_mp3
from app.services.tts import NOT_CONFIGURED, audio_path, load_config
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
    path.parent.mkdir(parents=True, exist_ok=True)

    async with worker_session() as db:
        cfg = await load_config(db)
    if cfg is None:
        raise RuntimeError(NOT_CONFIGURED)
    # Speak with the settings the cache key was computed from, not whatever the
    # settings say by the time the task runs.
    cfg = dataclasses.replace(cfg, voice=voice, model=model or cfg.model, style=cfg.style if style is None else style)

    audio, duration = await synthesize_mp3(cfg, text)
    if not audio:
        raise ValueError("Gemini returned empty audio")

    # Atomic publish: write to a temp sibling then rename.
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(audio)
    tmp.replace(path)

    async with worker_session() as db:
        row = await db.get(TTSAudio, cache_key)
        if row is not None:
            row.status = "ready"
            row.byte_size = len(audio)
            row.duration_seconds = duration
            row.error = None
            await db.commit()


async def _mark_error(cache_key: str, message: str) -> None:
    async with worker_session() as db:
        row = await db.get(TTSAudio, cache_key)
        if row is not None:
            row.status = "error"
            row.error = message
            await db.commit()
