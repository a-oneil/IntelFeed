"""Kokoro text-to-speech engine for server-side read-aloud.

Kokoro-82M runs on the server's own CPU in the optional ``kokoro`` compose
service (Kokoro-FastAPI), so no article text leaves the host and nothing is
billed. The service speaks the OpenAI speech API: ``POST /v1/audio/speech``
with ``response_format: "pcm"`` answers with headerless 24 kHz mono 16-bit
PCM, the same audio the Gemini engine returns, so chunks concatenate and the
caller encodes the MP3 the same way.

The service makes one request at a time, so chunks go one by one, and stay
short: each request is a full chunk of CPU work, and the player can start as
soon as the first one is in.
"""

import asyncio
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import ClassVar

import httpx

from app.services.tts_pcm import TTSError, run_in_order, split_text

ENGINE = "kokoro"
# About 75 seconds of speech per request: short enough that a slow CPU answers
# well inside the request timeout, long enough that sentences keep their flow.
CHUNK_CHARS = 1_200
# The first chunk is what the listener waits for: about 20 seconds of speech.
FIRST_CHUNK_CHARS = 300
# Kokoro-FastAPI runs one inference at a time; a second request only waits.
CONCURRENCY = 1
SPEED_MIN, SPEED_MAX = 0.5, 2.0
_RETRY_STATUS = {502, 503, 504}
_MAX_ATTEMPTS = 3

# The English voices that ship with Kokoro v1.0 (a = American, b = British;
# f / m = female / male). The service lists what it has at /v1/audio/voices.
VOICES = [
    "af_heart",
    "af_alloy",
    "af_aoede",
    "af_bella",
    "af_jessica",
    "af_kore",
    "af_nicole",
    "af_nova",
    "af_river",
    "af_sarah",
    "af_sky",
    "am_adam",
    "am_echo",
    "am_eric",
    "am_fenrir",
    "am_liam",
    "am_michael",
    "am_onyx",
    "am_puck",
    "bf_alice",
    "bf_emma",
    "bf_isabella",
    "bf_lily",
    "bm_daniel",
    "bm_fable",
    "bm_george",
    "bm_lewis",
]


class KokoroTTSError(TTSError):
    """A Kokoro request failed for a reason retrying it won't fix, or kept
    failing after retries. The message is safe to show an admin."""


@dataclass(frozen=True)
class KokoroTTSConfig:
    base_url: str
    voice: str
    speed: float = 1.0
    # Only when the service is started with API_KEYS. Kept out of repr().
    api_key: str = field(default="", repr=False)
    timeout: float = 300.0
    max_attempts: int = _MAX_ATTEMPTS
    engine: ClassVar[str] = ENGINE

    @property
    def voice_id(self) -> str:
        """Everything that changes how the same text sounds: part of the cache
        key, so a new voice or speed makes new audio."""
        return "|".join(["kokoro", self.voice, f"{self.speed:g}"])

    @property
    def label(self) -> str:
        """Short form for the ``tts_audio.voice`` column."""
        return f"kokoro:{self.voice}"[:80]

    def pinned(self) -> dict:
        """The fields ``voice_id`` is made from; see ``GeminiTTSConfig.pinned``."""
        return {"voice": self.voice, "speed": self.speed}

    async def synthesize_progressive(self, text: str, on_audio: Callable[[bytes], Awaitable[None]], **kw) -> None:
        await synthesize_progressive(self, text, on_audio, **kw)


def clamp_speed(value) -> float:
    try:
        speed = float(value)
    except (TypeError, ValueError):
        return 1.0
    return min(max(speed, SPEED_MIN), SPEED_MAX)


def sanitize(text: str) -> str:
    return re.sub(r"[ \t]{2,}", " ", text).strip()


def _headers(cfg: KokoroTTSConfig) -> dict:
    return {"Authorization": f"Bearer {cfg.api_key}"} if cfg.api_key else {}


def _error_message(resp: httpx.Response) -> str:
    try:
        body = resp.json()
        detail = body.get("detail") or body.get("error") or body
        if isinstance(detail, dict):
            detail = detail.get("message") or detail
    except Exception:
        detail = resp.text
    return f"Kokoro error {resp.status_code}: {str(detail).strip()[:300]}"


async def _synthesize_chunk(client: httpx.AsyncClient, cfg: KokoroTTSConfig, text: str) -> bytes:
    url = f"{cfg.base_url.rstrip('/')}/v1/audio/speech"
    body = {
        "model": "kokoro",
        "input": text,
        "voice": cfg.voice,
        "response_format": "pcm",
        "speed": cfg.speed,
        "stream": False,
    }
    for attempt in range(cfg.max_attempts):
        resp = await client.post(url, headers=_headers(cfg), json=body)
        if resp.status_code == 200:
            if not resp.content:
                raise KokoroTTSError("Kokoro returned no audio.")
            return resp.content
        if resp.status_code in _RETRY_STATUS and attempt < cfg.max_attempts - 1:
            await asyncio.sleep(2.0 * 2**attempt)
            continue
        raise KokoroTTSError(_error_message(resp))
    raise KokoroTTSError("Kokoro kept failing.")  # unreachable; keeps the type checker honest


async def synthesize_progressive(
    cfg: KokoroTTSConfig,
    text: str,
    on_audio: Callable[[bytes], Awaitable[None]],
    *,
    first_max_chars: int | None = FIRST_CHUNK_CHARS,
) -> None:
    """Speech for ``text`` as 24 kHz mono 16-bit PCM, passed to ``on_audio`` one
    chunk at a time in reading order."""
    chunks = split_text(sanitize(text), CHUNK_CHARS, first_max_chars=first_max_chars)
    if not chunks:
        raise KokoroTTSError("No readable text.")
    async with httpx.AsyncClient(timeout=cfg.timeout) as client:
        await run_in_order(chunks, lambda c: _synthesize_chunk(client, cfg, c), on_audio, concurrency=CONCURRENCY)


async def list_voices(cfg: KokoroTTSConfig) -> list[str]:
    """The voices the service has, which also shows it is up and the key is right."""
    async with httpx.AsyncClient(timeout=10.0) as client:
        resp = await client.get(f"{cfg.base_url.rstrip('/')}/v1/audio/voices", headers=_headers(cfg))
    if resp.status_code != 200:
        raise KokoroTTSError(_error_message(resp))
    voices = resp.json().get("voices") or []
    return [v if isinstance(v, str) else str(v.get("id") or v.get("name")) for v in voices]
