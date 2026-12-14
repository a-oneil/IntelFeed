"""Google Gemini text-to-speech client for server-side read-aloud.

``synthesize_mp3`` turns plain speech text into an MP3, and
``synthesize_progressive`` hands the audio back chunk by chunk, in order, so a
long article can start playing before the rest is made:

1. The text is split into chunks at paragraph and sentence boundaries, since a
   single speech request is bounded and a long article is not. For
   progressive playback the first chunk is short, so it comes back in seconds.
2. Each chunk is one ``POST /v1beta/interactions`` asking for headerless 16-bit
   PCM (``audio/l16``, 24 kHz mono), so chunks concatenate without containers.
3. The PCM is encoded to a 48 kbps mono MP3 in process (LAME).

Every chunk is one request against the key's quota. On Google's free tier that
is a handful of requests a day, so chunks stay as large as a request allows.

The API key travels in the ``x-goog-api-key`` header, never in a URL, so it
does not reach request logs or httpx error messages.
"""

import asyncio
import base64
import io
import re
import wave
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

import httpx

SAMPLE_RATE = 24_000  # Hz, mono, 16-bit signed little-endian
MP3_BITRATE_KBPS = 48
# Characters of text per speech request. Small enough to stay well inside a
# request's limits and keep a chunk's audio a few minutes long; large enough
# that a normal article is one or two requests.
CHUNK_CHARS = 3_500
# Characters in the first chunk of a progressive read: about 30 seconds of
# speech, which Gemini returns in a few seconds. It is what the listener waits for.
FIRST_CHUNK_CHARS = 450
# Chunks of one text in flight at once. Order is preserved on join.
CONCURRENCY = 3
_RETRY_STATUS = {429, 500, 502, 503, 504}
_MAX_ATTEMPTS = 4


class GeminiTTSError(Exception):
    """Speech generation failed for a reason retrying the same request won't fix,
    or kept failing after retries. The message is safe to show an admin."""


class GeminiQuotaError(GeminiTTSError):
    """The key's request quota is used up (Google answers 429 with a wait of
    minutes or hours). Retrying in seconds only burns time, so this is raised at
    once. The message starts with ``QUOTA_MESSAGE``."""


QUOTA_MESSAGE = "The Gemini API key has used up its read-aloud quota."
# A 429 that asks for a longer wait than this is a quota, not a burst limit.
_MAX_RETRY_WAIT_SECONDS = 30.0
_RETRY_IN = re.compile(r"retry in ((?:\d+h)?(?:\d+m)?(?:[\d.]+s)?)", re.IGNORECASE)


@dataclass(frozen=True)
class GeminiTTSConfig:
    # Kept out of repr() so the key never lands in a log line or an error report's local variables.
    api_key: str = field(repr=False)
    model: str
    voice: str
    style: str = ""
    base_url: str = "https://generativelanguage.googleapis.com/v1beta"
    timeout: float = 180.0
    max_attempts: int = _MAX_ATTEMPTS

    @property
    def voice_id(self) -> str:
        """Everything that changes how the same text sounds: part of the cache
        key, so a new model, voice or style makes new audio."""
        return "|".join(["gemini", self.model, self.voice, self.style])

    @property
    def label(self) -> str:
        """Short form for the ``tts_audio.voice`` column."""
        return f"{self.model}:{self.voice}"[:80]


_SENTENCE_END = re.compile(r"(?<=[.!?…])\s+")


def sanitize(text: str) -> str:
    """Gemini reads ``<...>`` as a vocal tag (``<laugh>``) and ``|...|`` as
    overlapping speech. Article text is a transcript, not a script, so those
    characters are dropped rather than performed."""
    return re.sub(r"[ \t]{2,}", " ", re.sub(r"[<>|]", " ", text)).strip()


def split_text(text: str, max_chars: int = CHUNK_CHARS, first_max_chars: int | None = None) -> list[str]:
    """Split into chunks of at most ``max_chars``, breaking at paragraphs, then
    sentences, then words. No text is dropped. ``first_max_chars`` caps the
    first chunk lower, for a quick start to progressive playback."""
    first_max = min(first_max_chars or max_chars, max_chars)
    # (text, joiner to the piece before it): sentences of one paragraph rejoin
    # with a space, paragraphs with a blank line.
    pieces: list[tuple[str, str]] = []
    for para in re.split(r"\n\s*\n", text):
        para = para.strip()
        if not para:
            continue
        # Pieces fit the first chunk's cap too; later chunks rejoin them.
        limit = first_max
        if len(para) <= limit:
            pieces.append((para, "\n\n"))
            continue
        joiner = "\n\n"
        for sentence in _SENTENCE_END.split(para):
            while len(sentence) > limit:
                cut = sentence.rfind(" ", 0, limit)
                cut = cut if cut > 0 else limit
                pieces.append((sentence[:cut].strip(), joiner))
                joiner = " "
                sentence = sentence[cut:].strip()
            if sentence:
                pieces.append((sentence, joiner))
                joiner = " "

    chunks: list[str] = []
    current = ""
    for piece, joiner in pieces:
        limit = max_chars if chunks else first_max
        if current and len(current) + len(joiner) + len(piece) > limit:
            chunks.append(current)
            current = piece
        else:
            current = f"{current}{joiner}{piece}" if current else piece
    if current:
        chunks.append(current)
    return chunks


def _request_body(cfg: GeminiTTSConfig, text: str) -> dict:
    part: dict = {"type": "text", "text": text}
    if cfg.style.strip():
        part["annotations"] = [{"type": "speech_metadata", "style": cfg.style.strip()}]
    return {
        "model": cfg.model,
        "input": [{"type": "user_input", "content": [part]}],
        "response_format": {"type": "audio", "mime_type": "audio/l16", "sample_rate": SAMPLE_RATE},
        "generation_config": {"speech_config": [{"voice": cfg.voice}]},
    }


def _to_pcm(audio: bytes) -> bytes:
    """Raw PCM as asked for; unwrap a WAV container if one comes back anyway."""
    if audio[:4] == b"RIFF":
        with wave.open(io.BytesIO(audio), "rb") as wav:
            return wav.readframes(wav.getnframes())
    return audio


def extract_pcm(payload: dict) -> bytes:
    """Pull the audio out of an interaction response: ``steps[].content[].data``
    is base64 audio."""
    out = bytearray()
    for step in payload.get("steps") or []:
        for item in (step or {}).get("content") or []:
            if not isinstance(item, dict) or not item.get("data"):
                continue
            if item.get("type") not in (None, "audio") and not str(item.get("mime_type", "")).startswith("audio/"):
                continue
            out += _to_pcm(base64.b64decode(item["data"]))
    if not out:
        raise GeminiTTSError("Gemini returned no audio.")
    return bytes(out)


def _error_detail(resp: httpx.Response) -> str:
    try:
        detail = resp.json().get("error", {}).get("message")
    except Exception:
        detail = None
    return (detail or resp.text or "").strip()


def _error_message(resp: httpx.Response) -> str:
    return f"Gemini API error {resp.status_code}: {_error_detail(resp)[:300]}"


def _seconds(spec: str) -> float:
    """``12h10m54s`` → seconds."""
    total = 0.0
    for value, unit in re.findall(r"([\d.]+)([hms])", spec):
        total += float(value) * {"h": 3600, "m": 60, "s": 1}[unit]
    return total


def retry_wait(resp: httpx.Response, attempt: int) -> float:
    """How long Google asks us to wait before the next try: the Retry-After
    header, else the "retry in 1h2m3s" in its message, else a short backoff."""
    try:
        return float(resp.headers.get("retry-after", ""))
    except ValueError:
        pass
    match = _RETRY_IN.search(_error_detail(resp))
    if match and match.group(1):
        return _seconds(match.group(1))
    return 2.0 * 2**attempt


def _quota_error(resp: httpx.Response) -> GeminiQuotaError:
    detail = _error_detail(resp)[:300]
    return GeminiQuotaError(f"{QUOTA_MESSAGE} Google says: {detail}" if detail else QUOTA_MESSAGE)


async def _synthesize_chunk(client: httpx.AsyncClient, cfg: GeminiTTSConfig, text: str) -> bytes:
    url = f"{cfg.base_url.rstrip('/')}/interactions"
    for attempt in range(cfg.max_attempts):
        resp = await client.post(
            url,
            headers={"x-goog-api-key": cfg.api_key, "Content-Type": "application/json"},
            json=_request_body(cfg, text),
        )
        if resp.status_code == 200:
            return extract_pcm(resp.json())
        if resp.status_code in _RETRY_STATUS:
            wait = retry_wait(resp, attempt)
            if resp.status_code == 429 and wait > _MAX_RETRY_WAIT_SECONDS:
                raise _quota_error(resp)
            if attempt < cfg.max_attempts - 1:
                await asyncio.sleep(wait)
                continue
        raise GeminiTTSError(_error_message(resp))
    raise GeminiTTSError("Gemini API kept failing.")  # unreachable; keeps the type checker honest


async def synthesize_progressive(
    cfg: GeminiTTSConfig,
    text: str,
    on_audio: Callable[[bytes], Awaitable[None]],
    *,
    first_max_chars: int | None = FIRST_CHUNK_CHARS,
) -> None:
    """Speech for ``text`` as 24 kHz mono 16-bit PCM, passed to ``on_audio`` one
    chunk at a time in reading order. Up to ``CONCURRENCY`` chunks are made at
    once, so later chunks are usually ready by the time the earlier ones are
    handed over."""
    chunks = split_text(sanitize(text), first_max_chars=first_max_chars)
    if not chunks:
        raise GeminiTTSError("No readable text.")
    gate = asyncio.Semaphore(CONCURRENCY)
    async with httpx.AsyncClient(timeout=cfg.timeout) as client:

        async def one(chunk: str) -> bytes:
            async with gate:
                return await _synthesize_chunk(client, cfg, chunk)

        # Created in reading order, so the semaphore starts the first chunk first.
        tasks = [asyncio.ensure_future(one(c)) for c in chunks]
        try:
            for task in tasks:
                await on_audio(await task)
        except BaseException:
            # One chunk failed: stop the rest so they don't keep retrying (and billing) after the client closes.
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            raise


async def synthesize_pcm(cfg: GeminiTTSConfig, text: str) -> bytes:
    """Speech for ``text`` as 24 kHz mono 16-bit PCM, all at once."""
    parts: list[bytes] = []

    async def keep(pcm: bytes) -> None:
        parts.append(pcm)

    await synthesize_progressive(cfg, text, keep, first_max_chars=None)
    return b"".join(parts)


def mp3_encoder():
    """A LAME encoder for 24 kHz mono PCM to 48 kbps MP3. Feeding it PCM a chunk
    at a time gives the same stream as one call: every ``encode()`` returns whole
    MP3 frames, so the bytes so far are a playable file; ``flush()`` ends it."""
    import lameenc

    encoder = lameenc.Encoder()
    encoder.set_bit_rate(MP3_BITRATE_KBPS)
    encoder.set_in_sample_rate(SAMPLE_RATE)
    encoder.set_channels(1)
    encoder.set_quality(5)
    encoder.silence()
    return encoder


def encode_mp3(pcm: bytes) -> bytes:
    """24 kHz mono PCM to a 48 kbps MP3."""
    encoder = mp3_encoder()
    return bytes(encoder.encode(pcm)) + bytes(encoder.flush())


def pcm_duration_seconds(pcm: bytes) -> float:
    return round(len(pcm) / 2 / SAMPLE_RATE, 1)


async def synthesize_mp3(cfg: GeminiTTSConfig, text: str) -> tuple[bytes, float]:
    """Speech for ``text`` as (MP3 bytes, duration in seconds)."""
    pcm = await synthesize_pcm(cfg, text)
    # Encoding a long read is a second or two of CPU; keep it off the event loop.
    mp3 = await asyncio.to_thread(encode_mp3, pcm)
    return mp3, pcm_duration_seconds(pcm)
