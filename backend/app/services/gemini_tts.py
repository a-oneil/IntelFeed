"""Google Gemini text-to-speech client for server-side read-aloud.

One call to ``synthesize_mp3`` turns plain speech text into an MP3:

1. The text is split into chunks at paragraph and sentence boundaries, since a
   single speech request is bounded and a long article is not.
2. Each chunk is one ``POST /v1beta/interactions`` asking for headerless 16-bit
   PCM (``audio/l16``, 24 kHz mono), so chunks concatenate without containers.
3. The joined PCM is encoded to a 48 kbps mono MP3 in process (LAME).

The API key travels in the ``x-goog-api-key`` header, never in a URL, so it
does not reach request logs or httpx error messages.
"""

import asyncio
import base64
import io
import re
import wave
from dataclasses import dataclass, field

import httpx

SAMPLE_RATE = 24_000  # Hz, mono, 16-bit signed little-endian
MP3_BITRATE_KBPS = 48
# Characters of text per speech request. Small enough to stay well inside a
# request's limits and keep a chunk's audio a few minutes long; large enough
# that a normal article is one or two requests.
CHUNK_CHARS = 3_500
# Chunks of one text in flight at once. Order is preserved on join.
CONCURRENCY = 3
_RETRY_STATUS = {429, 500, 502, 503, 504}
_MAX_ATTEMPTS = 4


class GeminiTTSError(Exception):
    """Speech generation failed for a reason retrying the same request won't fix,
    or kept failing after retries. The message is safe to show an admin."""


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


def split_text(text: str, max_chars: int = CHUNK_CHARS) -> list[str]:
    """Split into chunks of at most ``max_chars``, breaking at paragraphs, then
    sentences, then words. No text is dropped."""
    # (text, joiner to the piece before it): sentences of one paragraph rejoin
    # with a space, paragraphs with a blank line.
    pieces: list[tuple[str, str]] = []
    for para in re.split(r"\n\s*\n", text):
        para = para.strip()
        if not para:
            continue
        if len(para) <= max_chars:
            pieces.append((para, "\n\n"))
            continue
        joiner = "\n\n"
        for sentence in _SENTENCE_END.split(para):
            while len(sentence) > max_chars:
                cut = sentence.rfind(" ", 0, max_chars)
                cut = cut if cut > 0 else max_chars
                pieces.append((sentence[:cut].strip(), joiner))
                joiner = " "
                sentence = sentence[cut:].strip()
            if sentence:
                pieces.append((sentence, joiner))
                joiner = " "

    chunks: list[str] = []
    current = ""
    for piece, joiner in pieces:
        if current and len(current) + len(joiner) + len(piece) > max_chars:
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


def _error_message(resp: httpx.Response) -> str:
    try:
        detail = resp.json().get("error", {}).get("message")
    except Exception:
        detail = None
    return f"Gemini API error {resp.status_code}: {(detail or resp.text or '').strip()[:300]}"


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
        if resp.status_code in _RETRY_STATUS and attempt < cfg.max_attempts - 1:
            try:
                wait = float(resp.headers.get("retry-after", ""))
            except ValueError:
                wait = 2.0 * 2**attempt
            await asyncio.sleep(min(wait, 30.0))
            continue
        raise GeminiTTSError(_error_message(resp))
    raise GeminiTTSError("Gemini API kept failing.")  # unreachable; keeps the type checker honest


async def synthesize_pcm(cfg: GeminiTTSConfig, text: str) -> bytes:
    """Speech for ``text`` as 24 kHz mono 16-bit PCM."""
    chunks = split_text(sanitize(text))
    if not chunks:
        raise GeminiTTSError("No readable text.")
    gate = asyncio.Semaphore(CONCURRENCY)
    async with httpx.AsyncClient(timeout=cfg.timeout) as client:

        async def one(chunk: str) -> bytes:
            async with gate:
                return await _synthesize_chunk(client, cfg, chunk)

        tasks = [asyncio.ensure_future(one(c)) for c in chunks]
        try:
            parts = await asyncio.gather(*tasks)
        except BaseException:
            # One chunk failed: stop the rest so they don't keep retrying (and billing) after the client closes.
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            raise
    return b"".join(parts)


def encode_mp3(pcm: bytes) -> bytes:
    """24 kHz mono PCM to a 48 kbps MP3."""
    import lameenc

    encoder = lameenc.Encoder()
    encoder.set_bit_rate(MP3_BITRATE_KBPS)
    encoder.set_in_sample_rate(SAMPLE_RATE)
    encoder.set_channels(1)
    encoder.set_quality(5)
    encoder.silence()
    return bytes(encoder.encode(pcm)) + bytes(encoder.flush())


def pcm_duration_seconds(pcm: bytes) -> float:
    return round(len(pcm) / 2 / SAMPLE_RATE, 1)


async def synthesize_mp3(cfg: GeminiTTSConfig, text: str) -> tuple[bytes, float]:
    """Speech for ``text`` as (MP3 bytes, duration in seconds)."""
    pcm = await synthesize_pcm(cfg, text)
    # Encoding a long read is a second or two of CPU; keep it off the event loop.
    mp3 = await asyncio.to_thread(encode_mp3, pcm)
    return mp3, pcm_duration_seconds(pcm)
