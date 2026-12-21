"""Audio plumbing shared by every read-aloud engine.

Every engine returns headerless 24 kHz mono 16-bit PCM, one chunk of text at a
time, so splitting the text, running the chunks in reading order and encoding
the MP3 are the same whichever engine speaks.
"""

import asyncio
import re
from collections.abc import Awaitable, Callable

SAMPLE_RATE = 24_000  # Hz, mono, 16-bit signed little-endian
MP3_BITRATE_KBPS = 48


class TTSError(Exception):
    """Speech generation failed for a reason retrying the same request won't fix,
    or kept failing after retries. The message is safe to show an admin."""


_SENTENCE_END = re.compile(r"(?<=[.!?…])\s+")


def split_text(text: str, max_chars: int, first_max_chars: int | None = None) -> list[str]:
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


async def run_in_order(
    chunks: list[str],
    synthesize: Callable[[str], Awaitable[bytes]],
    on_audio: Callable[[bytes], Awaitable[None]],
    *,
    concurrency: int,
) -> None:
    """Synthesize ``chunks`` with up to ``concurrency`` in flight and hand the
    audio to ``on_audio`` in reading order. When one chunk fails the rest are
    cancelled, so they don't keep running (or billing) after the caller gives up."""
    gate = asyncio.Semaphore(concurrency)

    async def one(chunk: str) -> bytes:
        async with gate:
            return await synthesize(chunk)

    # Created in reading order, so the semaphore starts the first chunk first.
    tasks = [asyncio.ensure_future(one(c)) for c in chunks]
    try:
        for task in tasks:
            await on_audio(await task)
    except BaseException:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        raise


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
