"""Tests for server-side read-aloud (Gemini TTS): text normalization, cache keys,
the Gemini client, the prepare endpoint, the admin settings, and cache eviction."""

from datetime import UTC, datetime, timedelta
from unittest.mock import patch

import pytest
from sqlalchemy import select

from app.config import settings
from app.models.tts_audio import TTSAudio
from app.services import tts
from app.services.tts_text import clean_for_speech, extract_paragraphs, normalize_plain_text, text_from_html

# ── text normalization ──────────────────────────────────────────────


def test_clean_for_speech_security_tokens():
    out = clean_for_speech(
        "CVE-2024-1234 at http://evil.com email a@b.com 8.8.8.8 hash deadbeefdeadbeefdeadbeefdeadbeef01 example.com"
    )
    assert "C V E 2024 1234" in out
    assert "link" in out
    assert "email address" in out
    assert "8 dot 8 dot 8 dot 8" in out
    assert "example dot com" in out
    assert "http" not in out and "evil.com" not in out


def test_extract_paragraphs_title_pre_and_dedup():
    html = "<h1>Heading</h1><p>Body one.</p><pre>malicious();</pre><ul><li>bullet item</li></ul>"
    paras = extract_paragraphs(html, "Article Title")
    assert paras[0] == "Article Title"
    assert "Code block." in paras  # <pre> is stubbed, not read literally
    assert any("Body one" in p for p in paras)
    assert any("bullet item" in p for p in paras)


def test_extract_paragraphs_plaintext_fallback():
    # No recognizable block tags → falls back to blank-line splitting.
    paras = extract_paragraphs("just some loose text", "T")
    assert paras[0] == "T"
    assert any("loose text" in p for p in paras)


def test_text_from_html_joins_with_blank_lines():
    text = text_from_html("<p>One.</p><p>Two.</p>", "Title")
    assert text.startswith("Title")
    assert "\n\n" in text


def test_normalize_plain_text():
    out = normalize_plain_text("Look at CVE-2023-0001\n\nand 1.2.3.4 too")
    assert "C V E 2023 0001" in out
    assert "1 dot 2 dot 3 dot 4" in out


# ── cache key ───────────────────────────────────────────────────────


def test_cache_key_stable_and_content_sensitive():
    a = tts.compute_cache_key("entry", "id1", "hello world", "v1")
    b = tts.compute_cache_key("entry", "id1", "hello world", "v1")
    c = tts.compute_cache_key("entry", "id1", "hello WORLD", "v1")
    d = tts.compute_cache_key("entry", "id1", "hello world", "v2")  # voice differs
    assert a == b
    assert a != c
    assert a != d
    assert len(a) == 64


def test_audio_path_is_sharded():
    key = "ab" + "c" * 62
    p = tts.audio_path(key)
    assert p.name == f"{key}.mp3"
    assert p.parent.name == "ab"


# ── Gemini client ───────────────────────────────────────────────────


def _cfg(**over):
    from app.services.gemini_tts import GeminiTTSConfig

    return GeminiTTSConfig(**{"api_key": "k-test", "model": "gemini-3.8-flash-lite-tts", "voice": "Charon", **over})


def test_split_text_keeps_every_word_and_respects_the_cap():
    from app.services.tts_pcm import split_text

    text = "Para one is short.\n\n" + ("A sentence here. " * 400).strip() + "\n\n" + "x" * 250
    chunks = split_text(text, max_chars=200)
    assert len(chunks) > 3
    assert all(len(c) <= 200 for c in chunks)
    assert "".join(chunks).replace(" ", "").replace("\n", "") == text.replace(" ", "").replace("\n", "")
    # Sentences of one paragraph are rejoined with a space, not a paragraph break.
    assert "A sentence here. A sentence here." in chunks[1]


def test_sanitize_drops_vocal_tag_and_overlap_markers():
    from app.services.gemini_tts import sanitize

    assert sanitize("run <script> then a | b") == "run script then a b"


def test_voice_id_changes_with_model_voice_and_style():
    ids = {
        _cfg().voice_id,
        _cfg(voice="Kore").voice_id,
        _cfg(model="gemini-3.8-flash-tts").voice_id,
        _cfg(style="calm").voice_id,
    }
    assert len(ids) == 4
    assert "k-test" not in _cfg().voice_id  # the key is never part of a cache key


def test_extract_pcm_reads_steps_and_unwraps_wav():
    import base64
    import io
    import wave

    from app.services.gemini_tts import GeminiTTSError, extract_pcm

    raw = b"\x01\x00" * 10
    buf = io.BytesIO()
    with wave.open(buf, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(24000)
        w.writeframes(raw)
    payload = {
        "steps": [
            {"content": [{"type": "text", "text": "ignored"}]},
            {"content": [{"type": "audio", "mime_type": "audio/l16", "data": base64.b64encode(raw).decode()}]},
            {
                "content": [
                    {"type": "audio", "mime_type": "audio/wav", "data": base64.b64encode(buf.getvalue()).decode()}
                ]
            },
        ]
    }
    assert extract_pcm(payload) == raw + raw
    with pytest.raises(GeminiTTSError):
        extract_pcm({"steps": []})


@pytest.mark.asyncio
async def test_synthesize_mp3_sends_the_documented_request_and_retries_429(monkeypatch):
    import base64
    import json

    import httpx

    from app.services import gemini_tts

    pcm = b"\x00\x10" * 24000  # one second
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if len(seen) == 1:
            return httpx.Response(429, headers={"retry-after": "0"}, json={"error": {"message": "slow down"}})
        return httpx.Response(
            200, json={"steps": [{"content": [{"type": "audio", "data": base64.b64encode(pcm).decode()}]}]}
        )

    real_client = httpx.AsyncClient
    monkeypatch.setattr(
        gemini_tts.httpx, "AsyncClient", lambda **kw: real_client(transport=httpx.MockTransport(handler), **kw)
    )

    mp3, duration = await tts.synthesize_mp3(_cfg(style="calm"), "Hello <there>.")

    assert duration == 1.0
    assert mp3[:2] in (b"\xff\xf3", b"\xff\xf2", b"\xff\xfb") or mp3[:3] == b"ID3"
    assert len(seen) == 2  # the 429 was retried
    req = seen[-1]
    assert str(req.url) == "https://generativelanguage.googleapis.com/v1beta/interactions"
    assert req.headers["x-goog-api-key"] == "k-test"
    body = json.loads(req.content)
    assert body["model"] == "gemini-3.8-flash-lite-tts"
    assert body["generation_config"] == {"speech_config": [{"voice": "Charon"}]}
    assert body["response_format"] == {"type": "audio", "mime_type": "audio/l16", "sample_rate": 24000}
    part = body["input"][0]["content"][0]
    assert part["text"] == "Hello there ."
    assert part["annotations"] == [{"type": "speech_metadata", "style": "calm"}]


@pytest.mark.asyncio
async def test_synthesize_surfaces_googles_error_message(monkeypatch):
    import httpx

    from app.services import gemini_tts

    real_client = httpx.AsyncClient
    transport = httpx.MockTransport(lambda r: httpx.Response(400, json={"error": {"message": "API key not valid."}}))
    monkeypatch.setattr(gemini_tts.httpx, "AsyncClient", lambda **kw: real_client(transport=transport, **kw))

    with pytest.raises(gemini_tts.GeminiTTSError, match="API key not valid"):
        await gemini_tts.synthesize_pcm(_cfg(), "Hello.")


def test_split_text_first_chunk_is_short_for_a_quick_start():
    from app.services.tts_pcm import split_text

    text = ("First paragraph sentence. " * 40).strip() + "\n\n" + ("Second paragraph sentence. " * 300).strip()
    chunks = split_text(text, max_chars=2000, first_max_chars=300)
    assert len(chunks[0]) <= 300
    assert all(len(c) <= 2000 for c in chunks[1:])
    # Later chunks are still filled up to the normal cap, so the request count barely grows.
    assert len(chunks[1]) > 1500
    assert "".join(chunks).replace(" ", "").replace("\n", "") == text.replace(" ", "").replace("\n", "")
    # Without first_max_chars the split is unchanged.
    assert split_text(text, max_chars=2000) == split_text(text, max_chars=2000, first_max_chars=None)


def _audio_response(pcm: bytes):
    import base64

    import httpx

    item = {"type": "audio", "data": base64.b64encode(pcm).decode()}
    return httpx.Response(200, json={"steps": [{"content": [item]}]})


@pytest.mark.asyncio
async def test_daily_quota_fails_at_once_without_retrying(monkeypatch):
    import httpx

    from app.services import gemini_tts

    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        message = (
            "Rate limit exceeded for model gemini-3.8-flash-lite-tts (limit: 10 requests per day on Free Tier). "
            "Please retry in 12h10m54s or upgrade your tier."
        )
        return httpx.Response(429, json={"error": {"message": message}})

    async def no_sleep(_):
        raise AssertionError("a quota error must not be retried")

    real_client = httpx.AsyncClient
    monkeypatch.setattr(
        gemini_tts.httpx, "AsyncClient", lambda **kw: real_client(transport=httpx.MockTransport(handler), **kw)
    )
    monkeypatch.setattr(gemini_tts.asyncio, "sleep", no_sleep)

    with pytest.raises(gemini_tts.GeminiQuotaError) as exc:
        await gemini_tts.synthesize_pcm(_cfg(), "Hello.")
    assert len(seen) == 1
    assert str(exc.value).startswith(gemini_tts.QUOTA_MESSAGE)
    assert "10 requests per day" in str(exc.value)


def test_retry_wait_reads_header_then_message():
    import httpx

    from app.services.gemini_tts import retry_wait

    assert retry_wait(httpx.Response(429, headers={"retry-after": "7"}), 0) == 7.0
    assert retry_wait(httpx.Response(429, json={"error": {"message": "Please retry in 1h2m3s."}}), 0) == 3723.0
    assert retry_wait(httpx.Response(429, json={"error": {"message": "Please retry in 4.5s."}}), 0) == 4.5
    assert retry_wait(httpx.Response(503, json={"error": {"message": "busy"}}), 2) == 8.0


@pytest.mark.asyncio
async def test_progressive_hands_back_chunks_in_reading_order(monkeypatch):
    import asyncio
    import json

    import httpx

    from app.services import gemini_tts

    # Each chunk's audio is one sample whose value is the chunk's index; the first
    # chunk answers last, and order must still be kept.
    async def handler(request: httpx.Request) -> httpx.Response:
        text = json.loads(request.content)["input"][0]["content"][0]["text"]
        index = int(text.split()[0].removeprefix("w"))
        await asyncio.sleep(0.05 if index == 0 else 0)
        return _audio_response(index.to_bytes(2, "little"))

    real_client = httpx.AsyncClient
    monkeypatch.setattr(
        gemini_tts.httpx, "AsyncClient", lambda **kw: real_client(transport=httpx.MockTransport(handler), **kw)
    )
    # Five paragraphs, each nearly a whole chunk, so each is its own request.
    text = "\n\n".join(f"w{i} " + "pad " * 800 for i in range(5))
    got: list[int] = []

    async def on_audio(pcm: bytes) -> None:
        got.append(int.from_bytes(pcm, "little"))

    await gemini_tts.synthesize_progressive(_cfg(), text, on_audio, first_max_chars=None)
    assert got == [0, 1, 2, 3, 4]


def test_encoding_chunk_by_chunk_matches_one_pass():
    from app.services.tts_pcm import encode_mp3, mp3_encoder

    pcm = bytes((i * 37) % 256 for i in range(24000 * 2 * 3))  # three seconds
    encoder = mp3_encoder()
    streamed = b"".join(bytes(encoder.encode(pcm[i : i + 24000 * 2])) for i in range(0, len(pcm), 24000 * 2))
    assert len(streamed) > 0  # whole frames come out before the stream is flushed
    assert streamed + bytes(encoder.flush()) == encode_mp3(pcm)


# ── prepare endpoint ────────────────────────────────────────────────


@pytest.fixture
def gemini_key(monkeypatch):
    """Server read-aloud is configured: Gemini is the engine and has an API key."""
    monkeypatch.setattr(settings, "tts_engine", "gemini")
    monkeypatch.setattr(settings, "gemini_tts_api_key", "k-test")


@pytest.mark.asyncio
async def test_prepare_without_api_key_is_503(client, auth_headers, test_entry, monkeypatch):
    monkeypatch.setattr(settings, "tts_engine", "gemini")
    monkeypatch.setattr(settings, "gemini_tts_api_key", "")
    with patch("app.workers.tts_tasks.synthesize_tts.apply_async") as mock_delay:
        resp = await client.post(
            "/api/tts/prepare", json={"source": "entry", "id": str(test_entry.id)}, headers=auth_headers
        )
    assert resp.status_code == 503
    assert resp.json()["error"]["code"] == "tts_disabled"
    mock_delay.assert_not_called()


@pytest.mark.asyncio
async def test_admin_sets_up_read_aloud_for_the_instance(
    client, admin_headers, auth_headers, test_entry, monkeypatch, db_session
):
    from cryptography.fernet import Fernet

    from app.models.system_setting import SystemSettings

    db_session.add(SystemSettings(id=1, settings={}, secrets={}))
    await db_session.flush()
    monkeypatch.setattr(settings, "gemini_tts_api_key", "")
    monkeypatch.setattr(settings, "encryption_key", Fernet.generate_key().decode())  # the key is stored encrypted

    # Only an admin may write the settings.
    denied = await client.patch(
        "/api/system-settings", json={"settings": {"gemini_tts_voice": "Kore"}}, headers=auth_headers
    )
    assert denied.status_code == 403

    resp = await client.patch(
        "/api/system-settings",
        json={"settings": {"gemini_tts_api_key": "k-from-admin", "gemini_tts_voice": "Kore"}},
        headers=admin_headers,
    )
    assert resp.status_code == 200, resp.text
    listed = (await client.get("/api/system-settings", headers=admin_headers)).json()["settings"]
    assert listed["gemini_tts_api_key"]["is_secret"] is True
    assert listed["gemini_tts_api_key"]["is_set"] is True
    assert listed["gemini_tts_api_key"]["value"] == ""  # never sent back
    assert listed["gemini_tts_voice"]["group"] == "tts"

    # The key alone doesn't turn read-aloud on: the engine is off by default.
    resp = await client.post(
        "/api/tts/prepare", json={"source": "entry", "id": str(test_entry.id)}, headers=auth_headers
    )
    assert resp.status_code == 503
    resp = await client.patch(
        "/api/system-settings", json={"settings": {"tts_engine": "gemini"}}, headers=admin_headers
    )
    assert resp.status_code == 200, resp.text

    # A regular user's Listen now enqueues with the admin's voice; the key stays out of the task.
    with patch("app.workers.tts_tasks.synthesize_tts.apply_async") as mock_delay:
        resp = await client.post(
            "/api/tts/prepare", json={"source": "entry", "id": str(test_entry.id)}, headers=auth_headers
        )
    assert resp.status_code == 200, resp.text
    call = mock_delay.call_args.kwargs
    assert call["args"][2] == "Kore"
    assert call["kwargs"] == {
        "engine": "gemini",
        "pinned": {"model": "gemini-3.8-flash-lite-tts", "voice": "Kore", "style": ""},
    }
    assert "k-from-admin" not in str(call)

    # Turning the feature off stops synthesis again.
    await client.patch("/api/system-settings", json={"settings": {"tts_engine": "off"}}, headers=admin_headers)
    resp = await client.post(
        "/api/tts/prepare", json={"source": "entry", "id": str(test_entry.id)}, headers=auth_headers
    )
    assert resp.status_code == 503


@pytest.mark.asyncio
async def test_read_aloud_test_endpoint(client, admin_headers, auth_headers, monkeypatch):
    from app.services import gemini_tts

    monkeypatch.setattr(settings, "tts_engine", "gemini")
    monkeypatch.setattr(settings, "gemini_tts_api_key", "")
    resp = await client.post("/api/system-settings/read-aloud/test", headers=admin_headers)
    assert resp.status_code == 400
    assert resp.json()["error"]["code"] == "tts_disabled"

    monkeypatch.setattr(settings, "gemini_tts_api_key", "k-test")
    assert (await client.post("/api/system-settings/read-aloud/test", headers=auth_headers)).status_code == 403

    async def fake(cfg, text):
        return b"ID3fake", 1.0

    monkeypatch.setattr(tts, "synthesize_mp3", fake)
    resp = await client.post("/api/system-settings/read-aloud/test", headers=admin_headers)
    assert resp.status_code == 200
    assert resp.headers["content-type"] == "audio/mpeg"
    assert resp.content == b"ID3fake"

    async def boom(cfg, text):
        raise gemini_tts.GeminiTTSError("Gemini API error 400: API key not valid.")

    monkeypatch.setattr(tts, "synthesize_mp3", boom)
    resp = await client.post("/api/system-settings/read-aloud/test", headers=admin_headers)
    assert resp.status_code == 400
    assert "API key not valid" in resp.json()["error"]["message"]


@pytest.mark.asyncio
async def test_prepare_entry_enqueues_and_returns_pending(client, auth_headers, test_entry, gemini_key):
    with patch("app.workers.tts_tasks.synthesize_tts.apply_async") as mock_delay:
        resp = await client.post(
            "/api/tts/prepare",
            json={"source": "entry", "id": str(test_entry.id)},
            headers=auth_headers,
        )
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "pending"
    assert body["cache_key"] and len(body["cache_key"]) == 64
    mock_delay.assert_called_once()


@pytest.mark.asyncio
async def test_prepare_requires_auth(client, test_entry):
    resp = await client.post("/api/tts/prepare", json={"source": "entry", "id": str(test_entry.id)})
    assert resp.status_code in (401, 403)


@pytest.mark.asyncio
async def test_prepare_unknown_entry_404(client, auth_headers, gemini_key):
    import uuid

    with patch("app.workers.tts_tasks.synthesize_tts.apply_async"):
        resp = await client.post(
            "/api/tts/prepare",
            json={"source": "entry", "id": str(uuid.uuid4())},
            headers=auth_headers,
        )
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_file_missing_returns_404(client, auth_headers):
    key = "0" * 64
    resp = await client.get(f"/api/tts/file/{key}.mp3", headers=auth_headers)
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_file_serves_the_part_made_so_far_then_the_finished_file(
    client, auth_headers, db_session, tmp_path, monkeypatch
):
    monkeypatch.setattr(settings, "tts_media_dir", str(tmp_path))
    key = "c" * 64
    db_session.add(TTSAudio(cache_key=key, source="entry", ref_id="x", voice="v", status="pending", byte_size=4))
    await db_session.commit()
    partial = tts.partial_audio_path(key)
    partial.parent.mkdir(parents=True)
    partial.write_bytes(b"ABCDEFGH")  # the worker has written more than it has recorded

    resp = await client.get(f"/api/tts/file/{key}.mp3", headers=auth_headers)
    assert resp.status_code == 200
    assert resp.content == b"ABCD"
    assert resp.headers["cache-control"] == "no-store"

    partial.replace(tts.audio_path(key))
    resp = await client.get(f"/api/tts/file/{key}.mp3", headers=auth_headers)
    assert resp.content == b"ABCDEFGH"
    assert "max-age" in resp.headers["cache-control"]


@pytest.mark.asyncio
async def test_poll_reports_a_failed_try_instead_of_retrying(client, auth_headers, test_entry, gemini_key, db_session):
    body = {"source": "entry", "id": str(test_entry.id)}
    with patch("app.workers.tts_tasks.synthesize_tts.apply_async"):
        first = (await client.post("/api/tts/prepare", json=body, headers=auth_headers)).json()
    key = first["cache_key"]
    row = await db_session.get(TTSAudio, key)
    row.status, row.error = "error", "Gemini API error 500: boom"
    await db_session.commit()

    with patch("app.workers.tts_tasks.synthesize_tts.apply_async") as mock_delay:
        polled = (
            await client.post("/api/tts/prepare", json=body, params={"poll": "true"}, headers=auth_headers)
        ).json()
        assert polled["status"] == "error"
        mock_delay.assert_not_called()
        # A new Listen does try again.
        again = (await client.post("/api/tts/prepare", json=body, headers=auth_headers)).json()
        assert again["status"] == "pending"
        mock_delay.assert_called_once()


@pytest.mark.asyncio
async def test_quota_error_is_not_retried_for_a_while(client, auth_headers, test_entry, gemini_key, db_session):
    from app.services.gemini_tts import QUOTA_MESSAGE

    body = {"source": "entry", "id": str(test_entry.id)}
    with patch("app.workers.tts_tasks.synthesize_tts.apply_async"):
        key = (await client.post("/api/tts/prepare", json=body, headers=auth_headers)).json()["cache_key"]
    row = await db_session.get(TTSAudio, key)
    row.status, row.error = "error", f"{QUOTA_MESSAGE} Google says: 10 requests per day."
    row.last_accessed_at = datetime.now(UTC) - timedelta(minutes=5)
    await db_session.commit()

    with patch("app.workers.tts_tasks.synthesize_tts.apply_async") as mock_delay:
        resp = (await client.post("/api/tts/prepare", json=body, headers=auth_headers)).json()
        assert resp["status"] == "error" and resp["error"].startswith(QUOTA_MESSAGE)
        mock_delay.assert_not_called()

        row.last_accessed_at = datetime.now(UTC) - tts.QUOTA_RETRY_AFTER - timedelta(minutes=1)
        await db_session.commit()
        resp = (await client.post("/api/tts/prepare", json=body, headers=auth_headers)).json()
        assert resp["status"] == "pending"
        mock_delay.assert_called_once()


@pytest.mark.asyncio
async def test_file_invalid_key_rejected(client, auth_headers):
    resp = await client.get("/api/tts/file/not-a-valid-key.mp3", headers=auth_headers)
    assert resp.status_code == 400


@pytest.mark.asyncio
async def test_prepare_fails_fast_while_engine_stopped_but_serves_ready_audio(
    client, auth_headers, test_entry, gemini_key, db_session, tmp_path, monkeypatch
):
    from app.services import engine_switch

    async def stopped(**_):
        return True

    monkeypatch.setattr(engine_switch, "is_stopped_async", stopped)
    monkeypatch.setattr(settings, "tts_media_dir", str(tmp_path))

    with patch("app.workers.tts_tasks.synthesize_tts.apply_async") as mock_delay:
        resp = await client.post(
            "/api/tts/prepare", json={"source": "entry", "id": str(test_entry.id)}, headers=auth_headers
        )
    assert resp.status_code == 503
    assert resp.json()["error"]["code"] == "tts_engine_stopped"
    mock_delay.assert_not_called()
    assert (await db_session.execute(select(TTSAudio))).scalars().first() is None  # nothing queued

    # Audio made before the stop still plays.
    from app.api.tts import _entry_speech_text

    _, text = await _entry_speech_text(db_session, str(test_entry.id))
    cfg = await tts.require_config(db_session)
    key = tts.compute_cache_key("entry", str(test_entry.id), tts.speech_text(text), cfg.voice_id)
    tts.audio_path(key).parent.mkdir(parents=True, exist_ok=True)
    tts.audio_path(key).write_bytes(b"ID3")
    db_session.add(TTSAudio(cache_key=key, source="entry", ref_id=str(test_entry.id), voice="v", status="ready"))
    await db_session.flush()
    resp = await client.post(
        "/api/tts/prepare", json={"source": "entry", "id": str(test_entry.id)}, headers=auth_headers
    )
    assert resp.status_code == 200
    assert resp.json()["status"] == "ready"


# ── eviction ────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_evict_tts_cache_ttl_and_size(db_session, tmp_path, monkeypatch):
    from app.workers import maintenance

    monkeypatch.setattr(settings, "tts_media_dir", str(tmp_path))
    monkeypatch.setattr(settings, "tts_cache_ttl_days", 30)
    monkeypatch.setattr(settings, "tts_cache_max_bytes", 1000)

    # The eviction impl opens its own worker session; point it at the test session.
    from contextlib import asynccontextmanager

    @asynccontextmanager
    async def _fake_session():
        yield db_session

    monkeypatch.setattr(maintenance, "_get_worker_session", _fake_session)

    def make(key, accessed_days_ago, size):
        path = tts.audio_path(key)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"x" * size)
        return TTSAudio(
            cache_key=key,
            source="entry",
            voice="v1",
            status="ready",
            byte_size=size,
            last_accessed_at=datetime.now(UTC) - timedelta(days=accessed_days_ago),
        )

    stale = make("a" * 64, 40, 500)  # past TTL → deleted
    hot_big = make("b" * 64, 0, 800)  # newest
    warm = make("c" * 64, 5, 800)  # older than hot_big, over cap → deleted by LRU
    db_session.add_all([stale, hot_big, warm])
    await db_session.flush()

    evicted = await maintenance._evict_tts_cache()

    assert evicted == 2
    assert not tts.audio_path("a" * 64).exists()  # TTL
    assert not tts.audio_path("c" * 64).exists()  # LRU (oldest surviving over cap)
    assert tts.audio_path("b" * 64).exists()  # newest kept
    assert await db_session.get(TTSAudio, "a" * 64) is None
    assert await db_session.get(TTSAudio, "b" * 64) is not None


# ── engines ─────────────────────────────────────────────────────────


def _kokoro_cfg(**over):
    from app.services.kokoro_tts import KokoroTTSConfig

    return KokoroTTSConfig(**{"base_url": "http://kokoro:8880", "voice": "af_heart", **over})


def test_kokoro_voice_id_changes_with_voice_and_speed_and_never_matches_gemini():
    ids = {_kokoro_cfg().voice_id, _kokoro_cfg(voice="bm_george").voice_id, _kokoro_cfg(speed=1.2).voice_id}
    assert len(ids) == 3
    assert all(i.startswith("kokoro|") for i in ids)
    assert _cfg().voice_id.startswith("gemini|")
    assert "secret" not in _kokoro_cfg(api_key="secret").voice_id
    assert "secret" not in repr(_kokoro_cfg(api_key="secret"))


@pytest.mark.asyncio
async def test_kokoro_asks_for_raw_pcm_one_chunk_at_a_time(monkeypatch):
    import asyncio
    import json

    import httpx

    from app.services import kokoro_tts

    seen: list[dict] = []
    in_flight = 0
    most = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal in_flight, most
        in_flight += 1
        most = max(most, in_flight)
        seen.append(
            {"url": str(request.url), "auth": request.headers.get("authorization"), **json.loads(request.content)}
        )
        await asyncio.sleep(0)
        in_flight -= 1
        return httpx.Response(200, content=b"\x01\x00" * 10)

    transport = httpx.MockTransport(handler)
    real_client = httpx.AsyncClient
    monkeypatch.setattr(kokoro_tts.httpx, "AsyncClient", lambda **kw: real_client(transport=transport, **kw))

    got: list[bytes] = []

    async def on_audio(pcm: bytes) -> None:
        got.append(pcm)

    text = ("A sentence for the voice to read. " * 80).strip()
    await kokoro_tts.synthesize_progressive(_kokoro_cfg(api_key="k", speed=1.1), text, on_audio)
    assert len(seen) > 1 and len(got) == len(seen)
    assert most == 1  # the service runs one inference at a time
    first = seen[0]
    assert first["url"] == "http://kokoro:8880/v1/audio/speech"
    assert first["auth"] == "Bearer k"
    assert first["response_format"] == "pcm" and first["stream"] is False
    assert first["voice"] == "af_heart" and first["speed"] == 1.1
    assert len(first["input"]) <= kokoro_tts.FIRST_CHUNK_CHARS


@pytest.mark.asyncio
async def test_kokoro_error_is_reported_with_the_reason(monkeypatch):
    import httpx

    from app.services import kokoro_tts

    transport = httpx.MockTransport(lambda r: httpx.Response(400, json={"detail": {"message": "Voice not found"}}))
    real_client = httpx.AsyncClient
    monkeypatch.setattr(kokoro_tts.httpx, "AsyncClient", lambda **kw: real_client(transport=transport, **kw))
    with pytest.raises(kokoro_tts.KokoroTTSError, match="Voice not found"):
        await kokoro_tts.synthesize_progressive(_kokoro_cfg(voice="nope"), "Hello.", lambda pcm: None)


def test_kokoro_speed_is_clamped():
    from app.services.kokoro_tts import clamp_speed

    assert clamp_speed(5) == 2.0
    assert clamp_speed(0.1) == 0.5
    assert clamp_speed("bad") == 1.0


@pytest.mark.asyncio
async def test_engine_setting_picks_the_config(db_session, monkeypatch):
    from app.services.gemini_tts import GeminiTTSConfig
    from app.services.kokoro_tts import KokoroTTSConfig

    monkeypatch.setattr(settings, "gemini_tts_api_key", "k-test")
    monkeypatch.setattr(settings, "tts_engine", "off")
    assert await tts.load_config(db_session) is None
    monkeypatch.setattr(settings, "tts_engine", "gemini")
    assert isinstance(await tts.load_config(db_session), GeminiTTSConfig)
    monkeypatch.setattr(settings, "tts_engine", "kokoro")
    assert isinstance(await tts.load_config(db_session), KokoroTTSConfig)
    monkeypatch.setattr(settings, "tts_engine", "something-else")
    assert await tts.selected_engine(db_session) == "off"


@pytest.mark.asyncio
async def test_engine_setting_only_takes_its_options(client, admin_headers, db_session):
    from app.models.system_setting import SystemSettings

    db_session.add(SystemSettings(id=1, settings={}, secrets={}))
    await db_session.flush()
    resp = await client.patch("/api/system-settings", json={"settings": {"tts_engine": "piper"}}, headers=admin_headers)
    assert resp.status_code == 400
    assert resp.json()["error"]["code"] == "invalid_setting"
    resp = await client.patch(
        "/api/system-settings", json={"settings": {"tts_engine": "kokoro"}}, headers=admin_headers
    )
    assert resp.status_code == 200


@pytest.mark.asyncio
async def test_kokoro_prepare_enqueues_with_kokoro_limits(client, auth_headers, test_entry, monkeypatch):
    monkeypatch.setattr(settings, "tts_engine", "kokoro")
    with patch("app.workers.tts_tasks.synthesize_tts.apply_async") as mock_enqueue:
        resp = await client.post(
            "/api/tts/prepare", json={"source": "entry", "id": str(test_entry.id)}, headers=auth_headers
        )
    assert resp.status_code == 200, resp.text
    call = mock_enqueue.call_args.kwargs
    assert call["kwargs"] == {"engine": "kokoro", "pinned": {"voice": "af_heart", "speed": 1.0}}
    assert (call["soft_time_limit"], call["time_limit"]) == tts.TIME_LIMITS["kokoro"]


@pytest.mark.asyncio
async def test_status_endpoint(client, auth_headers, monkeypatch):
    monkeypatch.setattr(settings, "tts_engine", "off")
    assert (await client.get("/api/tts/status", headers=auth_headers)).json() == {"engine": "off", "available": False}
    monkeypatch.setattr(settings, "tts_engine", "gemini")
    monkeypatch.setattr(settings, "gemini_tts_api_key", "")
    assert (await client.get("/api/tts/status", headers=auth_headers)).json() == {
        "engine": "gemini",
        "available": False,
    }
    monkeypatch.setattr(settings, "tts_engine", "kokoro")
    assert (await client.get("/api/tts/status", headers=auth_headers)).json() == {
        "engine": "kokoro",
        "available": True,
    }
    assert (await client.get("/api/tts/status")).status_code in (401, 403)


@pytest.mark.asyncio
async def test_play_sample_can_try_an_engine_that_is_not_selected(client, admin_headers, monkeypatch):
    from app.services.kokoro_tts import KokoroTTSConfig

    monkeypatch.setattr(settings, "tts_engine", "off")
    used = []

    async def fake(cfg, text):
        used.append(cfg)
        return b"ID3fake", 1.0

    monkeypatch.setattr(tts, "synthesize_mp3", fake)
    resp = await client.post("/api/system-settings/read-aloud/test", params={"engine": "kokoro"}, headers=admin_headers)
    assert resp.status_code == 200
    assert isinstance(used[0], KokoroTTSConfig) and used[0].max_attempts == 1
    bad = await client.post("/api/system-settings/read-aloud/test", params={"engine": "piper"}, headers=admin_headers)
    assert bad.status_code in (400, 422)  # request validation


@pytest.mark.asyncio
async def test_kokoro_status_reports_an_unreachable_service(client, admin_headers, auth_headers, monkeypatch):
    import httpx

    from app.services import kokoro_tts

    async def down(cfg):
        raise httpx.ConnectError("Name or service not known")

    monkeypatch.setattr(kokoro_tts, "list_voices", down)
    resp = await client.get("/api/system-settings/read-aloud/kokoro", headers=admin_headers)
    assert resp.status_code == 200
    assert resp.json()["reachable"] is False and "not known" in resp.json()["error"]

    async def up(cfg):
        return ["af_heart", "bm_george"]

    monkeypatch.setattr(kokoro_tts, "list_voices", up)
    resp = await client.get("/api/system-settings/read-aloud/kokoro", headers=admin_headers)
    assert resp.json()["reachable"] is True and resp.json()["voices"] == ["af_heart", "bm_george"]
    assert (await client.get("/api/system-settings/read-aloud/kokoro", headers=auth_headers)).status_code == 403


@pytest.mark.asyncio
async def test_queued_job_does_not_run_after_the_engine_changes(monkeypatch, tmp_path):
    from contextlib import asynccontextmanager

    from app.workers import tts_tasks

    monkeypatch.setattr(settings, "tts_media_dir", str(tmp_path))
    monkeypatch.setattr(settings, "gemini_tts_api_key", "k-test")

    @asynccontextmanager
    async def no_db():
        yield None

    async def get_setting(key, db=None):
        return getattr(settings, key, None)

    monkeypatch.setattr(tts_tasks, "worker_session", no_db)
    monkeypatch.setattr(tts, "get_setting", get_setting)

    async def no_progress(*a):
        return None

    monkeypatch.setattr(tts_tasks, "_mark_progress", no_progress)

    monkeypatch.setattr(settings, "tts_engine", "kokoro")
    with pytest.raises(RuntimeError, match="engine changed"):
        await tts_tasks._synthesize("d" * 64, "Hello.", "gemini", {"voice": "Kore"})
    monkeypatch.setattr(settings, "tts_engine", "off")
    with pytest.raises(RuntimeError, match="not set up"):
        await tts_tasks._synthesize("d" * 64, "Hello.", "gemini", {"voice": "Kore"})


def test_a_job_queued_before_engines_still_runs_as_gemini(monkeypatch):
    from app.workers import tts_tasks

    calls = []

    async def fake(cache_key, text, engine, pinned):
        calls.append((engine, pinned))

    monkeypatch.setattr(tts_tasks, "_synthesize", fake)
    tts_tasks.synthesize_tts.apply(args=["e" * 64, "Hi.", "Kore", "gemini-3.8-flash-tts", "calm"])
    assert calls == [("gemini", {"voice": "Kore", "model": "gemini-3.8-flash-tts", "style": "calm"})]
