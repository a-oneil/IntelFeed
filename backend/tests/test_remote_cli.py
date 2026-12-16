"""CLI calls made outside the AI worker (app.ai.providers.remote_cli) and the worker side
that runs them (app.workers.cli_tasks).

The Celery hand-off is faked; the Redis event list is real.
"""

import asyncio
import json
import uuid

import pytest
import redis.asyncio as aioredis

from app.ai.providers import remote_cli
from app.ai.providers.agy_provider import AgyProvider
from app.ai.providers.claude_code_provider import QuotaExhaustedError
from app.ai.providers.remote_cli import RemoteCliProvider
from app.config import settings
from app.workers import cli_tasks
from app.workers.celery_app import celery_app

ANSWER = {"content": "PONG", "raw_response": {}, "tokens_input": 3, "tokens_output": 1, "model": "m", "latency_ms": 9}


class _Pending:
    def __init__(self, outcome=None, exc=None):
        self.outcome, self.exc = outcome, exc
        self.get_kwargs: dict = {}

    def get(self, **kwargs):
        self.get_kwargs = kwargs
        if self.exc:
            raise self.exc
        return self.outcome


def _fake_send(monkeypatch, pending=None) -> dict:
    sent: dict = {}

    def send_task(name, kwargs=None, queue=None):
        sent.update(name=name, kwargs=kwargs, queue=queue)
        return pending

    monkeypatch.setattr(celery_app, "send_task", send_task)
    return sent


# ------------------------------------------------------------- complete()


def test_complete_runs_on_the_ai_worker_and_returns_its_answer(monkeypatch):
    pending = _Pending({"response": ANSWER})
    sent = _fake_send(monkeypatch, pending)
    user = uuid.uuid4()

    response = asyncio.run(
        RemoteCliProvider("agy", config={"timeout_seconds": 60}).complete(
            prompt="hi", system="s", model="gemini", agent_user_id=user
        )
    )

    assert response.content == "PONG" and response.tokens_input == 3
    assert sent["name"] == "app.workers.cli_tasks.run_cli_complete"
    assert sent["queue"] == "ai_interactive"
    assert sent["kwargs"]["provider_type"] == "agy"
    assert sent["kwargs"]["call"]["model"] == "gemini"
    assert sent["kwargs"]["call"]["agent_user_id"] == str(user)
    # The wait covers the call, its retry and a turn on the worker; it is allowed inside a Celery task.
    assert pending.get_kwargs == {"timeout": 60 * 2 + 120, "disable_sync_subtasks": False}


@pytest.mark.parametrize(
    ("outcome", "error"),
    [
        ({"error": "agy is not signed in", "kind": "error"}, RuntimeError),
        ({"error": "slow", "kind": "timeout"}, TimeoutError),
        ({"error": "limit", "kind": "quota", "reset_at": "2026-12-16T10:00:00+00:00"}, QuotaExhaustedError),
    ],
)
def test_complete_raises_the_workers_error(monkeypatch, outcome, error):
    _fake_send(monkeypatch, _Pending(outcome))
    with pytest.raises(error, match=outcome["error"]):
        asyncio.run(RemoteCliProvider("claude_code").complete(prompt="hi"))


def test_complete_says_when_the_worker_never_answers(monkeypatch):
    from celery.exceptions import TimeoutError as CeleryTimeoutError

    _fake_send(monkeypatch, _Pending(exc=CeleryTimeoutError()))
    with pytest.raises(TimeoutError, match="AI worker did not answer"):
        asyncio.run(RemoteCliProvider("agy").complete(prompt="hi", timeout_seconds=5))


def test_worker_complete_returns_the_providers_error_instead_of_raising(monkeypatch):
    async def fail(self, **kwargs):
        raise RuntimeError("agy is not signed in")

    monkeypatch.setattr(settings, "ai_cli_providers", "agy")
    monkeypatch.setattr(AgyProvider, "complete", fail)
    out = cli_tasks.run_cli_complete.run("agy", {}, {"prompt": "hi", "agent_user_id": None})
    assert out == {"error": "agy is not signed in", "kind": "error"}

    monkeypatch.setattr(settings, "ai_cli_providers", "")
    out = cli_tasks.run_cli_complete.run("agy", {}, {"prompt": "hi"})
    assert out["kind"] == "error" and "AI_CLI_PROVIDERS" in out["error"]


# ---------------------------------------------------------- stream_agent()


async def _push(run_id: str, *events: dict) -> None:
    r = aioredis.from_url(settings.redis_url, decode_responses=True)
    try:
        await r.rpush(remote_cli.STREAM_KEY.format(run_id=run_id), *[json.dumps(e) for e in events])
    finally:
        await r.aclose()


async def _cleanup(run_id: str) -> str | None:
    """Delete the run's keys; returns the stop flag as it was."""
    r = aioredis.from_url(settings.redis_url, decode_responses=True)
    try:
        stop = await r.get(remote_cli.STOP_KEY.format(run_id=run_id))
        await r.delete(remote_cli.STREAM_KEY.format(run_id=run_id), remote_cli.STOP_KEY.format(run_id=run_id))
        return stop
    finally:
        await r.aclose()


async def test_stream_passes_on_the_workers_events_and_the_turn_ids(monkeypatch):
    sent = _fake_send(monkeypatch)
    user, conv, turn = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    stream = RemoteCliProvider("claude_code").stream_agent(
        prompt="hi", agent_user_id=user, agent_conversation_id=conv, agent_turn_id=turn
    )
    first = asyncio.ensure_future(stream.__anext__())
    await asyncio.sleep(0.1)  # the task is sent before the first read
    run_id = sent["kwargs"]["run_id"]
    await _push(run_id, {"kind": "text", "text": "hello"}, {"kind": "done"}, {"kind": remote_cli.END})

    events = [await first] + [ev async for ev in stream]

    assert events == [{"kind": "text", "text": "hello"}, {"kind": "done"}]
    assert sent["name"] == "app.workers.cli_tasks.run_cli_stream"
    assert sent["queue"] == "ai_interactive"
    call = sent["kwargs"]["call"]
    assert (call["agent_user_id"], call["agent_conversation_id"], call["agent_turn_id"]) == (
        str(user),
        str(conv),
        str(turn),
    )
    # A run that finished is not told to stop.
    assert await _cleanup(run_id) is None


async def test_stream_raises_the_workers_error(monkeypatch):
    sent = _fake_send(monkeypatch)
    stream = RemoteCliProvider("agy").stream_agent(prompt="hi")
    first = asyncio.ensure_future(stream.__anext__())
    await asyncio.sleep(0.1)
    run_id = sent["kwargs"]["run_id"]
    await _push(run_id, {"kind": remote_cli.ERROR, "message": "agy is not signed in"}, {"kind": remote_cli.END})

    with pytest.raises(RuntimeError, match="agy is not signed in"):
        await first
    await _cleanup(run_id)


async def test_closing_a_stream_early_tells_the_worker_to_stop(monkeypatch):
    sent = _fake_send(monkeypatch)
    stream = RemoteCliProvider("agy").stream_agent(prompt="hi")
    first = asyncio.ensure_future(stream.__anext__())
    await asyncio.sleep(0.1)
    run_id = sent["kwargs"]["run_id"]
    await _push(run_id, {"kind": "text", "text": "partial"})

    assert await first == {"kind": "text", "text": "partial"}
    await stream.aclose()  # the user pressed Stop

    assert await _cleanup(run_id) == "1"


class _FakeCli:
    """Stands in for the real CLI provider on the worker."""

    def __init__(self, events, error=None):
        self.events, self.error = events, error
        self.kwargs: dict = {}

    async def stream_agent(self, **kwargs):
        self.kwargs = kwargs
        for ev in self.events:
            yield ev
        if self.error:
            raise RuntimeError(self.error)


async def _read_all(run_id: str) -> list[dict]:
    r = aioredis.from_url(settings.redis_url, decode_responses=True)
    try:
        key = remote_cli.STREAM_KEY.format(run_id=run_id)
        items = await r.lrange(key, 0, -1)
        await r.delete(key)
        return [json.loads(i) for i in items]
    finally:
        await r.aclose()


def test_worker_stream_pushes_each_event_then_the_end(monkeypatch):
    fake = _FakeCli([{"kind": "text", "text": "a"}, {"kind": "done"}])
    monkeypatch.setattr(cli_tasks, "_provider", lambda provider_type, config: fake)
    run_id, user = uuid.uuid4().hex, uuid.uuid4()

    sent = cli_tasks.run_cli_stream.run(run_id, "agy", {}, {"prompt": "hi", "agent_user_id": str(user)})

    assert sent == 2
    assert fake.kwargs["agent_user_id"] == user  # ids arrive as UUIDs again
    assert asyncio.run(_read_all(run_id)) == [{"kind": "text", "text": "a"}, {"kind": "done"}, {"kind": "__end__"}]


def test_worker_stream_reports_a_failure_before_the_end(monkeypatch):
    fake = _FakeCli([{"kind": "text", "text": "a"}], error="quota reached")
    monkeypatch.setattr(cli_tasks, "_provider", lambda provider_type, config: fake)
    run_id = uuid.uuid4().hex

    cli_tasks.run_cli_stream.run(run_id, "agy", {}, {"prompt": "hi"})

    assert asyncio.run(_read_all(run_id))[-2:] == [
        {"kind": "__error__", "message": "quota reached"},
        {"kind": "__end__"},
    ]


def test_worker_stream_stops_when_asked(monkeypatch):
    fake = _FakeCli([{"kind": "text", "text": "a"}, {"kind": "text", "text": "b"}])
    monkeypatch.setattr(cli_tasks, "_provider", lambda provider_type, config: fake)
    run_id = uuid.uuid4().hex

    async def ask_to_stop():
        r = aioredis.from_url(settings.redis_url, decode_responses=True)
        try:
            await r.set(remote_cli.STOP_KEY.format(run_id=run_id), "1", ex=60)
        finally:
            await r.aclose()

    asyncio.run(ask_to_stop())
    sent = cli_tasks.run_cli_stream.run(run_id, "agy", {}, {"prompt": "hi"})

    assert sent == 0
    assert asyncio.run(_read_all(run_id)) == [{"kind": "__end__"}]
    asyncio.run(_cleanup(run_id))
