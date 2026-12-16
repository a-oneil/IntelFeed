"""BLPOP waits that outlast redis-py's default socket timeout.

redis-py 8 gives every client a 5 s socket timeout, and a BLPOP that waits
longer than that raises TimeoutError instead of returning when its data
arrives. Two waits are longer on purpose: the api reading a CLI run's events
from the AI worker, and the AI worker waiting for a pasted sign-in code.

Real Redis.
"""

import asyncio
import json

import redis.asyncio as aioredis

from app.ai.providers import remote_cli
from app.config import settings
from app.workers import cli_signin_tasks


async def test_a_cli_stream_survives_a_quiet_spell_longer_than_5s(monkeypatch):
    from app.workers.celery_app import celery_app

    sent = {}
    monkeypatch.setattr(celery_app, "send_task", lambda name, kwargs=None, queue=None: sent.update(kwargs))
    worker = aioredis.from_url(settings.redis_url, decode_responses=True)
    provider = remote_cli.RemoteCliProvider("agy", config={"timeout_seconds": 20})

    async def worker_goes_quiet_then_answers():
        await asyncio.sleep(6)
        key = remote_cli.STREAM_KEY.format(run_id=sent["run_id"])
        await worker.rpush(key, json.dumps({"kind": "text", "text": "late"}), json.dumps({"kind": remote_cli.END}))

    pushing = asyncio.create_task(worker_goes_quiet_then_answers())
    try:
        events = [ev async for ev in provider.stream_agent(prompt="hi")]
    finally:
        await pushing
        await worker.delete(remote_cli.STREAM_KEY.format(run_id=sent["run_id"]))
        await worker.aclose()

    assert events == [{"kind": "text", "text": "late"}]


def test_sign_in_client_outwaits_the_code_wait():
    r = cli_signin_tasks._redis()
    try:
        socket_timeout = r.connection_pool.connection_kwargs["socket_timeout"]
    finally:
        r.close()

    assert socket_timeout > cli_signin_tasks._CODE_WAIT
