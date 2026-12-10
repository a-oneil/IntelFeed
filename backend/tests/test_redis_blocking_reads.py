"""BLPOP waits that outlast redis-py's default socket timeout.

redis-py 8 gives every client a 5 s socket timeout, and a BLPOP that waits
longer than that raises TimeoutError instead of returning when its data
arrives. Two waits are longer on purpose: the api reading the copilot worker's
event stream, and the AI worker waiting for a pasted Claude re-auth code.

Real Redis.
"""

import asyncio
import json
import uuid

import redis.asyncio as aioredis

from app.api.copilot import _WORKER_STREAM_PREFIX, _iter_worker_events
from app.config import settings
from app.workers import copilot_auth_tasks


async def test_copilot_stream_survives_a_quiet_spell_longer_than_5s():
    run_id = uuid.uuid4().hex
    key = f"{_WORKER_STREAM_PREFIX}{run_id}"
    worker = aioredis.from_url(settings.redis_url, decode_responses=True)

    async def worker_goes_quiet_then_answers():
        await asyncio.sleep(6)
        await worker.rpush(key, json.dumps({"kind": "text", "text": "late"}), json.dumps({"kind": "__end__"}))

    pushing = asyncio.create_task(worker_goes_quiet_then_answers())
    try:
        events = [ev async for ev in _iter_worker_events(run_id, blpop_timeout=20)]
    finally:
        await pushing
        await worker.delete(key)
        await worker.aclose()

    assert events == [{"kind": "text", "text": "late"}]


def test_reauth_client_outwaits_the_code_wait():
    r = copilot_auth_tasks._redis()
    try:
        socket_timeout = r.connection_pool.connection_kwargs["socket_timeout"]
    finally:
        r.close()

    assert socket_timeout > copilot_auth_tasks._CODE_WAIT
