"""CLI provider calls, run on the AI worker for the processes that can't run them.

The CLI providers (claude_code, agy) keep their programs and sign-ins in
volumes only celery-worker-ai mounts. Anywhere else the provider factory
returns a RemoteCliProvider (app/ai/providers/remote_cli.py), which sends its
calls here:

- ``run_cli_complete``: one answer, returned as the task's result.
- ``run_cli_stream``: a streamed run (the copilot). Each event goes onto a
  Redis list the caller reads; the run stops early when the caller sets the
  stop key.
- ``check_cli_provider``: the provider Test button.

All three use the ``ai_interactive`` queue. The AI worker reads it alongside
``ai``, so these take turns with the article backlog instead of waiting behind
all of it. The worker runs one call at a time, so a call already running
finishes first.
"""

from __future__ import annotations

import json
import logging
import uuid

import redis.asyncio as aioredis

from app.ai.providers.remote_cli import END, ERROR, STOP_KEY, STREAM_KEY
from app.config import settings
from app.workers.celery_app import celery_app
from app.workers.db import run_async

logger = logging.getLogger(__name__)

# How long an unread stream's events stay in Redis.
_STREAM_TTL_SECONDS = 300


def _provider(provider_type: str, config: dict | None):
    """The real CLI provider. Refuses a CLI that AI_CLI_PROVIDERS doesn't list."""
    from app.ai import cli_registry
    from app.ai.cli_providers import require_enabled

    require_enabled(provider_type)
    return cli_registry.CLIS[provider_type].provider_class()(config=config or {})


def _ids(call: dict, *keys: str) -> dict:
    """The call with its id fields turned back into UUIDs (they travel as strings)."""
    out = dict(call)
    for key in keys:
        if out.get(key):
            out[key] = uuid.UUID(out[key])
    return out


@celery_app.task(name="app.workers.cli_tasks.run_cli_complete", soft_time_limit=900, time_limit=960)
def run_cli_complete(provider_type: str, config: dict, call: dict) -> dict:
    """One ``complete()``. Returns ``{"response": ...}`` or ``{"error", "kind"}`` and never raises,
    so the caller gets the provider's own error message."""
    from app.ai.providers.claude_code_provider import QuotaExhaustedError

    async def _run() -> dict:
        provider = _provider(provider_type, config)
        response = await provider.complete(**_ids(call, "agent_user_id"))
        return {"response": response.model_dump()}

    try:
        return run_async(_run())
    except QuotaExhaustedError as e:
        return {"error": str(e), "kind": "quota", "reset_at": e.reset_at.isoformat() if e.reset_at else None}
    except TimeoutError as e:
        return {"error": str(e), "kind": "timeout"}
    except Exception as e:
        logger.warning("%s call on the AI worker failed: %s", provider_type, e)
        return {"error": str(e), "kind": "error"}


@celery_app.task(name="app.workers.cli_tasks.run_cli_stream", soft_time_limit=300, time_limit=360)
def run_cli_stream(run_id: str, provider_type: str, config: dict, call: dict) -> int:
    """One ``stream_agent()`` run. Pushes every event onto the run's Redis list, then the end
    marker (after an error message when the run failed). Returns how many events it passed on."""

    async def _run() -> int:
        key = STREAM_KEY.format(run_id=run_id)
        r = aioredis.from_url(settings.redis_url, decode_responses=True)
        sent = 0

        async def push(ev: dict) -> None:
            await r.rpush(key, json.dumps(ev))
            await r.expire(key, _STREAM_TTL_SECONDS)

        try:
            try:
                provider = _provider(provider_type, config)
                stream = provider.stream_agent(**_ids(call, "agent_user_id", "agent_conversation_id", "agent_turn_id"))
                try:
                    async for ev in stream:
                        if await r.exists(STOP_KEY.format(run_id=run_id)):
                            logger.info("CLI run %s: stopped by the user", run_id[:8])
                            break
                        await push(ev)
                        sent += 1
                finally:
                    # Closing the stream runs the provider's cleanup, which kills the CLI.
                    await stream.aclose()
            except Exception as e:
                logger.warning("CLI run %s failed: %s", run_id[:8], e)
                await push({"kind": ERROR, "message": str(e)})
            finally:
                await push({"kind": END})
        finally:
            await r.aclose()
        return sent

    return run_async(_run())


@celery_app.task(name="app.workers.cli_tasks.check_cli_provider", soft_time_limit=200, time_limit=240)
def check_cli_provider(provider_type: str, config: dict | None = None) -> dict:
    """The provider Test: a short call, then the model list. Returns ``{"healthy", "message", "models"}``
    and never raises."""
    from app.ai.capabilities import CLI_PROVIDER_LABELS

    async def _check() -> dict:
        provider = _provider(provider_type, config)
        problem = provider.not_ready()
        if problem:
            return {"healthy": False, "message": problem, "models": []}
        if not await provider.check_health():
            label = CLI_PROVIDER_LABELS.get(provider_type, provider_type)
            return {"healthy": False, "message": f"{label} did not answer. Check that it is signed in.", "models": []}
        return {"healthy": True, "message": "Connected", "models": await provider.list_models()}

    try:
        return run_async(_check())
    except Exception as e:
        logger.warning("%s check failed: %s", provider_type, e)
        return {"healthy": False, "message": str(e)[:500], "models": []}
