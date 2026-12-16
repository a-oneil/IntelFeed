"""A CLI provider as seen from outside the AI worker.

The CLI providers (claude_code, agy) can only run where their program and
sign-in are: celery-worker-ai, which sets INTELFEED_CLI_HOST=1. Everywhere else
(the api, the default worker) the provider factory returns this class instead.
It has the same two calls as every provider and runs both on that worker
(app.workers.cli_tasks, queue ``ai_interactive``):

- ``complete()`` sends the call and waits for the answer.
- ``stream_agent()`` starts the run and reads its events from a Redis list as
  the worker pushes them. Closing the stream early (the user pressed Stop or
  left) tells the worker to stop the CLI.
"""

from __future__ import annotations

import asyncio
import json
import os
import uuid
from collections.abc import AsyncGenerator
from datetime import datetime
from typing import ClassVar

import anyio
from celery.exceptions import TimeoutError as CeleryTimeoutError

from app.ai.providers.base import AIProvider, AIResponse
from app.ai.providers.cli_base import QuotaExhaustedError

CLI_HOST_ENV = "INTELFEED_CLI_HOST"
QUEUE = "ai_interactive"
# Redis keys a streamed run uses: the worker pushes events onto the first and
# checks the second between events.
STREAM_KEY = "cli:stream:{run_id}"
STOP_KEY = "cli:stop:{run_id}"
# The worker's last event on every streamed run; never passed on.
END = "__end__"
ERROR = "__error__"
# Time to get a turn on the AI worker, on top of the call itself.
_QUEUE_MARGIN = 120.0


def is_cli_host() -> bool:
    """True in the process that holds the CLI sign-ins (celery-worker-ai)."""
    return os.environ.get(CLI_HOST_ENV) == "1"


class RemoteCliProvider(AIProvider):
    supports_tools: ClassVar[bool] = True
    runs_cli: ClassVar[bool] = True

    def __init__(self, provider_type: str, base_url: str | None = None, config: dict | None = None):
        super().__init__(base_url=base_url, api_key=None, config=config)
        self.provider_type = provider_type

    def _wait(self, timeout_seconds: float | None, attempts: int = 1) -> float:
        per_call = float(timeout_seconds or self.config.get("timeout_seconds") or 180)
        return per_call * attempts + _QUEUE_MARGIN

    async def complete(
        self,
        prompt: str,
        system: str | None = None,
        temperature: float = 0.0,
        max_tokens: int = 4096,
        response_format: dict | None = None,
        model: str | None = None,
        timeout_seconds: float | None = None,
        heartbeat_label: str | None = None,
        agent_user_id: uuid.UUID | None = None,
    ) -> AIResponse:
        from app.workers.celery_app import celery_app

        call = {
            "prompt": prompt,
            "system": system,
            "temperature": temperature,
            "max_tokens": max_tokens,
            "response_format": response_format,
            "timeout_seconds": timeout_seconds,
            "heartbeat_label": heartbeat_label,
            "agent_user_id": str(agent_user_id) if agent_user_id else None,
        }
        if model:
            call["model"] = model
        # The CLI retries a timed-out call itself (cli_retries) unless the caller set a timeout.
        attempts = 1 if timeout_seconds is not None else int(self.config.get("cli_retries", 1)) + 1
        wait = self._wait(timeout_seconds, attempts)

        pending = celery_app.send_task(
            "app.workers.cli_tasks.run_cli_complete",
            kwargs={"provider_type": self.provider_type, "config": self.config, "call": call},
            queue=QUEUE,
        )
        try:
            # disable_sync_subtasks=False: inside a Celery task (an automation
            # rule's AI action on the default worker) Celery refuses to wait on
            # another task unless told the wait is intended.
            outcome = await asyncio.to_thread(pending.get, timeout=wait, disable_sync_subtasks=False)
        except CeleryTimeoutError as e:
            raise TimeoutError(
                f"The AI worker did not answer within {wait:.0f}s. It runs one call at a time, so it may be busy."
            ) from e
        if "response" in outcome:
            return AIResponse(**outcome["response"])
        if outcome.get("kind") == "quota":
            reset = outcome.get("reset_at")
            raise QuotaExhaustedError(outcome["error"], reset_at=datetime.fromisoformat(reset) if reset else None)
        if outcome.get("kind") == "timeout":
            raise TimeoutError(outcome["error"])
        raise RuntimeError(outcome.get("error") or "The CLI call failed on the AI worker")

    async def stream_agent(
        self,
        prompt: str,
        system: str | None = None,
        model: str | None = None,
        timeout_seconds: float | None = None,
        heartbeat_label: str | None = None,
        agent_user_id: uuid.UUID | None = None,
        agent_conversation_id: uuid.UUID | None = None,
        agent_turn_id: uuid.UUID | None = None,
    ) -> AsyncGenerator[dict, None]:
        """The CLI's events (``text``, ``tool_call``, ``tool_result``, ``done``) as the worker runs it.

        Raises the worker's error, or TimeoutError when the worker sends
        nothing for longer than a call may take. Unlike the CLI providers it
        takes no ``allowed_tools`` or ``env``: the worker's provider sets both
        from its own config.
        """
        import redis.asyncio as aioredis

        from app.config import settings
        from app.workers.celery_app import celery_app

        run_id = uuid.uuid4().hex
        celery_app.send_task(
            "app.workers.cli_tasks.run_cli_stream",
            kwargs={
                "run_id": run_id,
                "provider_type": self.provider_type,
                "config": self.config,
                "call": {
                    "prompt": prompt,
                    "system": system,
                    "model": model,
                    "timeout_seconds": timeout_seconds,
                    "heartbeat_label": heartbeat_label,
                    "agent_user_id": str(agent_user_id) if agent_user_id else None,
                    "agent_conversation_id": str(agent_conversation_id) if agent_conversation_id else None,
                    "agent_turn_id": str(agent_turn_id) if agent_turn_id else None,
                },
            },
            queue=QUEUE,
        )
        wait = self._wait(timeout_seconds)
        # Its own client, not the shared pool: BLPOP holds the connection for up
        # to ``wait``, past the shared clients' 5 s socket timeout.
        r = aioredis.from_url(settings.redis_url, decode_responses=True, socket_timeout=wait + 30)
        finished = False
        try:
            while True:
                item = await r.blpop([STREAM_KEY.format(run_id=run_id)], timeout=int(wait))
                if item is None:
                    raise TimeoutError("The AI worker sent nothing. It may be down or busy with another call.")
                try:
                    ev = json.loads(item[1])
                except json.JSONDecodeError:
                    continue
                if ev.get("kind") == END:
                    finished = True
                    return
                if ev.get("kind") == ERROR:
                    finished = True
                    raise RuntimeError(ev.get("message") or "The CLI run failed on the AI worker")
                yield ev
        finally:
            # Shielded: when the user leaves, this runs inside a cancelled request.
            with anyio.CancelScope(shield=True):
                if not finished:
                    try:
                        await r.set(STOP_KEY.format(run_id=run_id), "1", ex=600)
                    except Exception:
                        pass
                await r.aclose()

    async def check_health(self) -> bool:
        """Not used: a provider Test runs the real provider on the worker (cli_tasks.check_cli_provider)."""
        raise NotImplementedError

    async def list_models(self) -> list[str]:
        """Not used: see check_health."""
        raise NotImplementedError
