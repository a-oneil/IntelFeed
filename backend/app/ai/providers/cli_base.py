"""What every CLI provider supplies, beyond the calls every provider has.

A CLI provider runs an agent program on the AI worker (see
app/ai/cli_registry.py for the list). Like every provider it answers
``complete()`` and ``stream_agent()``; ``stream_agent`` takes the turn's ids
(``agent_user_id``, ``agent_conversation_id``, ``agent_turn_id``) so the
program's IntelFeed tools act for that user. On top of that it says how to
sign in, which app/workers/cli_signin_tasks.py runs the same way for every CLI:

1. Start ``sign_in_command()`` in a terminal.
2. Find the sign-in link in its output with ``sign_in_url``.
3. Type in the code the user pasted.
4. Wait until ``signed_in_since()`` reports a sign-in.
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import ClassVar

from app.ai.providers.base import AIProvider

logger = logging.getLogger(__name__)


async def heartbeat(name: str, label: str, started: float, interval: float) -> None:
    """Log every ``interval`` seconds while a CLI call is still running, until cancelled."""
    try:
        while True:
            await asyncio.sleep(interval)
            logger.warning("%s: still waiting on %s — %.0fs elapsed", name, label, time.monotonic() - started)
    except asyncio.CancelledError:
        return


class QuotaExhaustedError(RuntimeError):
    """CLI hit the Max-plan usage window (or equivalent rate limit).

    Carries an optional `reset_at` parsed from the CLI's stderr — when
    present, the engine uses it for a precise pause window. When absent,
    the engine falls back to a fixed backoff (1 hour by default).
    """

    def __init__(self, message: str, reset_at: datetime | None = None):
        super().__init__(message)
        self.reset_at = reset_at


# Sentinel substrings that indicate a Max-plan / API rate-limit hit. These are
# matched against lowercased CLI stderr. The list is conservative — false
# positives would needlessly pause the provider, so each entry must be a phrase
# that only appears in true quota errors. Add new sentinels here when new
# wording is observed in the wild (grep ai_results.raw_response for clues).
QUOTA_SENTINELS = (
    "rate limit",
    "rate-limit",
    "rate_limit",
    "usage limit",
    "5-hour limit",
    "5 hour limit",
    "max plan limit",
    "quota exceeded",
    "too many requests",
    "429",
)


def parse_reset_hint(stderr: str) -> datetime | None:
    """Best-effort parse of a 'resets at HH:MM UTC' / 'try again in N min' hint.

    Returns None if no parse is possible — caller defaults to a fixed backoff.
    Conservative: when in doubt, return None rather than guess a wrong time.
    """
    if not stderr:
        return None
    now = datetime.now(UTC)
    # "try again in 47 minutes" / "retry in 12m"
    m = re.search(r"(?:try again|retry|reset|available)[^\d]{0,20}(\d{1,3})\s*(minute|min|m\b)", stderr, re.I)
    if m:
        return now + timedelta(minutes=int(m.group(1)))
    m = re.search(r"(?:try again|retry|reset|available)[^\d]{0,20}(\d{1,3})\s*(hour|hr|h\b)", stderr, re.I)
    if m:
        return now + timedelta(hours=int(m.group(1)))
    # Absolute "resets at 14:30 UTC" / "available at 14:30"
    m = re.search(r"(?:reset|available)\w*\s+at\s+(\d{1,2}):(\d{2})\s*(?:utc|z)?", stderr, re.I)
    if m:
        hh, mm = int(m.group(1)), int(m.group(2))
        candidate = now.replace(hour=hh, minute=mm, second=0, microsecond=0)
        if candidate <= now:
            candidate += timedelta(days=1)
        return candidate
    return None


class CliProvider(AIProvider):
    supports_tools: ClassVar[bool] = True
    runs_cli: ClassVar[bool] = True
    provider_type: ClassVar[str]

    # Matches the sign-in link the login command prints.
    sign_in_url: ClassVar[re.Pattern[str]]

    @classmethod
    def sign_in_command(cls) -> tuple[list[str], dict[str, str]]:
        """The login command and its environment. Blocking: it may install the program first."""
        raise NotImplementedError

    @classmethod
    def sign_in_status(cls) -> dict:
        """Whether the CLI is signed in, without signing in. Never raises.

        Keys: ``logged_in``, ``valid`` (signed in and not lapsed), ``exists``
        (any sign-in, even a lapsed one), and where known ``expires_at``
        (ms), ``expires_at_iso``, ``subscription_type``, ``installed``.
        """
        raise NotImplementedError

    @classmethod
    def signed_in_since(cls, started_at: float, exited: bool) -> dict | None:
        """During a sign-in: details of a sign-in newer than ``started_at`` (a Unix time), or None.

        ``exited`` says whether the login command has finished. Details may be
        empty, or carry ``expires_at``, ``expires_at_iso``, ``subscription_type``.
        """
        raise NotImplementedError

    @classmethod
    def not_ready(cls) -> str | None:
        """Why a quick check can't run yet (for example, not installed), or None."""
        return None

    def intelfeed_tool_env(
        self,
        agent_user_id: uuid.UUID | None,
        ttl_seconds: float,
        *,
        conversation_id: uuid.UUID | None = None,
        turn_id: uuid.UUID | None = None,
    ) -> dict[str, str] | None:
        """The IntelFeed MCP server's environment for one run, or None when it cannot run.

        The token is minted per run and lives no longer than the run. It is read-only,
        or with ``conversation_id`` a propose token: writes are staged on that copilot
        conversation for the user's click. It travels in the server's environment,
        which the agent cannot read: its shell and file tools are denied.
        """
        name = self.provider_type
        if agent_user_id is None:
            logger.warning("%s: IntelFeed tools requested without a user to act for; answering without them", name)
            return None
        server = getattr(self, "mcp_server_path", "")
        if not os.path.isfile(server):
            logger.warning("%s: IntelFeed MCP server not found at %s; answering without it", name, server)
            return None
        from app.core.security import create_agent_token

        api_url = self.agent_api_url
        env = {
            "INTELFEED_API_URL": api_url,
            "INTELFEED_TOKEN": create_agent_token(
                agent_user_id, ttl_seconds, conversation_id=conversation_id, turn_id=turn_id
            ),
            # Both CLIs read far more than the small local models the server's 7k default was sized for.
            "INTELFEED_MCP_RESULT_CHARS": "20000",
        }
        if conversation_id:
            env["INTELFEED_MCP_PROPOSE_WRITES"] = "1"
        if api_url.startswith("http://"):
            # The api on the compose network; the token never leaves the host.
            env["INTELFEED_ALLOW_INSECURE_HTTP"] = "1"
        return env
