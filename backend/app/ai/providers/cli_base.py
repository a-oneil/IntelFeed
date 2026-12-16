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

import re
from datetime import UTC, datetime, timedelta
from typing import ClassVar

from app.ai.providers.base import AIProvider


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
