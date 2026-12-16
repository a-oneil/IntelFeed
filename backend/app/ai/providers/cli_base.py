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
from typing import ClassVar

from app.ai.providers.base import AIProvider


class CliProvider(AIProvider):
    supports_tools: ClassVar[bool] = True
    runs_cli: ClassVar[bool] = True
    provider_type: ClassVar[str]

    # Matches the sign-in link the login command prints.
    sign_in_url: ClassVar[re.Pattern[str]]
    # Extra time the first sign-in may need, for example to install the program.
    sign_in_setup_seconds: ClassVar[int] = 0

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
