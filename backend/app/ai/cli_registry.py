"""Every CLI provider IntelFeed can run, declared once.

A CLI provider runs an agent program (Claude Code, Google's Antigravity) on
the AI worker, signed in with an account instead of an API key. Everything
else reads this list: the provider factory, the AI worker's tasks, sign-in,
the Add provider form, onboarding and the CLI settings panel. The list of
types, their labels and their tool and web-search abilities in
app/ai/capabilities.py come from it too.

Plain data with no app imports, so app/ai/capabilities.py can read it.

To add a CLI:

1. Write its provider: a subclass of ``CliProvider``
   (app/ai/providers/cli_base.py) in app/ai/providers/. It runs the program,
   turns its output into the shared events, and knows how to sign in.
2. Add a ``CliSpec`` to ``CLIS`` below.
3. Give celery-worker-ai a volume for the CLI's program and sign-in
   (docker-compose.dev.yml, docker-compose.prod.yml), and create its folder
   in backend/Dockerfile.

It is off until AI_CLI_PROVIDERS lists it (app/ai/cli_providers.py).
"""

from __future__ import annotations

import importlib
from dataclasses import dataclass, field
from typing import Literal


@dataclass(frozen=True)
class SettingField:
    """One setting on the CLI's Configure panel, stored in the provider's config under ``key``."""

    key: str
    label: str
    help: str
    placeholder: str
    kind: Literal["int", "float", "text"] = "int"


@dataclass(frozen=True)
class SignInText:
    """The words on the sign-in card that differ between CLIs."""

    subtitle: str
    link: str  # the link to the sign-in page
    account: str  # what to sign in with, after the link
    starting: str  # shown while the worker starts the login


@dataclass(frozen=True)
class CliSpec:
    type: str  # the provider_type stored on provider rows
    label: str  # how the app names it: "Claude Code"
    provider_name: str  # the name a newly added provider row gets
    description: str  # one line for the Add provider form and onboarding
    provider: str  # "module:Class" of its CliProvider subclass
    models: tuple[str, ...]  # what a new provider row starts with; Test replaces them
    config: dict = field(default_factory=dict)  # what a new provider row's config starts with
    settings: tuple[SettingField, ...] = ()
    sign_in: SignInText | None = None
    # Searches the web on its own side (the enrichment research task needs that).
    web_search: bool = False
    # Extra seconds a sign-in may spend before the sign-in link appears (agy installs itself then).
    sign_in_setup_seconds: int = 0

    def provider_class(self) -> type:
        module, _, name = self.provider.partition(":")
        return getattr(importlib.import_module(module), name)


_TIMEOUT = SettingField("timeout_seconds", "Timeout (s)", "How long one call may take. Empty uses the default.", "180")
_RETRIES = SettingField("cli_retries", "Retries", "Extra tries after a call times out.", "1")

CLIS: dict[str, CliSpec] = {
    spec.type: spec
    for spec in (
        CliSpec(
            type="claude_code",
            label="Claude Code",
            provider_name="Claude Code CLI",
            description="Runs the Claude Code CLI on the AI worker, signed in with a Claude Pro, Max, Team or "
            "Enterprise subscription instead of an API key.",
            provider="app.ai.providers.claude_code_provider:ClaudeCodeProvider",
            models=("sonnet", "opus", "haiku"),
            config={"cli_path": "claude", "timeout_seconds": 180},
            settings=(
                _TIMEOUT,
                _RETRIES,
                SettingField(
                    "max_budget_usd", "Max budget (USD)", "Stop a call once it has cost this much.", "1.0", "float"
                ),
                SettingField("cli_path", "CLI path", "The claude program on the AI worker.", "claude", "text"),
            ),
            sign_in=SignInText(
                subtitle="The Claude Code CLI signs in with a Claude subscription (Pro, Max, Team or Enterprise). "
                "The sign-in lasts about a month; sign in again here when it lapses.",
                link="Open the Claude sign-in page",
                account="and sign in with the Claude account IntelFeed should use.",
                starting="Contacting the AI worker…",
            ),
            web_search=True,
        ),
        CliSpec(
            type="agy",
            label="Antigravity (agy)",
            provider_name="Antigravity CLI",
            description="Runs Google's Antigravity (agy) CLI on the AI worker, signed in with a Google account.",
            provider="app.ai.providers.agy_provider:AgyProvider",
            # The first sign-in runs Google's installer (~350 MB): download 120s + installer 900s.
            sign_in_setup_seconds=1020,
            models=(
                "gemini-4-carbon-medium",
                "gemini-4-neon-medium",
                "gemini-4-hydrogen-medium",
                "claude-sonnet-5-5-medium",
                "claude-opus-5-5-medium",
            ),
            config={"timeout_seconds": 180},
            settings=(_TIMEOUT, _RETRIES),
            sign_in=SignInText(
                subtitle="The Antigravity CLI (agy) signs in with a Google account and stays signed in until the "
                "sign-in is revoked. The first sign-in also installs agy on the AI worker.",
                link="Open the Google sign-in page",
                account="and sign in with the Google account agy should use.",
                starting="Starting agy on the AI worker. The first time, this installs it, "
                "which can take a few minutes.",
            ),
        ),
    )
}


def get(provider_type: str | None) -> CliSpec | None:
    """The CLI's spec, or None for a provider type that isn't a CLI."""
    return CLIS.get(provider_type or "")
