"""Which CLI agent providers this instance runs (the AI_CLI_PROVIDERS setting).

The CLI providers (listed in app/ai/cli_registry.py) run an agent program on
the AI worker under an account sign-in. Not every install wants one, so each is
opt-in: a type missing from AI_CLI_PROVIDERS can't be added as a provider,
can't be signed in to, and refuses every call, even through a provider row
that already exists. The setting is read from the environment only, so a
signed-in admin can't turn on a program that runs inside the AI worker.
"""

from app.ai.capabilities import CLI_PROVIDER_LABELS, CLI_PROVIDER_TYPES, enabled_cli_types
from app.config import settings
from app.core.exceptions import AppError


class CliProviderDisabledError(AppError):
    """A call reached a CLI provider type that AI_CLI_PROVIDERS doesn't list.

    An AppError, so any route that meets it answers 409 ``cli_disabled`` with the message below.
    """

    def __init__(self, message: str):
        super().__init__(code="cli_disabled", message=message, status_code=409)
        # str(error) is the message too: the engine stores str(e) on the failed result.
        self.args = (message,)


def enabled() -> frozenset[str]:
    return enabled_cli_types(settings.ai_cli_providers)


def is_disabled(provider_type: str | None) -> bool:
    """True for a CLI provider type this instance doesn't run; False for every other type."""
    return provider_type in CLI_PROVIDER_TYPES and provider_type not in enabled()


def require_enabled(provider_type: str | None) -> None:
    if is_disabled(provider_type):
        label = CLI_PROVIDER_LABELS.get(provider_type or "", provider_type)
        raise CliProviderDisabledError(
            f"The {label} CLI is turned off on this instance. Add {provider_type} to AI_CLI_PROVIDERS "
            "in .env and recreate the containers to use it, or assign the task to another provider."
        )


# Redis keys of the sign-in flow, shared by the api (app/api/cli_signin.py) and
# the AI worker that runs it (app/workers/cli_signin_tasks.py).
SIGN_IN_SESSION_PREFIX = "cli:signin:session:"  # one sign-in's state (JSON)
SIGN_IN_CODE_PREFIX = "cli:signin:code:"  # the code the user pasted (list the worker waits on)
SIGN_IN_LOCK_KEY = "cli:signin:lock"  # one sign-in at a time
SIGN_IN_CANCEL = "__cancel__"  # sent in place of a code to stop a sign-in
SIGN_IN_SESSION_TTL = 900


def sign_in_status_key(cli: str) -> str:
    """Redis key of one CLI's sign-in status (JSON)."""
    return f"cli:signin:status:{cli}"
