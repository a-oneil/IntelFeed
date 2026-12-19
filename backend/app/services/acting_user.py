"""The person behind the current request, for audit rows written deep in a
service. Set once by the auth dependency (or by a worker task that acts on a
person's behalf) and read by the session hook in ``app/models/applied_by.py``,
which stamps ``applied_by`` on the maintenance logs."""

from __future__ import annotations

import uuid
from contextvars import ContextVar

_acting_user_id: ContextVar[uuid.UUID | None] = ContextVar("acting_user_id", default=None)


def set_acting_user(user_id: uuid.UUID | None) -> None:
    _acting_user_id.set(user_id)


def current_acting_user() -> uuid.UUID | None:
    return _acting_user_id.get()


# The admin behind an impersonation session (Settings → Users → Act as), or
# None for an ordinary login. Set by the same auth dependencies, from the
# token's ``imp`` claim: the request is the user's in every other respect.
_impersonator_id: ContextVar[uuid.UUID | None] = ContextVar("impersonator_id", default=None)


def set_impersonator(admin_id: uuid.UUID | None) -> None:
    _impersonator_id.set(admin_id)


def current_impersonator() -> uuid.UUID | None:
    return _impersonator_id.get()
