"""Sign-in for the CLI providers (Claude Code, agy), for admins.

A CLI provider's sign-in lives in the AI worker's volume, so the sign-in runs
there too (app/workers/cli_signin_tasks.py) and these routes talk to it
through Redis:

1. ``POST /start`` starts a sign-in and returns its ``session_id``.
2. The worker runs the CLI's login and publishes the sign-in URL. The page
   polls ``GET /session/{id}`` until the state is ``awaiting_code``, then
   shows the URL.
3. The user signs in in the browser and pastes the code it shows;
   ``POST /session/{id}/code`` passes it to the worker, which finishes the
   login. The state becomes ``success`` or an error.

``GET /clis`` lists every CLI and whether it is turned on. ``GET /status``
returns the last status check: whether the CLI is signed in and when the
sign-in lapses. The status and sign-in routes take ``cli`` (a type from
``/clis``) and refuse a CLI that AI_CLI_PROVIDERS doesn't turn on.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import asdict

from fastapi import APIRouter, Depends, Path, Query
from pydantic import BaseModel, ConfigDict

from app.ai import cli_registry
from app.ai.cli_providers import (
    SIGN_IN_CANCEL,
    SIGN_IN_CODE_PREFIX,
    SIGN_IN_LOCK_KEY,
    SIGN_IN_SESSION_PREFIX,
    SIGN_IN_SESSION_TTL,
    enabled,
    is_disabled,
    require_enabled,
    sign_in_status_key,
)
from app.core.exceptions import AppError
from app.core.security import get_admin_user
from app.models.user import User
from app.services.redis_client import get_redis
from app.workers.celery_app import celery_app

router = APIRouter()

# How long the one-sign-in-at-a-time lock lasts when a sign-in never releases it.
_LOCK_TTL = 900

_REFRESH_TASK = "app.workers.cli_signin_tasks.refresh_sign_in_status"
_RUN_TASK = "app.workers.cli_signin_tasks.run_sign_in"


def _known_cli(cli: str = Query(..., description="Which CLI: a type from GET /clis, such as claude_code")) -> str:
    if cli_registry.get(cli) is None:
        raise AppError(code="unknown_cli", message=f"There is no CLI provider named {cli!r}.", status_code=404)
    return cli


class StartResponse(BaseModel):
    session_id: str


class CodeRequest(BaseModel):
    code: str

    model_config = ConfigDict(json_schema_extra={"example": {"code": "ac_1kX9pQz7RtLmB4vN8wYs2Del6FgHj0K#a3f9c2e1"}})


@router.get("/clis")
async def list_clis(user: User = Depends(get_admin_user)) -> list[dict]:
    """Every CLI IntelFeed can run (app/ai/cli_registry.py), and whether AI_CLI_PROVIDERS turns it on.

    The Add provider form, onboarding and the Configure panel are built from this.
    """
    on = enabled()
    return [
        {
            "type": spec.type,
            "label": spec.label,
            "provider_name": spec.provider_name,
            "description": spec.description,
            "enabled": spec.type in on,
            "settings": [asdict(f) for f in spec.settings],
            "sign_in": asdict(spec.sign_in) if spec.sign_in else None,
        }
        for spec in cli_registry.CLIS.values()
    ]


@router.get("/status")
async def get_status(cli: str = Depends(_known_cli), user: User = Depends(get_admin_user)) -> dict:
    """Return the cached sign-in health snapshot for one CLI.

    If nothing is cached yet (fresh deploy), kick a refresh so the card fills in
    on the next poll and return an ``unknown`` placeholder now. A CLI that is
    turned off reports ``disabled``.
    """
    if is_disabled(cli):
        return {"state": "disabled"}
    r = await get_redis()
    raw = await r.get(sign_in_status_key(cli))
    if raw is None:
        # One refresh per 60s: polls while the AI worker is busy must not queue up more.
        if await r.set(f"{sign_in_status_key(cli)}:refreshing", "1", nx=True, ex=60):
            celery_app.send_task(_REFRESH_TASK, kwargs={"cli": cli})
        return {"state": "unknown"}
    return json.loads(raw)


@router.post("/refresh")
async def refresh_status(cli: str = Depends(_known_cli), user: User = Depends(get_admin_user)) -> dict:
    """Force a re-read of one CLI's sign-in health snapshot on the AI worker."""
    require_enabled(cli)
    celery_app.send_task(_REFRESH_TASK, kwargs={"cli": cli})
    return {"ok": True}


@router.post("/start", response_model=StartResponse)
async def start_sign_in(cli: str = Depends(_known_cli), user: User = Depends(get_admin_user)) -> StartResponse:
    """Begin an interactive sign-in for one CLI on the AI worker.

    One sign-in at a time: the AI worker runs one task at a time, and repeated
    clicks would queue logins behind each other.
    """
    require_enabled(cli)
    session_id = str(uuid.uuid4())
    r = await get_redis()
    if not await r.set(SIGN_IN_LOCK_KEY, session_id, nx=True, ex=_LOCK_TTL):
        raise AppError(
            code="sign_in_in_progress",
            message="A sign-in is already in progress. Finish or cancel it first.",
            status_code=409,
        )
    await r.set(f"{SIGN_IN_SESSION_PREFIX}{session_id}", json.dumps({"state": "starting"}), ex=SIGN_IN_SESSION_TTL)
    celery_app.send_task(_RUN_TASK, kwargs={"session_id": session_id, "cli": cli})
    return StartResponse(session_id=session_id)


@router.get("/session/{session_id}")
async def get_session(
    session_id: str = Path(..., description="Sign-in ID returned by /start"),
    user: User = Depends(get_admin_user),
) -> dict:
    """The state of a sign-in in progress."""
    r = await get_redis()
    raw = await r.get(f"{SIGN_IN_SESSION_PREFIX}{session_id}")
    if raw is None:
        return {"state": "expired"}
    return json.loads(raw)


@router.post("/session/{session_id}/code")
async def submit_code(
    session_id: str = Path(..., description="Sign-in ID returned by /start"),
    body: CodeRequest = ...,
    user: User = Depends(get_admin_user),
) -> dict:
    """Pass the code the user pasted to the waiting sign-in on the AI worker."""
    code = body.code.strip()
    if not code:
        raise AppError(code="invalid_code", message="Authorization code is required", status_code=400)
    r = await get_redis()
    if not await r.exists(f"{SIGN_IN_SESSION_PREFIX}{session_id}"):
        raise AppError(code="session_expired", message="That sign-in expired. Start a new one.", status_code=404)
    await r.rpush(f"{SIGN_IN_CODE_PREFIX}{session_id}", code)
    await r.expire(f"{SIGN_IN_CODE_PREFIX}{session_id}", 120)
    return {"ok": True}


@router.post("/session/{session_id}/cancel")
async def cancel(
    session_id: str = Path(..., description="Sign-in ID returned by /start"),
    user: User = Depends(get_admin_user),
) -> dict:
    """Cancel a sign-in that is waiting for its code; the worker stops waiting at once."""
    r = await get_redis()
    await r.rpush(f"{SIGN_IN_CODE_PREFIX}{session_id}", SIGN_IN_CANCEL)
    await r.expire(f"{SIGN_IN_CODE_PREFIX}{session_id}", 120)
    # Free the single-run lock directly so the user can immediately restart even
    # if the worker is wedged and never releases it itself.
    if await r.get(SIGN_IN_LOCK_KEY) == session_id:
        await r.delete(SIGN_IN_LOCK_KEY)
    return {"ok": True}
