"""The model gateway API: queue a Prompts-tab prompt, read the result.

Auth: a session JWT, or a personal access token with ``ai:run``. A run made
on behalf of an automation flow carries X-IntelFeed-Flow, is recorded on the
row and billed as Caller.automation. The route sits under /api/ai/, so the
shared AI rate limit (20/min per caller) applies.
"""

import uuid

from fastapi import APIRouter, Depends, Header
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import AppError
from app.core.security import get_current_user
from app.database import get_db
from app.models.ai_run import AIRun
from app.models.user import User
from app.services.ai_runs import GatewayRefused, start_run
from app.services.api_tokens import SCOPE_AI_RUN, require_scope

router = APIRouter()


class AIRunRequest(BaseModel):
    task: str = Field(min_length=1, max_length=100, description="A built-in or custom prompt name (Prompts tab)")
    variables: dict = Field(default_factory=dict)
    entry_id: uuid.UUID | None = None
    entry_ids: list[uuid.UUID] | None = Field(default=None, max_length=200)
    fold_threads: bool = True
    force: bool = False

    model_config = ConfigDict(
        json_schema_extra={"example": {"task": "entry_summary", "entry_id": "00000000-0000-0000-0000-000000000000"}}
    )


class AIRunResponse(BaseModel):
    id: uuid.UUID
    task_name: str
    status: str
    result: dict | None = None
    error: str | None = None
    created_at: object = None
    started_at: object = None
    completed_at: object = None

    model_config = ConfigDict(from_attributes=True)


@router.post("", status_code=202, response_model=AIRunResponse)
async def create_run(
    body: AIRunRequest,
    flow_id: str | None = Header(None, alias="X-IntelFeed-Flow"),
    user: User = Depends(get_current_user),
    _scope: None = Depends(require_scope(SCOPE_AI_RUN)),
    db: AsyncSession = Depends(get_db),
):
    """Queue a prompt run on the ai queue; poll GET /api/ai/runs/{id} for the result."""
    if body.entry_id and body.entry_ids:
        raise AppError(code="validation_error", message="Pass entry_id or entry_ids, not both", status_code=400)
    # A flow's run bills and reports as the tab owner's automation.
    from app.services.automation_identity import flow_acting_user

    acting, _ = await flow_acting_user(db, (flow_id or "").strip()[:64] or None, user)
    try:
        run = await start_run(
            db,
            user_id=acting.id,
            task_name=body.task,
            variables=body.variables,
            entry_id=body.entry_id,
            entry_ids=body.entry_ids,
            fold_threads=body.fold_threads,
            force=body.force,
            flow_id=(flow_id or "").strip()[:64] or None,
        )
    except GatewayRefused as e:
        status = {"engine_stopped": 409, "not_configured": 409, "too_many_entries": 400}.get(e.code, 400)
        raise AppError(code=e.code, message=str(e), status_code=status)
    return run


@router.get("/{run_id}", response_model=AIRunResponse)
async def get_run(
    run_id: uuid.UUID,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """One run's status and result: the owner's, or any as an admin."""
    run = await db.get(AIRun, run_id)
    if run is None or (run.user_id != user.id and user.role != "admin"):
        raise AppError(code="not_found", message="Run not found", status_code=404)
    return run
