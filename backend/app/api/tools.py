"""Tool execution endpoint.

Exposes endpoints to execute any registered tool by name and list
available tools. Used by the IntelFeed CLI to interact with the platform.
"""

import time
import uuid

from fastapi import APIRouter, Depends, Header, Query
from pydantic import BaseModel, ConfigDict
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.untrusted import fence_tool_result
from app.core.exceptions import AppError
from app.core.security import AGENT_SCOPE_PROPOSE, ToolCaller, get_tool_caller
from app.database import get_db
from app.services.api_tokens import SCOPE_API_WRITE, current_token_scopes
from app.tools import ADMIN_TOOLS, MUTATING_TOOLS, TOOL_DEFINITIONS
from app.tools.areas import TOOL_AREAS
from app.tools.gate import (
    auto_approve_tools,
    check_call,
    confirmation_token_tools,
    execute_isolated,
    needs_confirmation,
    stage_tool_call,
    staged_reply,
    tool_error,
)

router = APIRouter()


class ToolExecuteRequest(BaseModel):
    tool_name: str
    args: dict = {}

    model_config = ConfigDict(
        json_schema_extra={"example": {"tool_name": "search_entries", "args": {"query": "LockBit", "limit": 5}}}
    )


class ToolExecuteResponse(BaseModel):
    result: str


@router.post("/execute", response_model=ToolExecuteResponse)
async def execute_tool_endpoint(
    request: ToolExecuteRequest,
    strict: bool = Query(
        False, description="Return tool failures as HTTP 4xx with a structured body instead of 200 + {'error': …}"
    ),
    flow_id: str | None = Header(None, alias="X-IntelFeed-Flow"),
    node_id: str | None = Header(None, alias="X-IntelFeed-Node"),
    caller: ToolCaller = Depends(get_tool_caller),
    db: AsyncSession = Depends(get_db),
):
    """Execute an agent tool by name and return the JSON result.

    Tools whose API equivalents are admin-gated require an admin caller —
    the registry must not be a side door around the API layer's gates. An
    agent token (an AI run acting for a user) runs read tools; a ``read`` one
    is refused anything that changes data, and a ``propose`` one gets that
    change staged for the user's click in the copilot instead of run (the
    same gate the in-process providers use, app.tools.gate). Neither may pass
    a confirmation token: those stand for the user's yes, not a model's.
    """
    from app.services.outbox import emit_event, emit_event_standalone

    user = caller.user
    name = request.tool_name
    # A call from the Node-RED runtime acts as the tab's owner; admin rights
    # come from the token. The flow headers are ignored from anyone else.
    from app.services.automation_identity import flow_acting_user

    acting, admin_rights, flow_id = await flow_acting_user(db, flow_id, user)
    if not flow_id:
        node_id = None

    async def _refused(reason: str):
        # Arguments stay out of the stream: names only.
        await emit_event_standalone(
            "tool.refused",
            subject_type="tool",
            subject_id=name,
            audience="admin",
            payload={"user": str(user.id), "reason": reason},
        )

    if caller.is_agent:
        refusal = check_call(name, request.args, role=user.role, offered=None)
        if refusal:
            await _refused("agent_gate")
            raise AppError(code="forbidden", message=refusal, status_code=403)
        if needs_confirmation(name):
            if caller.agent_scope == AGENT_SCOPE_PROPOSE:
                if name not in auto_approve_tools():
                    action_id = await stage_tool_call(
                        user_id=user.id,
                        conversation_id=caller.conversation_id,
                        tool_name=name,
                        args=request.args,
                        db=db,
                        turn_id=caller.turn_id,
                    )
                    return ToolExecuteResponse(result=staged_reply(action_id, name))
            elif name in MUTATING_TOOLS:
                # A read token may still run reads that store results (extractions);
                # only tools in MUTATING_TOOLS are refused.
                await _refused("read_only_credential")
                raise AppError(
                    code="forbidden",
                    message=f"Tool '{name}' changes data; this credential is read-only",
                    status_code=403,
                )
    if name in ADMIN_TOOLS and not admin_rights:
        await _refused("admin_tool")
        raise AppError(
            code="forbidden",
            message=f"Tool '{name}' requires admin access",
            status_code=403,
        )
    # A personal access token needs tools:execute to get here at all (the
    # dependency checks that); a mutating tool also needs api:write.
    scopes = current_token_scopes()
    if scopes is not None and name in MUTATING_TOOLS and SCOPE_API_WRITE not in scopes:
        await _refused("missing_api_write")
        raise AppError(
            code="forbidden",
            message=f"Tool '{name}' changes data; the token is missing the {SCOPE_API_WRITE} scope",
            status_code=403,
        )
    started = time.monotonic()
    if flow_id:
        # A tool that calls a model (the extract tools, run_ai_task) would
        # otherwise run as the tab's owner in person: their own provider and
        # key, their daily allowance. A flow's call is automation's.
        from app.ai.caller import Caller, caller_scope

        with caller_scope(Caller.automation(acting.id)):
            result = await execute_isolated(db, name, request.args, acting.id)
    else:
        result = await execute_isolated(db, name, request.args, acting.id)
    error_text = tool_error(result)
    failed = error_text is not None
    if name in MUTATING_TOOLS:
        # Mutating calls only: reads would flood the audit stream.
        await emit_event(
            db,
            "tool.executed",
            subject_type="tool",
            subject_id=name,
            audience="admin",
            payload={"user": str(user.id), "agent": caller.is_agent},
        )
        await db.commit()
    if flow_id:
        from app.services.automation_activity import record_activity

        # A delete a flow ran is its own admin event, on top of the
        # activity row (docs/automation.md: deletes are logged and audited).
        # The first call of a two-step delete only previews and returns the
        # token; the delete happens on the call that sends the token back.
        if not failed and name in confirmation_token_tools() and request.args.get("confirmation_token"):
            await emit_event_standalone(
                "automation.deleted",
                subject_type="tool",
                subject_id=name,
                audience="admin",
                payload={"flow_id": flow_id, "node_id": node_id, "tool": name},
            )

        kind = {"send_webhook": "webhook", "send_email": "email"}.get(name, "tool")
        entry_arg = request.args.get("entry_id")
        try:
            entry_uuid = uuid.UUID(str(entry_arg)) if entry_arg else None
        except ValueError:
            entry_uuid = None
        await record_activity(
            flow_id=flow_id,
            node_id=node_id,
            owner_user_id=acting.id,
            kind=kind,
            name=name,
            status="error" if failed else "success",
            error=error_text,
            duration_ms=int((time.monotonic() - started) * 1000),
            entry_id=entry_uuid,
        )
    if strict and failed:
        raise AppError(code="tool_failed", message=error_text[:500], status_code=422)
    if caller.is_agent:
        # The reader is a model: article text in the result is fenced as untrusted.
        result = fence_tool_result(result)
    return ToolExecuteResponse(result=result)


@router.get("/tools")
async def list_tools(caller: ToolCaller = Depends(get_tool_caller)):
    """Return all registered tool definitions (name, description, schema).

    Each carries ``area``: the API section (OpenAPI tag) it belongs to, so a
    client can group tools the way /docs groups the REST operations.
    """
    return [{**t, "area": TOOL_AREAS.get(t["name"], "other")} for t in TOOL_DEFINITIONS]
