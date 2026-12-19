"""The Node-RED editor's door into IntelFeed accounts.

The SPA keeps its JWT in localStorage, which the editor's own requests
can't send, so the editor gets a session of its own:

1. POST /session — the signed-in user asks to open the editor. If the
   access toggle and their role allow it, an opaque id goes into Redis
   (hashed) for 12 hours and comes back as the HttpOnly ``if_nr`` cookie,
   scoped to /automation/. The frontend nginx copies the cookie into the
   X-IntelFeed-Automation header on every proxied editor request.
2. POST /introspect — Node-RED's adminAuth.tokens() sends that header's
   value here (authenticated with its own service token) and gets
   {username, permissions} or 404. Revoking access or flipping the toggle
   therefore takes effect within Node-RED's 30s cache.
3. GET /runtime-config — the mode, for the sidebar and for the editor's
   mode watcher.
4. POST /audit — the editor's logging hook reports deploys: which user
   saved which tabs. The owner of a tab is the last person who changed it.
"""

import hashlib
import json
import secrets
import uuid

from fastapi import APIRouter, Depends, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import AppError
from app.core.security import get_current_user
from app.database import get_db
from app.models.automation_flow import AutomationFlow
from app.models.user import User

router = APIRouter()

COOKIE_NAME = "if_nr"
SESSION_TTL_SECONDS = 12 * 3600
_REDIS_PREFIX = "automation:editor:"

MODE_ADMINS = "admins"
MODE_ALL_USERS = "all_users"


def editor_mode() -> str:
    from app.config import settings

    mode = str(settings.get("automation_editor_access") or MODE_ADMINS)
    return mode if mode in (MODE_ADMINS, MODE_ALL_USERS) else MODE_ADMINS


def _may_open(user: User, mode: str) -> bool:
    if user.role == "admin":
        return True
    return mode == MODE_ALL_USERS and user.role == "user"


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


@router.post("/session")
async def open_editor_session(
    response: Response,
    user: User = Depends(get_current_user),
):
    """Mint the editor session cookie, if the toggle lets this account in."""
    mode = editor_mode()
    if not _may_open(user, mode):
        raise AppError(code="forbidden", message="The flow editor is admin-only on this instance", status_code=403)

    from app.services.redis_client import get_redis

    token = secrets.token_urlsafe(32)
    r = await get_redis()
    await r.set(
        _REDIS_PREFIX + _hash(token),
        json.dumps({"user_id": str(user.id), "username": user.username, "permissions": "*"}),
        ex=SESSION_TTL_SECONDS,
    )
    response.set_cookie(
        COOKIE_NAME,
        token,
        max_age=SESSION_TTL_SECONDS,
        path="/automation/",
        httponly=True,
        samesite="strict",
    )
    return {"expires_in": SESSION_TTL_SECONDS, "mode": mode}


class IntrospectRequest(BaseModel):
    token: str = Field(min_length=1, max_length=512)


@router.post("/introspect")
async def introspect_editor_token(
    body: IntrospectRequest,
    _caller: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Resolve an editor credential for Node-RED's adminAuth.tokens().

    Accepts the ``if_nr`` session id the nginx header carries, or a bearer
    of IntelFeed's own (a PAT or a session JWT), so the copilot can post
    flows with the service token. Returns {username, permissions} or 404.
    The caller itself must be authenticated (Node-RED's service token).
    """
    token = body.token.strip()

    from app.services.redis_client import get_redis

    r = await get_redis()
    stored = await r.get(_REDIS_PREFIX + _hash(token))
    if stored:
        data = json.loads(stored)
        user = (await db.execute(select(User).where(User.id == uuid.UUID(data["user_id"])))).scalar_one_or_none()
        if user is None or not user.is_active:
            raise AppError(code="not_found", message="Session user is gone", status_code=404)
        mode = editor_mode()
        if not _may_open(user, mode):
            # The toggle flipped after the cookie was minted: the next
            # introspect ends the session.
            raise AppError(code="not_found", message="No longer allowed", status_code=404)
        return {"username": user.username, "permissions": data.get("permissions", "*")}

    # A PAT or JWT used directly against the admin API (the copilot's path).
    from app.services.api_tokens import is_pat, user_from_pat

    user = None
    if is_pat(token):
        try:
            user, _row = await user_from_pat(token, db)
        except Exception:
            user = None
    else:
        try:
            from app.core.security import user_from_access_token

            user = await user_from_access_token(token, db)
        except Exception:
            user = None
    if user is None:
        raise AppError(code="not_found", message="Unknown editor credential", status_code=404)
    # The runtime introspecting its own service token (deploy audit,
    # pending-import posting) is not a human opening the editor: the
    # admins-only mode gate applies to everyone else.
    if user.id != _caller.id and not _may_open(user, editor_mode()):
        raise AppError(code="not_found", message="Unknown editor credential", status_code=404)
    return {"username": user.username, "permissions": "*"}


@router.get("/runtime-config")
async def editor_runtime_config(user: User = Depends(get_current_user)):
    """The editor's mode, readable by any signed-in account (the sidebar needs it)."""
    mode = editor_mode()
    return {"mode": mode, "may_open": _may_open(user, mode)}


class AuditTab(BaseModel):
    tab_id: str = Field(max_length=64)
    label: str = Field(default="", max_length=200)
    disabled: bool = False


class AuditDeploy(BaseModel):
    username: str = Field(max_length=100)
    tabs: list[AuditTab] = Field(default_factory=list, max_length=200)


@router.post("/audit")
async def record_editor_deploy(
    body: AuditDeploy,
    _caller: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Record a deploy: the named user becomes owner of each changed tab."""
    owner = (await db.execute(select(User).where(User.username == body.username))).scalar_one_or_none()
    for tab in body.tabs:
        stmt = pg_insert(AutomationFlow).values(
            tab_id=tab.tab_id,
            label=tab.label,
            disabled=tab.disabled,
            owner_user_id=owner.id if owner else None,
        )
        stmt = stmt.on_conflict_do_update(
            index_elements=["tab_id"],
            set_={
                "label": tab.label,
                "disabled": tab.disabled,
                "owner_user_id": owner.id if owner else None,
            },
        )
        await db.execute(stmt)
    await db.flush()

    from app.services.outbox import emit_event

    await emit_event(
        db,
        "automation.flow_deployed",
        audience="admin",
        payload={"username": body.username, "tabs": [t.tab_id for t in body.tabs]},
    )
    await db.commit()
    return {"recorded": len(body.tabs)}


@router.get("/pending-imports")
async def list_pending_imports(
    _caller: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Converted old-engine rules waiting to become disabled Node-RED tabs.

    The Node-RED plugin reads this on startup, posts each flow disabled,
    and acknowledges it below.
    """
    from app.models.pending_flow_import import PendingFlowImport

    rows = (await db.execute(select(PendingFlowImport).where(PendingFlowImport.imported_at.is_(None)))).scalars().all()
    return [{"id": str(r.id), "label": r.label, "flow": r.flow_json} for r in rows]


@router.post("/pending-imports/{import_id}/ack")
async def ack_pending_import(
    import_id: uuid.UUID,
    _caller: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    from datetime import UTC, datetime

    from app.models.pending_flow_import import PendingFlowImport

    row = await db.get(PendingFlowImport, import_id)
    if row is None:
        raise AppError(code="not_found", message="Pending import not found", status_code=404)
    row.imported_at = datetime.now(UTC)
    await db.commit()
    return {"acknowledged": str(import_id)}


@router.get("/flows")
async def list_flows(
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """The Automation page's Flows list: label, owner, enabled, last change."""
    rows = (
        await db.execute(select(AutomationFlow, User.username).outerjoin(User, User.id == AutomationFlow.owner_user_id))
    ).all()
    return [
        {
            "tab_id": flow.tab_id,
            "label": flow.label,
            "disabled": flow.disabled,
            "owner": username,
            "updated_at": flow.updated_at.isoformat() if flow.updated_at else None,
        }
        for flow, username in rows
    ]
