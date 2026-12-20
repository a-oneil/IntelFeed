"""How the Node-RED editor signs people in with their IntelFeed account.

The SPA keeps its JWT in localStorage, which the editor's own requests
can't send, so the editor gets a session of its own:

1. POST /session: the signed-in user asks to open the editor. If the
   Flow Editor Access setting and their role allow it, an opaque id goes
   into Redis (hashed) for 12 hours and comes back as the HttpOnly
   ``if_nr`` cookie, scoped to /automation/. The frontend nginx copies the
   cookie into the X-IntelFeed-Automation header on every proxied editor
   request. Signing out or changing the password ends the session.
2. POST /introspect: Node-RED's adminAuth.tokens() sends that header's
   value here, authenticated with its own service token, and gets
   {username, permissions} or 404. Node-RED caches the answer for 30
   seconds, so ending a session or changing the setting takes effect
   within that time.
3. GET /runtime-config: the access mode and whether the caller may open
   the editor. The Automation page reads it to decide what to show.
4. POST /audit: the editor's logging hook reports deploys: which user
   saved which tabs. The owner of a tab is the last person who changed it.
   A full deploy and the runtime's startup sync also remove rows for tabs
   Node-RED no longer has, so the Flows list matches the runtime.
5. GET /flows: the Flows list, for people who may open the editor.
"""

import hashlib
import json
import secrets
import uuid

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import AppError
from app.core.security import get_admin_user, get_current_user
from app.database import get_db
from app.models.automation_flow import AutomationFlow
from app.models.user import User
from app.services.system_user import is_node_red_runtime

router = APIRouter()

COOKIE_NAME = "if_nr"
SESSION_TTL_SECONDS = 12 * 3600
_REDIS_PREFIX = "automation:editor:"
# One Redis set per user holding their open sessions' keys, so signing out
# can end them all.
_USER_SESSIONS_PREFIX = "automation:editor:user:"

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


def may_open_editor(user: User) -> bool:
    """True when this account may open the flow editor and read flows and activity."""
    return _may_open(user, editor_mode())


async def require_editor_access(user: User = Depends(get_current_user)) -> User:
    """Dependency: the caller may open the flow editor (Flow Editor Access)."""
    if not may_open_editor(user):
        raise AppError(code="forbidden", message="The flow editor is admin-only on this instance", status_code=403)
    return user


async def end_editor_sessions(user_id: uuid.UUID | str) -> None:
    """End every editor session this user has open (sign-out, password change)."""
    from app.services.redis_client import get_redis

    r = await get_redis()
    index = f"{_USER_SESSIONS_PREFIX}{user_id}"
    keys = await r.smembers(index)
    if keys:
        await r.delete(*keys)
    await r.delete(index)


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


@router.post("/session")
async def open_editor_session(
    request: Request,
    response: Response,
    user: User = Depends(get_current_user),
):
    """Mint the editor session cookie, if Flow Editor Access lets this account in."""
    mode = editor_mode()
    if not _may_open(user, mode):
        raise AppError(code="forbidden", message="The flow editor is admin-only on this instance", status_code=403)

    from app.services.redis_client import get_redis

    token = secrets.token_urlsafe(32)
    r = await get_redis()
    key = _REDIS_PREFIX + _hash(token)
    index = f"{_USER_SESSIONS_PREFIX}{user.id}"
    await r.set(
        key,
        json.dumps({"user_id": str(user.id), "username": user.username, "permissions": "*"}),
        ex=SESSION_TTL_SECONDS,
    )
    await r.sadd(index, key)
    await r.expire(index, SESSION_TTL_SECONDS)
    response.set_cookie(
        COOKIE_NAME,
        token,
        max_age=SESSION_TTL_SECONDS,
        path="/automation/",
        httponly=True,
        samesite="strict",
        secure=_served_over_https(request),
    )
    return {"expires_in": SESSION_TTL_SECONDS, "mode": mode}


def _served_over_https(request: Request) -> bool:
    """Whether the browser reached IntelFeed over https, so the cookie can be Secure.

    TLS ends at a proxy, so the API itself sees plain http. The first
    X-Forwarded-Proto value is the scheme the outermost proxy saw. An
    instance whose public address is https is treated as https whatever the
    proxies forward.
    """
    from app.config import settings

    forwarded = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
    if (forwarded or request.url.scheme) == "https":
        return True
    return str(settings.public_base_url or "").lower().startswith("https://")


async def editor_session_user(token: str, db: AsyncSession) -> tuple[User, dict] | None:
    """The account an editor session id belongs to, with the session's data.

    None when there is no such session, its user is gone or inactive, or
    Flow Editor Access no longer lets that user in.
    """
    from app.services.redis_client import get_redis

    r = await get_redis()
    stored = await r.get(_REDIS_PREFIX + _hash(token))
    if not stored:
        return None
    data = json.loads(stored)
    user = (await db.execute(select(User).where(User.id == uuid.UUID(data["user_id"])))).scalar_one_or_none()
    if user is None or not user.is_active or not _may_open(user, editor_mode()):
        return None
    return user, data


@router.get("/gate", status_code=204, include_in_schema=False)
async def editor_gate(request: Request, db: AsyncSession = Depends(get_db)) -> Response:
    """The proxy's check before it passes any request to the flow editor.

    nginx asks this for every request under /automation/ (auth_request),
    sending the editor session id from the if_nr cookie. 204 lets the
    request through to Node-RED; 401 makes nginx answer 404 itself, so
    someone with no editor session of their own never reaches Node-RED:
    not its page, not its scripts, not its sign-in form.

    It takes no login of its own because the session id is the credential.
    It says nothing about who the session belongs to.
    """
    token = (request.headers.get("x-intelfeed-automation") or "").strip()
    if not (20 <= len(token) <= 512) or await editor_session_user(token, db) is None:
        return Response(status_code=401)
    return Response(status_code=204)


class IntrospectRequest(BaseModel):
    token: str = Field(min_length=1, max_length=512)


@router.post("/introspect")
async def introspect_editor_token(
    body: IntrospectRequest,
    _caller: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Resolve an editor credential for Node-RED's adminAuth.tokens().

    Only the Node-RED runtime may ask. The credential is the
    ``if_nr`` session id the nginx header carries, or a bearer of
    IntelFeed's own: a session JWT (the flow tools post flows as the
    person who asked) or a personal access token with the ``api:write``
    scope. Returns {username, permissions} or 404.
    """
    if not is_node_red_runtime(_caller):
        raise AppError(code="forbidden", message="Only the Node-RED runtime resolves credentials", status_code=403)
    token = body.token.strip()

    from app.services.redis_client import get_redis

    r = await get_redis()
    if await r.exists(_REDIS_PREFIX + _hash(token)):
        found = await editor_session_user(token, db)
        if found is None:
            # The user is gone or inactive, or the access setting changed
            # after the cookie was minted: the session no longer opens the editor.
            raise AppError(code="not_found", message="No longer allowed", status_code=404)
        user, data = found
        return {"username": user.username, "permissions": data.get("permissions", "*")}

    # A personal access token or session JWT sent straight to the admin API.
    from app.services.api_tokens import (
        SCOPE_API_WRITE,
        current_token_scopes,
        is_pat,
        set_token_scopes,
        user_from_pat,
    )

    user = None
    if is_pat(token):
        # user_from_pat records the looked-up token's scopes as this
        # request's own; put the caller's back afterwards.
        caller_scopes = current_token_scopes()
        try:
            user, row = await user_from_pat(token, db)
            # Editor access is write access: a read-only token does not open it.
            if SCOPE_API_WRITE not in (row.scopes or ()):
                user = None
        except Exception:
            user = None
        finally:
            set_token_scopes(caller_scopes)
    else:
        try:
            from app.core.security import user_from_access_token

            user = await user_from_access_token(token, db)
        except Exception:
            user = None
    if user is None:
        raise AppError(code="not_found", message="Unknown editor credential", status_code=404)
    # The runtime resolving its own service token (it reads the flows back
    # after a deploy) is not a person opening the editor, so the access
    # mode applies to everyone else.
    if user.id != _caller.id and not _may_open(user, editor_mode()):
        raise AppError(code="not_found", message="Unknown editor credential", status_code=404)
    return {"username": user.username, "permissions": "*"}


@router.get("/runtime-config")
async def editor_runtime_config(user: User = Depends(get_current_user)):
    """The access mode and what the caller may do on the Automation page.

    Any signed-in account may read it: the page needs it to decide what to
    show. ``may_create_public_links`` is whether public file links are on
    and this account may make them; ``public_link_max_days`` is the longest
    a link may live (0: links may never expire).
    """
    from app.services.automation_file_links import links_enabled, max_link_days, may_create_links

    mode = editor_mode()
    return {
        "mode": mode,
        "may_open": _may_open(user, mode),
        "may_create_public_links": links_enabled() and may_create_links(user),
        "public_link_max_days": max_link_days(),
    }


class AuditTab(BaseModel):
    tab_id: str = Field(max_length=64)
    label: str = Field(default="", max_length=200)
    disabled: bool = False
    # A hash of the tab's contents. None from a caller that sends none:
    # the tab then counts as changed.
    content_hash: str | None = Field(default=None, max_length=64)


class AuditDeploy(BaseModel):
    # None: a sync, not a change by anyone; existing owners stay.
    username: str | None = Field(default=None, max_length=100)
    tabs: list[AuditTab] = Field(default_factory=list, max_length=500)
    # True when ``tabs`` is every tab the runtime has: drop the other rows.
    prune: bool = False
    removed: list[str] = Field(default_factory=list, max_length=500)


@router.post("/audit")
async def record_editor_deploy(
    body: AuditDeploy,
    _caller: User = Depends(get_admin_user),
    db: AsyncSession = Depends(get_db),
):
    """Record a deploy: the named user becomes owner of each tab the deploy changed.

    A deploy from the editor saves every tab, so the report names them all.
    A tab counts as changed when it is new or its content hash differs from
    the stored one; the others keep their owner and "last change". A tab
    with no stored hash yet (a row written before hashes were sent) keeps
    an owner it has.

    Admin only; the Node-RED runtime reports deploys with its admin account.
    """
    sync = body.username is None
    owner = None
    if not sync:
        owner = (await db.execute(select(User).where(User.username == body.username))).scalar_one_or_none()
    stored = {
        row.tab_id: row
        for row in (
            await db.execute(select(AutomationFlow).where(AutomationFlow.tab_id.in_([t.tab_id for t in body.tabs])))
        ).scalars()
    }
    changed_tabs: list[str] = []
    for tab in body.tabs:
        before = stored.get(tab.tab_id)
        if before is None or tab.content_hash is None:
            changed = True
        elif before.content_hash is None:
            changed = before.owner_user_id is None
        else:
            changed = before.content_hash != tab.content_hash
        stmt = pg_insert(AutomationFlow).values(
            tab_id=tab.tab_id,
            label=tab.label,
            disabled=tab.disabled,
            content_hash=tab.content_hash,
            owner_user_id=owner.id if owner else None,
        )
        changes = {"label": tab.label, "disabled": tab.disabled, "content_hash": tab.content_hash}
        if not sync and changed:
            # "Last change" on the Flows list is the last deploy that changed the tab.
            changes["updated_at"] = func.now()
            changes["owner_user_id"] = owner.id if owner else None
            changed_tabs.append(tab.tab_id)
        stmt = stmt.on_conflict_do_update(index_elements=["tab_id"], set_=changes)
        await db.execute(stmt)
    gone = set(body.removed)
    if gone:
        await db.execute(delete(AutomationFlow).where(AutomationFlow.tab_id.in_(gone)))
    if body.prune:
        await db.execute(delete(AutomationFlow).where(AutomationFlow.tab_id.not_in([t.tab_id for t in body.tabs])))
    await db.flush()
    if sync:
        await db.commit()
        return {"recorded": len(body.tabs), "synced": True}

    from app.services.outbox import emit_event

    await emit_event(
        db,
        "automation.flow_deployed",
        audience="admin",
        payload={"username": body.username, "tabs": changed_tabs},
    )
    await db.commit()
    return {"recorded": len(body.tabs), "changed": changed_tabs}


@router.get("/flows")
async def list_flows(
    _user: User = Depends(require_editor_access),
    db: AsyncSession = Depends(get_db),
):
    """The Automation page's Flows list: label, owner, enabled, last change."""
    rows = (
        await db.execute(
            select(AutomationFlow, User.username)
            .outerjoin(User, User.id == AutomationFlow.owner_user_id)
            .order_by(AutomationFlow.label, AutomationFlow.tab_id)
        )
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
