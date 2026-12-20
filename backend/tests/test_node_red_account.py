"""The node-red service account is an admin in both editor access modes."""

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import hash_password
from app.models.outbox_event import OutboxEvent
from app.models.user import User
from app.services.api_tokens import create_token
from app.services.system_user import NODE_RED_USERNAME

pytestmark = pytest.mark.asyncio


async def _node_red(db: AsyncSession) -> User:
    user = User(username=NODE_RED_USERNAME, password_hash=hash_password("x" * 32), role="admin")
    db.add(user)
    await db.flush()
    return user


async def _pat_headers(db: AsyncSession, user: User) -> dict:
    _row, token = await create_token(
        db, user_id=user.id, name="node-red service", scopes=["api:read", "api:write"], expires_at=None
    )
    await db.flush()
    return {"Authorization": f"Bearer {token}"}


async def test_token_reaches_admin_routes_in_admins_mode(client: AsyncClient, db_session: AsyncSession, monkeypatch):
    from app.config import settings

    monkeypatch.setattr(settings, "automation_editor_access", "admins")
    headers = await _pat_headers(db_session, await _node_red(db_session))
    resp = await client.get("/api/admin/users", headers=headers)
    assert resp.status_code == 200, resp.text


async def test_token_stays_admin_in_all_users_mode(client: AsyncClient, db_session: AsyncSession, monkeypatch):
    from app.config import settings

    monkeypatch.setattr(settings, "automation_editor_access", "all_users")
    headers = await _pat_headers(db_session, await _node_red(db_session))
    resp = await client.get("/api/admin/users", headers=headers)
    assert resp.status_code == 200, resp.text


async def test_first_human_is_admin_despite_node_red(client: AsyncClient, db_session: AsyncSession):
    await _node_red(db_session)
    resp = await client.post("/api/auth/register", json={"username": "founder", "password": "strongpassword"})
    assert resp.status_code == 201, resp.text
    role = (await db_session.execute(select(User.role).where(User.username == "founder"))).scalar_one()
    assert role == "admin"


async def test_any_route_a_flow_calls_marks_its_events(
    client: AsyncClient, node_red_headers: dict, admin_headers: dict, db_session: AsyncSession
):
    """The flow headers count on ordinary API routes too, and only from the node-red account."""
    from app.models.outbox_event import MAX_DEPTH

    async def comment(headers: dict) -> OutboxEvent | None:
        target = str(uuid.uuid4())
        body = {"commentable_type": "entry", "commentable_id": target, "content": "note"}
        assert (await client.post("/api/comments", json=body, headers=headers)).status_code == 201
        await db_session.flush()
        rows = await db_session.execute(
            select(OutboxEvent).where(OutboxEvent.type == "comment.created", OutboxEvent.subject_id == target)
        )
        return rows.scalar_one_or_none()

    flow = {"X-IntelFeed-Flow": "tab-api", "X-IntelFeed-Node": "n1", "X-IntelFeed-Event-Depth": "2"}
    marked = await comment({**node_red_headers, **flow})
    assert (marked.caused_by_flow, marked.depth) == ("tab-api", 3)

    spoofed = await comment({**admin_headers, **flow})
    assert (spoofed.caused_by_flow, spoofed.depth) == (None, 0)
    plain = await comment(node_red_headers)
    assert (plain.caused_by_flow, plain.depth) == (None, 0)

    # Past the depth limit the change is made but its event is not written.
    assert await comment({**node_red_headers, **flow, "X-IntelFeed-Event-Depth": str(MAX_DEPTH)}) is None


def _request(headers: dict):
    from starlette.requests import Request

    raw = [(k.lower().encode(), v.encode()) for k, v in headers.items()]
    return Request({"type": "http", "method": "POST", "path": "/api/x", "headers": raw})


async def test_only_the_admin_node_red_account_marks_a_flow_call():
    from app.core.security import _mark_flow_call
    from app.models.outbox_event import clear_flow_cause, current_flow_id
    from app.services.system_user import NODE_RED_USERNAME

    headers = {"X-IntelFeed-Flow": "tab-9", "X-IntelFeed-Event-Depth": "2"}
    runtime = User(id=uuid.uuid4(), username=NODE_RED_USERNAME, role="admin")
    try:
        _mark_flow_call(_request(headers), runtime)
        assert current_flow_id() == "tab-9"
        # The next request in the same context is not a flow call: the mark is cleared.
        _mark_flow_call(_request({}), runtime)
        assert current_flow_id() is None

        # A person's account that happens to be named node-red is not treated as the runtime.
        _mark_flow_call(_request(headers), User(id=uuid.uuid4(), username=NODE_RED_USERNAME, role="user"))
        assert current_flow_id() is None
        _mark_flow_call(_request(headers), User(id=uuid.uuid4(), username="someone", role="admin"))
        assert current_flow_id() is None
    finally:
        clear_flow_cause()


async def test_a_non_admin_node_red_account_is_left_alone(db_session: AsyncSession, monkeypatch, caplog):
    """Startup neither promotes it nor lets it act as the runtime."""
    import logging
    from contextlib import asynccontextmanager

    from app import database, main
    from app.core.security import hash_password
    from app.services.system_user import NODE_RED_USERNAME

    person = User(username=NODE_RED_USERNAME, password_hash=hash_password("x" * 12), role="user")
    db_session.add(person)
    await db_session.flush()

    @asynccontextmanager
    async def same_session():
        yield db_session

    monkeypatch.setattr(database, "async_session", same_session)
    with caplog.at_level(logging.ERROR):
        await main._ensure_automation_service_account()
    await db_session.refresh(person)
    assert person.role == "user"
    assert any("not an admin" in r.getMessage() for r in caplog.records)


async def test_a_non_admin_node_red_account_cannot_introspect(client: AsyncClient, db_session: AsyncSession):
    from app.core.security import create_access_token, hash_password
    from app.services.system_user import NODE_RED_USERNAME

    person = User(username=NODE_RED_USERNAME, password_hash=hash_password("x" * 12), role="user")
    db_session.add(person)
    await db_session.flush()
    headers = {"Authorization": f"Bearer {create_access_token(person.id, person.role, person.username)}"}
    resp = await client.post("/api/automation/editor/introspect", json={"token": "anything"}, headers=headers)
    assert resp.status_code == 403


async def test_resolving_the_acting_user_keeps_the_event_depth(db_session: AsyncSession):
    """The depth set from the X-IntelFeed-Event-Depth header at sign-in is the one events are written with."""
    from app.core.security import _mark_flow_call
    from app.models.outbox_event import _depth, clear_flow_cause, current_flow_id
    from app.services.automation_identity import flow_acting_user

    runtime = User(id=uuid.uuid4(), username=NODE_RED_USERNAME, role="admin")
    try:
        _mark_flow_call(_request({"X-IntelFeed-Flow": "tab-9", "X-IntelFeed-Event-Depth": "2"}), runtime)
        assert _depth() == 3

        acting, rights, flow_id = await flow_acting_user(db_session, "tab-9", runtime)

        assert (acting, rights, flow_id) == (runtime, True, "tab-9")
        assert (current_flow_id(), _depth()) == ("tab-9", 3)
    finally:
        clear_flow_cause()
