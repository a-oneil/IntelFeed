"""The node-red service account: an admin, capped by the editor-access toggle."""

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import hash_password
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
