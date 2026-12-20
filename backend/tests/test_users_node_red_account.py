"""The users API protects the Node-RED runtime's account and ends editor sessions on a password reset."""

from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import hash_password
from app.models.user import User
from app.services.system_user import NODE_RED_USERNAME


async def test_runtime_account_cannot_be_deleted(
    client: AsyncClient, admin_headers: dict, node_red_user: User, db_session: AsyncSession
):
    resp = await client.delete(f"/api/admin/users/{node_red_user.id}", headers=admin_headers)
    assert resp.status_code == 403
    assert "Node-RED service account" in resp.json()["error"]["message"]
    assert await db_session.get(User, node_red_user.id) is not None


async def test_runtime_account_cannot_be_deactivated_demoted_or_renamed(
    client: AsyncClient, admin_headers: dict, node_red_user: User, db_session: AsyncSession
):
    for change in ({"is_active": False}, {"role": "user"}, {"username": "renamed_runtime"}):
        resp = await client.patch(f"/api/admin/users/{node_red_user.id}", json=change, headers=admin_headers)
        assert resp.status_code == 403, change
        assert "Node-RED service account" in resp.json()["error"]["message"]
    await db_session.refresh(node_red_user)
    assert node_red_user.is_active is True
    assert node_red_user.role == "admin"
    assert node_red_user.username == NODE_RED_USERNAME

    # A change that keeps the account working is allowed.
    resp = await client.patch(
        f"/api/admin/users/{node_red_user.id}", json={"is_active": True, "role": "admin"}, headers=admin_headers
    )
    assert resp.status_code == 200, resp.text


async def test_a_person_named_node_red_is_an_ordinary_account(
    client: AsyncClient, admin_headers: dict, db_session: AsyncSession
):
    person = User(username=NODE_RED_USERNAME, password_hash=hash_password("x" * 32), role="user")
    db_session.add(person)
    await db_session.flush()
    resp = await client.patch(f"/api/admin/users/{person.id}", json={"is_active": False}, headers=admin_headers)
    assert resp.status_code == 200, resp.text
    assert (await client.delete(f"/api/admin/users/{person.id}", headers=admin_headers)).status_code == 204


async def test_admin_password_reset_ends_the_editor_session(
    client: AsyncClient, admin_headers: dict, node_red_headers: dict, db_session: AsyncSession, monkeypatch
):
    from app.config import settings

    monkeypatch.setattr(settings, "automation_editor_access", "all_users")
    other = User(username="analyst2", password_hash=hash_password("first-password"), role="user")
    db_session.add(other)
    await db_session.flush()
    login = await client.post("/api/auth/login", json={"username": "analyst2", "password": "first-password"})
    assert login.status_code == 200, login.text
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
    session = await client.post("/api/automation/editor/session", headers=headers)
    assert session.status_code == 200, session.text
    body = {"token": session.headers["set-cookie"].split("if_nr=")[1].split(";")[0]}
    introspect = "/api/automation/editor/introspect"
    assert (await client.post(introspect, json=body, headers=node_red_headers)).status_code == 200

    reset = await client.patch(
        f"/api/admin/users/{other.id}", json={"password": "second-password"}, headers=admin_headers
    )
    assert reset.status_code == 200, reset.text
    assert (await client.post(introspect, json=body, headers=node_red_headers)).status_code == 404
