"""Admin impersonation: POST /api/admin/users/{id}/impersonate and the token it returns."""

import logging
from datetime import UTC, datetime, timedelta

import jwt
import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.core.security import ALGORITHM, Impersonation, create_access_token, hash_password
from app.models.user import User


async def _start(client: AsyncClient, admin_headers: dict, user: User) -> dict:
    resp = await client.post(f"/api/admin/users/{user.id}/impersonate", headers=admin_headers)
    assert resp.status_code == 200, resp.text
    return resp.json()


def _bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


@pytest.mark.asyncio
async def test_impersonate_returns_the_users_session(
    client: AsyncClient, admin_headers: dict, admin_user: User, test_user: User
):
    data = await _start(client, admin_headers, test_user)
    assert data["user"]["id"] == str(test_user.id)

    claims = jwt.decode(data["access_token"], settings.secret_key, algorithms=[ALGORITHM])
    assert claims["sub"] == str(test_user.id)
    assert claims["imp"] == str(admin_user.id)
    assert claims["imp_name"] == admin_user.username

    me = await client.get("/api/auth/me", headers=_bearer(data["access_token"]))
    assert me.status_code == 200
    assert me.json()["username"] == test_user.username


@pytest.mark.asyncio
async def test_impersonate_writes_land_on_the_user(client: AsyncClient, admin_headers: dict, test_user: User):
    data = await _start(client, admin_headers, test_user)
    resp = await client.patch(
        "/api/auth/me/settings", json={"settings": {"tidied": True}}, headers=_bearer(data["access_token"])
    )
    assert resp.status_code == 200
    assert resp.json()["id"] == str(test_user.id)
    assert resp.json()["settings"]["tidied"] is True


@pytest.mark.asyncio
async def test_impersonated_session_has_no_admin_rights(client: AsyncClient, admin_headers: dict, test_user: User):
    data = await _start(client, admin_headers, test_user)
    resp = await client.get("/api/admin/users", headers=_bearer(data["access_token"]))
    assert resp.status_code == 403


@pytest.mark.asyncio
async def test_password_change_refused_while_impersonating(client: AsyncClient, admin_headers: dict, test_user: User):
    data = await _start(client, admin_headers, test_user)
    resp = await client.put(
        "/api/auth/me/password",
        json={"current_password": "testpassword", "new_password": "anotherpassword1"},
        headers=_bearer(data["access_token"]),
    )
    assert resp.status_code == 403


@pytest.mark.asyncio
async def test_ai_credentials_refused_while_impersonating(client: AsyncClient, admin_headers: dict, test_user: User):
    data = await _start(client, admin_headers, test_user)
    resp = await client.post(
        "/api/ai/providers",
        json={"name": "mine", "provider_type": "openai", "api_key": "sk-test"},
        headers=_bearer(data["access_token"]),
    )
    assert resp.status_code == 403


@pytest.mark.asyncio
async def test_password_change_still_works_for_the_user(client: AsyncClient, auth_headers: dict):
    resp = await client.put(
        "/api/auth/me/password",
        json={"current_password": "testpassword", "new_password": "anotherpassword1"},
        headers=auth_headers,
    )
    assert resp.status_code == 200


@pytest.mark.asyncio
async def test_refresh_keeps_the_impersonation_and_its_end(client: AsyncClient, admin_headers: dict, test_user: User):
    data = await _start(client, admin_headers, test_user)
    resp = await client.post("/api/auth/refresh", json={"refresh_token": data["refresh_token"]})
    assert resp.status_code == 200
    first = jwt.decode(data["refresh_token"], settings.secret_key, algorithms=[ALGORITHM])
    for token in (resp.json()["access_token"], resp.json()["refresh_token"]):
        claims = jwt.decode(token, settings.secret_key, algorithms=[ALGORITHM])
        assert claims["imp"] == first["imp"]
        assert claims["imp_exp"] == first["imp_exp"]
        assert claims["exp"] <= first["imp_exp"]


@pytest.mark.asyncio
async def test_session_ends_when_admin_is_demoted(
    client: AsyncClient, db_session: AsyncSession, admin_headers: dict, admin_user: User, test_user: User
):
    data = await _start(client, admin_headers, test_user)
    admin_user.role = "user"
    await db_session.flush()

    assert (await client.get("/api/auth/me", headers=_bearer(data["access_token"]))).status_code == 401
    resp = await client.post("/api/auth/refresh", json={"refresh_token": data["refresh_token"]})
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_session_ends_when_user_is_promoted(
    client: AsyncClient, db_session: AsyncSession, admin_headers: dict, test_user: User
):
    data = await _start(client, admin_headers, test_user)
    test_user.role = "admin"
    await db_session.flush()
    assert (await client.get("/api/auth/me", headers=_bearer(data["access_token"]))).status_code == 401


@pytest.mark.asyncio
async def test_cannot_impersonate_self(client: AsyncClient, admin_headers: dict, admin_user: User):
    resp = await client.post(f"/api/admin/users/{admin_user.id}/impersonate", headers=admin_headers)
    assert resp.status_code == 400


@pytest.mark.asyncio
async def test_cannot_impersonate_another_admin(client: AsyncClient, db_session: AsyncSession, admin_headers: dict):
    other = User(username="otheradmin", password_hash=hash_password("x" * 12), role="admin")
    db_session.add(other)
    await db_session.flush()
    resp = await client.post(f"/api/admin/users/{other.id}/impersonate", headers=admin_headers)
    assert resp.status_code == 403


@pytest.mark.asyncio
async def test_cannot_impersonate_inactive_user(
    client: AsyncClient, db_session: AsyncSession, admin_headers: dict, test_user: User
):
    test_user.is_active = False
    await db_session.flush()
    resp = await client.post(f"/api/admin/users/{test_user.id}/impersonate", headers=admin_headers)
    assert resp.status_code == 400


@pytest.mark.asyncio
async def test_non_admin_cannot_impersonate(
    client: AsyncClient, db_session: AsyncSession, auth_headers: dict, test_user: User
):
    other = User(username="otheruser", password_hash=hash_password("x" * 12), role="user")
    db_session.add(other)
    await db_session.flush()
    resp = await client.post(f"/api/admin/users/{other.id}/impersonate", headers=auth_headers)
    assert resp.status_code == 403


@pytest.mark.asyncio
async def test_expired_session_is_refused(client: AsyncClient, admin_user: User, test_user: User):
    past = Impersonation(
        admin_id=admin_user.id,
        admin_username=admin_user.username,
        expires_at=datetime.now(UTC) - timedelta(seconds=5),
    )
    token = create_access_token(test_user.id, test_user.role, test_user.username, past)
    assert (await client.get("/api/auth/me", headers=_bearer(token))).status_code == 401


@pytest.mark.asyncio
async def test_start_is_audited(client: AsyncClient, admin_headers: dict, test_user: User, caplog):
    with caplog.at_level(logging.INFO, logger="app.audit"):
        await _start(client, admin_headers, test_user)
    assert any("impersonation started" in r.getMessage() and "testuser" in r.getMessage() for r in caplog.records)
