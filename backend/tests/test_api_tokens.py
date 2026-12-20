"""Personal access tokens: minting, auth, scopes, revocation."""

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.user import User
from app.services.api_tokens import PAT_PREFIX, create_token

pytestmark = pytest.mark.asyncio


async def _mint(client: AsyncClient, headers: dict, scopes: list[str], **kwargs) -> dict:
    resp = await client.post("/api/tokens", json={"name": "test token", "scopes": scopes, **kwargs}, headers=headers)
    assert resp.status_code == 201, resp.text
    return resp.json()


def _bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


async def test_create_list_revoke(client: AsyncClient, auth_headers: dict):
    created = await _mint(client, auth_headers, ["api:read"])
    assert created["token"].startswith(PAT_PREFIX)
    assert created["prefix"] == created["token"][:12]
    assert created["scopes"] == ["api:read"]

    listed = (await client.get("/api/tokens", headers=auth_headers)).json()
    assert [t["id"] for t in listed] == [created["id"]]
    assert "token" not in listed[0] and "token_hash" not in listed[0]

    resp = await client.delete(f"/api/tokens/{created['id']}", headers=auth_headers)
    assert resp.status_code == 204
    listed = (await client.get("/api/tokens", headers=auth_headers)).json()
    assert listed[0]["revoked_at"] is not None


async def test_pat_authenticates_as_owner(client: AsyncClient, auth_headers: dict, test_user: User):
    created = await _mint(client, auth_headers, ["api:read"])
    resp = await client.get("/api/auth/me", headers=_bearer(created["token"]))
    assert resp.status_code == 200
    assert resp.json()["username"] == test_user.username


async def test_scope_split_read_vs_write(client: AsyncClient, auth_headers: dict):
    read_only = await _mint(client, auth_headers, ["api:read"])
    # A read token may GET…
    assert (await client.get("/api/auth/me", headers=_bearer(read_only["token"]))).status_code == 200
    # …but not write.
    resp = await client.post("/api/tags", json={"name": "pat-test"}, headers=_bearer(read_only["token"]))
    assert resp.status_code == 403
    assert "api:write" in resp.text

    # A write-only token is refused reads.
    write_only = await _mint(client, auth_headers, ["api:write"])
    assert (await client.get("/api/auth/me", headers=_bearer(write_only["token"]))).status_code == 403


async def test_unknown_or_empty_scopes_refused(client: AsyncClient, auth_headers: dict):
    resp = await client.post("/api/tokens", json={"name": "x", "scopes": ["nope"]}, headers=auth_headers)
    assert resp.status_code == 422
    # An empty list fails schema validation, which the app reports as 400.
    resp = await client.post("/api/tokens", json={"name": "x", "scopes": []}, headers=auth_headers)
    assert resp.status_code == 400


async def test_revoked_and_expired_refused(
    client: AsyncClient, auth_headers: dict, db_session: AsyncSession, test_user: User
):
    created = await _mint(client, auth_headers, ["api:read"])
    await client.delete(f"/api/tokens/{created['id']}", headers=auth_headers)
    assert (await client.get("/api/auth/me", headers=_bearer(created["token"]))).status_code == 401

    row, token = await create_token(
        db_session,
        user_id=test_user.id,
        name="expired",
        scopes=["api:read"],
        expires_at=datetime.now(UTC) - timedelta(minutes=1),
    )
    assert (await client.get("/api/auth/me", headers=_bearer(token))).status_code == 401


async def test_pat_cannot_manage_tokens(client: AsyncClient, auth_headers: dict):
    created = await _mint(client, auth_headers, ["api:read", "api:write"])
    headers = _bearer(created["token"])
    assert (await client.get("/api/tokens", headers=headers)).status_code == 403
    resp = await client.post("/api/tokens", json={"name": "x", "scopes": ["api:read"]}, headers=headers)
    assert resp.status_code == 403
    assert (await client.delete(f"/api/tokens/{created['id']}", headers=headers)).status_code == 403


async def test_tools_execute_scope(client: AsyncClient, auth_headers: dict):
    no_tools = await _mint(client, auth_headers, ["api:read", "api:write"])
    resp = await client.post(
        "/api/tools/execute",
        json={"tool_name": "search_entries", "args": {"query": "x", "limit": 1}},
        headers=_bearer(no_tools["token"]),
    )
    assert resp.status_code == 403
    assert "tools:execute" in resp.text

    # With the scope, a mutating tool still needs api:write.
    tools_read = await _mint(client, auth_headers, ["tools:execute", "api:read"])
    resp = await client.post(
        "/api/tools/execute",
        json={"tool_name": "add_tag", "args": {"entry_id": str(uuid.uuid4()), "tag": "x"}},
        headers=_bearer(tools_read["token"]),
    )
    assert resp.status_code == 403
    assert "api:write" in resp.text


async def test_admin_sees_and_revokes_all(client: AsyncClient, auth_headers: dict, admin_headers: dict):
    created = await _mint(client, auth_headers, ["api:read"])
    # The non-admin owner may not list everyone's.
    assert (await client.get("/api/tokens?all=true", headers=auth_headers)).status_code == 403
    listed = (await client.get("/api/tokens?all=true", headers=admin_headers)).json()
    assert created["id"] in [t["id"] for t in listed]
    assert (await client.delete(f"/api/tokens/{created['id']}", headers=admin_headers)).status_code == 204


async def test_other_users_token_is_not_found(client: AsyncClient, auth_headers: dict, admin_headers: dict):
    admins = await _mint(client, admin_headers, ["api:read"])
    resp = await client.delete(f"/api/tokens/{admins['id']}", headers=auth_headers)
    assert resp.status_code == 404


async def test_garbage_pat_is_401(client: AsyncClient):
    resp = await client.get("/api/auth/me", headers=_bearer("ift_not-a-real-token"))
    assert resp.status_code == 401


async def test_rate_limit_identity_for_pat():
    from starlette.requests import Request

    from app.core.rate_limit import _get_identity

    scope = {
        "type": "http",
        "method": "GET",
        "path": "/api/entries",
        "headers": [(b"authorization", b"Bearer ift_abcdefgh12345678")],
        "client": ("10.0.0.9", 1234),
    }
    identity = _get_identity(Request(scope))
    assert identity.startswith("pat:")


def _token_request(path: str, token: str):
    from starlette.requests import Request

    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": path,
            "headers": [(b"authorization", f"Bearer {token}".encode())],
            "client": ("203.0.113.9", 1234),
        }
    )


async def test_made_up_pat_is_rate_limited_by_ip():
    from app.core.rate_limit import _trusted_identity

    fake = "ift_" + "x" * 40
    assert await _trusted_identity(_token_request("/api/entries", fake), "/api/entries") == "ip:203.0.113.9"
    assert await _trusted_identity(_token_request("/api/auth/login", fake), "/api/auth/login") == "ip:203.0.113.9"


async def test_real_pat_gets_its_own_bucket_except_on_sign_in(client: AsyncClient, auth_headers: dict):
    from app.core.rate_limit import _trusted_identity

    token = (await _mint(client, auth_headers, ["api:read"]))["token"]
    assert (await client.get("/api/auth/me", headers=_bearer(token))).status_code == 200
    assert (await _trusted_identity(_token_request("/api/entries", token), "/api/entries")).startswith("pat:")
    assert await _trusted_identity(_token_request("/api/auth/login", token), "/api/auth/login") == "ip:203.0.113.9"


async def test_expires_at_needs_a_utc_offset(client: AsyncClient, auth_headers: dict):
    body = {"name": "naive", "scopes": ["api:read"], "expires_at": "2030-01-01T00:00:00"}
    resp = await client.post("/api/tokens", json=body, headers=auth_headers)
    # Request validation errors are 400 on this API.
    assert resp.status_code == 400
    assert "expires_at" in resp.text

    body["expires_at"] = "2030-01-01T00:00:00+00:00"
    resp = await client.post("/api/tokens", json=body, headers=auth_headers)
    assert resp.status_code == 201, resp.text

    body["expires_at"] = (datetime.now(UTC) - timedelta(minutes=1)).isoformat()
    resp = await client.post("/api/tokens", json=body, headers=auth_headers)
    assert resp.status_code == 422
