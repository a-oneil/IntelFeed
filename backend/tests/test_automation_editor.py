"""The Node-RED editor session, introspection, toggle and flow records."""

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.user import User

pytestmark = pytest.mark.asyncio


async def _session_token(client: AsyncClient, headers: dict) -> str:
    resp = await client.post("/api/automation/editor/session", headers=headers)
    assert resp.status_code == 200, resp.text
    cookie = resp.headers.get("set-cookie", "")
    assert "if_nr=" in cookie and "HttpOnly" in cookie and "Path=/automation/" in cookie
    return cookie.split("if_nr=")[1].split(";")[0]


async def test_admin_opens_session_in_admins_mode(client: AsyncClient, admin_headers: dict):
    token = await _session_token(client, admin_headers)
    intro = await client.post("/api/automation/editor/introspect", json={"token": token}, headers=admin_headers)
    assert intro.status_code == 200
    body = intro.json()
    assert body["permissions"] == "*"


async def test_non_admin_refused_in_admins_mode(client: AsyncClient, auth_headers: dict):
    resp = await client.post("/api/automation/editor/session", headers=auth_headers)
    assert resp.status_code == 403
    cfg = (await client.get("/api/automation/editor/runtime-config", headers=auth_headers)).json()
    assert cfg == {"mode": "admins", "may_open": False}


async def test_all_users_mode_lets_users_in(client: AsyncClient, auth_headers: dict, monkeypatch):
    from app.config import settings

    monkeypatch.setattr(settings, "automation_editor_access", "all_users")
    token = await _session_token(client, auth_headers)
    intro = await client.post("/api/automation/editor/introspect", json={"token": token}, headers=auth_headers)
    assert intro.status_code == 200


async def test_toggle_flip_ends_session(client: AsyncClient, auth_headers: dict, admin_headers: dict, monkeypatch):
    from app.config import settings

    monkeypatch.setattr(settings, "automation_editor_access", "all_users")
    token = await _session_token(client, auth_headers)
    # Back to admins-only: the cookie is still in Redis but introspect refuses it.
    monkeypatch.setattr(settings, "automation_editor_access", "admins")
    intro = await client.post("/api/automation/editor/introspect", json={"token": token}, headers=admin_headers)
    assert intro.status_code == 404


async def test_introspect_accepts_a_pat(client: AsyncClient, admin_headers: dict):
    created = await client.post(
        "/api/tokens", json={"name": "nr-service", "scopes": ["api:read", "api:write"]}, headers=admin_headers
    )
    pat = created.json()["token"]
    intro = await client.post("/api/automation/editor/introspect", json={"token": pat}, headers=admin_headers)
    assert intro.status_code == 200
    assert intro.json()["permissions"] == "*"


async def test_introspect_unknown_token_404(client: AsyncClient, admin_headers: dict):
    intro = await client.post(
        "/api/automation/editor/introspect", json={"token": "nothing-real"}, headers=admin_headers
    )
    assert intro.status_code == 404


async def test_audit_records_owner_and_flows_list(
    client: AsyncClient, admin_headers: dict, admin_user: User, db_session: AsyncSession
):
    resp = await client.post(
        "/api/automation/editor/audit",
        json={
            "username": admin_user.username,
            "tabs": [{"tab_id": "tab-1", "label": "Morning briefing", "disabled": False}],
        },
        headers=admin_headers,
    )
    assert resp.status_code == 200, resp.text
    flows = (await client.get("/api/automation/editor/flows", headers=admin_headers)).json()
    mine = next(f for f in flows if f["tab_id"] == "tab-1")
    assert mine["label"] == "Morning briefing"
    assert mine["owner"] == admin_user.username
    assert mine["disabled"] is False

    # A second deploy by an unknown user drops the owner (fail closed).
    await client.post(
        "/api/automation/editor/audit",
        json={"username": "ghost", "tabs": [{"tab_id": "tab-1", "label": "Morning briefing", "disabled": True}]},
        headers=admin_headers,
    )
    flows = (await client.get("/api/automation/editor/flows", headers=admin_headers)).json()
    mine = next(f for f in flows if f["tab_id"] == "tab-1")
    assert mine["owner"] is None and mine["disabled"] is True


async def test_audit_refused_for_ordinary_users(client: AsyncClient, auth_headers: dict):
    resp = await client.post(
        "/api/automation/editor/audit",
        json={"username": "anyone", "tabs": [], "prune": True},
        headers=auth_headers,
    )
    assert resp.status_code == 403


async def test_audit_sync_prunes_and_keeps_owners(client: AsyncClient, admin_headers: dict, admin_user: User):
    audit = "/api/automation/editor/audit"
    tabs = [
        {"tab_id": "keep", "label": "Keep", "disabled": False},
        {"tab_id": "stale", "label": "Stale", "disabled": False},
        {"tab_id": "removed", "label": "Removed", "disabled": False},
    ]
    await client.post(audit, json={"username": admin_user.username, "tabs": tabs}, headers=admin_headers)

    # One tab removed in the editor.
    await client.post(audit, json={"username": admin_user.username, "removed": ["removed"]}, headers=admin_headers)
    # The runtime's startup sync: every tab it has, no user, prune the rest.
    resp = await client.post(
        audit,
        json={"tabs": [{"tab_id": "keep", "label": "Keep (renamed)", "disabled": True}], "prune": True},
        headers=admin_headers,
    )
    assert resp.status_code == 200, resp.text

    flows = {f["tab_id"]: f for f in (await client.get("/api/automation/editor/flows", headers=admin_headers)).json()}
    assert set(flows) == {"keep"}
    assert flows["keep"]["owner"] == admin_user.username
    assert flows["keep"]["label"] == "Keep (renamed)" and flows["keep"]["disabled"] is True
