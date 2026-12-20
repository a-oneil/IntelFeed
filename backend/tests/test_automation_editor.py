"""The Node-RED editor session, introspection, toggle and flow records."""

from datetime import UTC, datetime

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.user import User

pytestmark = pytest.mark.asyncio


async def _session_token(client: AsyncClient, headers: dict) -> str:
    resp = await client.post("/api/automation/editor/session", headers=headers)
    assert resp.status_code == 200, resp.text
    cookie = resp.headers.get("set-cookie", "")
    assert "if_nr=" in cookie and "HttpOnly" in cookie and "Path=/automation/" in cookie
    return cookie.split("if_nr=")[1].split(";")[0]


async def test_admin_opens_session_in_admins_mode(client: AsyncClient, admin_headers: dict, node_red_headers: dict):
    token = await _session_token(client, admin_headers)
    intro = await client.post("/api/automation/editor/introspect", json={"token": token}, headers=node_red_headers)
    assert intro.status_code == 200
    body = intro.json()
    assert body["permissions"] == "*"


async def test_non_admin_refused_in_admins_mode(client: AsyncClient, auth_headers: dict):
    resp = await client.post("/api/automation/editor/session", headers=auth_headers)
    assert resp.status_code == 403
    cfg = (await client.get("/api/automation/editor/runtime-config", headers=auth_headers)).json()
    assert cfg == {"mode": "admins", "may_open": False, "may_create_public_links": False, "public_link_max_days": 30}


async def test_all_users_mode_lets_users_in(
    client: AsyncClient, auth_headers: dict, node_red_headers: dict, monkeypatch
):
    from app.config import settings

    monkeypatch.setattr(settings, "automation_editor_access", "all_users")
    token = await _session_token(client, auth_headers)
    intro = await client.post("/api/automation/editor/introspect", json={"token": token}, headers=node_red_headers)
    assert intro.status_code == 200
    assert intro.json()["username"] == "testuser"


async def test_only_the_runtime_resolves_credentials(
    client: AsyncClient, auth_headers: dict, admin_headers: dict, monkeypatch
):
    from app.config import settings

    monkeypatch.setattr(settings, "automation_editor_access", "all_users")
    token = await _session_token(client, auth_headers)
    for headers in (auth_headers, admin_headers):
        intro = await client.post("/api/automation/editor/introspect", json={"token": token}, headers=headers)
        assert intro.status_code == 403


async def test_sign_out_ends_the_editor_session(client: AsyncClient, admin_headers: dict, node_red_headers: dict):
    token = await _session_token(client, admin_headers)
    body = {"token": token}
    assert (
        await client.post("/api/automation/editor/introspect", json=body, headers=node_red_headers)
    ).status_code == 200
    assert (await client.post("/api/auth/logout", json={}, headers=admin_headers)).status_code == 200
    assert (
        await client.post("/api/automation/editor/introspect", json=body, headers=node_red_headers)
    ).status_code == 404


async def test_a_read_only_pat_does_not_open_the_editor(
    client: AsyncClient, admin_headers: dict, node_red_headers: dict
):
    created = await client.post("/api/tokens", json={"name": "siem", "scopes": ["api:read"]}, headers=admin_headers)
    intro = await client.post(
        "/api/automation/editor/introspect", json={"token": created.json()["token"]}, headers=node_red_headers
    )
    assert intro.status_code == 404


async def test_flows_and_activity_need_editor_access(
    client: AsyncClient, auth_headers: dict, admin_headers: dict, monkeypatch
):
    from app.config import settings

    for path in ("/api/automation/editor/flows", "/api/automation/activity"):
        monkeypatch.setattr(settings, "automation_editor_access", "admins")
        assert (await client.get(path, headers=auth_headers)).status_code == 403
        assert (await client.get(path, headers=admin_headers)).status_code == 200
        monkeypatch.setattr(settings, "automation_editor_access", "all_users")
        assert (await client.get(path, headers=auth_headers)).status_code == 200


async def test_session_cookie_is_secure_behind_tls(client: AsyncClient, admin_headers: dict):
    plain = await client.post("/api/automation/editor/session", headers=admin_headers)
    assert "secure" not in plain.headers["set-cookie"].lower()
    tls = await client.post("/api/automation/editor/session", headers={**admin_headers, "X-Forwarded-Proto": "https"})
    assert "secure" in tls.headers["set-cookie"].lower()
    # Through two proxies the header lists both schemes; the first is the browser's.
    chained = await client.post(
        "/api/automation/editor/session", headers={**admin_headers, "X-Forwarded-Proto": "https, http"}
    )
    assert "secure" in chained.headers["set-cookie"].lower()


async def test_session_cookie_is_secure_when_the_public_address_is_https(
    client: AsyncClient, admin_headers: dict, monkeypatch
):
    from app.config import settings

    monkeypatch.setattr(settings, "public_base_url", "https://intel.example")
    resp = await client.post("/api/automation/editor/session", headers={**admin_headers, "X-Forwarded-Proto": "http"})
    assert "secure" in resp.headers["set-cookie"].lower()


async def test_toggle_flip_ends_session(client: AsyncClient, auth_headers: dict, node_red_headers: dict, monkeypatch):
    from app.config import settings

    monkeypatch.setattr(settings, "automation_editor_access", "all_users")
    token = await _session_token(client, auth_headers)
    # Back to admins-only: the cookie is still in Redis but introspect refuses it.
    monkeypatch.setattr(settings, "automation_editor_access", "admins")
    intro = await client.post("/api/automation/editor/introspect", json={"token": token}, headers=node_red_headers)
    assert intro.status_code == 404


async def test_introspect_accepts_a_pat(client: AsyncClient, admin_headers: dict, node_red_headers: dict):
    created = await client.post(
        "/api/tokens", json={"name": "nr-service", "scopes": ["api:read", "api:write"]}, headers=admin_headers
    )
    pat = created.json()["token"]
    intro = await client.post("/api/automation/editor/introspect", json={"token": pat}, headers=node_red_headers)
    assert intro.status_code == 200
    assert intro.json()["permissions"] == "*"


async def test_introspect_unknown_token_404(client: AsyncClient, node_red_headers: dict):
    intro = await client.post(
        "/api/automation/editor/introspect", json={"token": "nothing-real"}, headers=node_red_headers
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


async def test_a_deploy_changes_the_owner_of_the_tabs_it_changed_only(
    client: AsyncClient, admin_headers: dict, node_red_headers: dict, admin_user: User, test_user: User, outbox_events
):
    """The editor's Deploy saves every tab, so the report names them all; only changed ones change hands."""
    audit = "/api/automation/editor/audit"

    def tabs(mine: str, theirs: str) -> list[dict]:
        return [
            {"tab_id": "mine", "label": "Mine", "content_hash": mine},
            {"tab_id": "theirs", "label": "Theirs", "content_hash": theirs},
        ]

    await client.post(audit, json={"username": test_user.username, "tabs": tabs("a1", "b1")}, headers=node_red_headers)
    before = {f["tab_id"]: f for f in (await client.get("/api/automation/editor/flows", headers=admin_headers)).json()}

    # The admin edits one tab and deploys: both tabs are in the report.
    resp = await client.post(
        audit, json={"username": admin_user.username, "tabs": tabs("a2", "b1"), "prune": True}, headers=node_red_headers
    )
    assert resp.json()["changed"] == ["mine"]
    after = {f["tab_id"]: f for f in (await client.get("/api/automation/editor/flows", headers=admin_headers)).json()}
    assert after["mine"]["owner"] == admin_user.username
    assert after["theirs"]["owner"] == test_user.username
    assert after["theirs"]["updated_at"] == before["theirs"]["updated_at"]
    assert (await outbox_events("automation.flow_deployed"))[-1].payload["tabs"] == ["mine"]

    # A new tab in a later deploy belongs to whoever deployed it.
    report = [*tabs("a2", "b1"), {"tab_id": "new", "label": "New", "content_hash": "c1"}]
    await client.post(
        audit, json={"username": test_user.username, "tabs": report, "prune": True}, headers=node_red_headers
    )
    after = {f["tab_id"]: f for f in (await client.get("/api/automation/editor/flows", headers=admin_headers)).json()}
    assert (after["mine"]["owner"], after["theirs"]["owner"], after["new"]["owner"]) == (
        admin_user.username,
        test_user.username,
        test_user.username,
    )


async def test_a_tab_recorded_before_hashes_keeps_its_owner_on_the_next_deploy(
    client: AsyncClient, admin_headers: dict, node_red_headers: dict, admin_user: User, test_user: User
):
    audit = "/api/automation/editor/audit"
    await client.post(
        audit,
        json={"username": test_user.username, "tabs": [{"tab_id": "old", "label": "Old"}]},
        headers=node_red_headers,
    )
    # The runtime's startup sync fills the hash in; a deploy that leaves the tab alone follows.
    tab = {"tab_id": "old", "label": "Old", "content_hash": "h1"}
    await client.post(audit, json={"tabs": [tab], "prune": True}, headers=node_red_headers)
    await client.post(
        audit, json={"username": admin_user.username, "tabs": [tab], "prune": True}, headers=node_red_headers
    )
    (flow,) = (await client.get("/api/automation/editor/flows", headers=admin_headers)).json()
    assert flow["owner"] == test_user.username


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


async def test_audit_refused_for_a_person_named_node_red(client: AsyncClient, db_session: AsyncSession):
    """The runtime's name on a non-admin account carries none of the runtime's standing."""
    from app.services.system_user import NODE_RED_USERNAME

    person = User(username=NODE_RED_USERNAME, password_hash=hash_password("x" * 32), role="user")
    db_session.add(person)
    await db_session.flush()
    headers = {"Authorization": f"Bearer {create_access_token(person.id, person.role)}"}
    resp = await client.post("/api/automation/editor/audit", json={"tabs": [], "prune": True}, headers=headers)
    assert resp.status_code == 403


async def test_audit_accepts_the_runtime(client: AsyncClient, node_red_headers: dict):
    resp = await client.post("/api/automation/editor/audit", json={"tabs": []}, headers=node_red_headers)
    assert resp.status_code == 200, resp.text


async def test_a_delete_preview_is_not_reported_as_a_delete(
    client: AsyncClient, node_red_headers: dict, test_feed, monkeypatch
):
    """Only the call that sends the confirmation token back deletes, so only it is the audit event."""
    import json

    from app.services import outbox

    reported = []

    async def record(event_type, **fields):
        reported.append(event_type)

    monkeypatch.setattr(outbox, "emit_event_standalone", record)
    headers = {**node_red_headers, "X-IntelFeed-Flow": "tab-del", "X-IntelFeed-Node": "n1"}
    call = {"tool_name": "delete_feed", "args": {"feed_id": str(test_feed.id)}}
    preview = json.loads((await client.post("/api/tools/execute", json=call, headers=headers)).json()["result"])
    assert preview.get("confirmation_token") and "automation.deleted" not in reported

    call["args"]["confirmation_token"] = preview["confirmation_token"]
    done = await client.post("/api/tools/execute", json=call, headers=headers)
    assert "error" not in done.json()["result"]
    assert reported.count("automation.deleted") == 1


async def test_a_deploy_moves_the_flows_last_change(client: AsyncClient, node_red_headers: dict, admin_user: User):
    from datetime import timedelta

    from app.database import get_db
    from app.main import app
    from app.models.automation_flow import AutomationFlow

    db = await anext(app.dependency_overrides[get_db]())
    old = datetime.now(UTC) - timedelta(days=3)
    db.add(AutomationFlow(tab_id="tab-old", label="before", owner_user_id=admin_user.id, updated_at=old))
    await db.flush()

    body = {"username": None, "tabs": [{"tab_id": "tab-old", "label": "before"}]}
    await client.post("/api/automation/editor/audit", json=body, headers=node_red_headers)
    listed = (await client.get("/api/automation/editor/flows", headers=node_red_headers)).json()
    assert datetime.fromisoformat(listed[0]["updated_at"]) == old  # a sync is not a change

    body = {"username": admin_user.username, "tabs": [{"tab_id": "tab-old", "label": "after"}]}
    await client.post("/api/automation/editor/audit", json=body, headers=node_red_headers)
    listed = (await client.get("/api/automation/editor/flows", headers=node_red_headers)).json()
    assert listed[0]["label"] == "after" and datetime.fromisoformat(listed[0]["updated_at"]) > old


async def test_access_settings_have_labelled_options():
    from app.services.system_settings import SETTING_METADATA

    for key in ("automation_editor_access", "automation_public_links_who"):
        meta = SETTING_METADATA[key]
        assert meta["options"] == ["admins", "all_users"]
        assert meta["option_labels"] == {"admins": "Admins only", "all_users": "All users"}


async def test_the_proxys_gate_passes_only_a_live_editor_session(
    client: AsyncClient, admin_headers: dict, auth_headers: dict, db_session: AsyncSession, admin_user: User
):
    """nginx asks this before any request reaches Node-RED; anyone without a session gets nothing."""
    gate = "/api/automation/editor/gate"

    async def ask(session_id: str | None) -> int:
        headers = {"X-IntelFeed-Automation": session_id} if session_id is not None else {}
        return (await client.get(gate, headers=headers)).status_code

    assert await ask(None) == 401
    assert await ask("") == 401
    assert await ask("made-up-session-id-" + "x" * 24) == 401

    opened = await client.post("/api/automation/editor/session", headers=admin_headers)
    session_id = opened.cookies.get("if_nr") or opened.headers["set-cookie"].split("if_nr=")[1].split(";")[0]
    assert await ask(session_id) == 204
    # A sign-in token is not an editor session: only the cookie's id opens the route.
    assert await ask(admin_headers["Authorization"].split(" ", 1)[1]) == 401

    # The session's user is deactivated: the gate closes at once.
    admin_user.is_active = False
    await db_session.flush()
    assert await ask(session_id) == 401
