"""Who a flow's call acts as (docs/automation.md).

From the Node-RED runtime, a call acts as the tab's owner and keeps the
runtime's admin rights. From any other caller the flow header is ignored.
"""

import uuid

import pytest
from sqlalchemy import select

from app.models.automation_activity import AutomationActivity
from app.models.automation_flow import AutomationFlow


async def _tab(db_session, owner) -> str:
    flow_id = f"tab{uuid.uuid4().hex[:12]}"
    db_session.add(AutomationFlow(tab_id=flow_id, label="t", owner_user_id=owner.id))
    await db_session.commit()
    return flow_id


async def _activity(db_session, flow_id: str) -> list[AutomationActivity]:
    rows = await db_session.execute(select(AutomationActivity).where(AutomationActivity.flow_id == flow_id))
    return list(rows.scalars().all())


@pytest.mark.asyncio
async def test_runtime_call_acts_as_the_tab_owner(client, node_red_headers, test_user, db_session):
    flow_id = await _tab(db_session, test_user)

    resp = await client.post(
        "/api/tools/execute",
        json={"tool_name": "search_entries", "args": {"query": "anything", "limit": 1}},
        headers={**node_red_headers, "X-IntelFeed-Flow": flow_id},
    )
    assert resp.status_code == 200
    rows = await _activity(db_session, flow_id)
    assert len(rows) == 1
    assert rows[0].owner_user_id == test_user.id


@pytest.mark.asyncio
async def test_runtime_keeps_admin_tools_on_a_user_owned_tab(client, node_red_headers, test_user, db_session):
    flow_id = await _tab(db_session, test_user)

    # merge_entities is in ADMIN_TOOLS; the runtime's token is an admin's.
    resp = await client.post(
        "/api/tools/execute",
        json={"tool_name": "merge_entities", "args": {}},
        headers={**node_red_headers, "X-IntelFeed-Flow": flow_id},
    )
    assert resp.status_code != 403, resp.text


@pytest.mark.asyncio
async def test_flow_header_gives_a_user_no_admin_tools(client, auth_headers, admin_user, db_session):
    flow_id = await _tab(db_session, admin_user)

    resp = await client.post(
        "/api/tools/execute",
        json={"tool_name": "merge_entities", "args": {}},
        headers={**auth_headers, "X-IntelFeed-Flow": flow_id},
    )
    assert resp.status_code == 403


@pytest.mark.asyncio
async def test_flow_header_is_ignored_from_anyone_but_the_runtime(
    client, auth_headers, admin_user, test_entry, db_session
):
    """A signed-in person naming someone else's tab still acts as themselves."""
    flow_id = await _tab(db_session, admin_user)

    resp = await client.post(
        "/api/tools/execute",
        json={"tool_name": "add_tag", "args": {"entry_id": str(test_entry.id), "tag_name": "mine"}},
        headers={**auth_headers, "X-IntelFeed-Flow": flow_id},
    )
    assert resp.status_code == 200, resp.text
    # No activity row: the call was not a flow's.
    assert await _activity(db_session, flow_id) == []

    # The tag landed on the caller, and the header does not switch whose facts are read.
    url = f"/api/automation/entries/{test_entry.id}/facts"
    mine = (await client.get(url, headers=auth_headers)).json()
    spoofed = (await client.get(url, headers={**auth_headers, "X-IntelFeed-Flow": flow_id})).json()
    assert "mine" in mine["tags"]
    assert spoofed["tags"] == mine["tags"]


# ── The owner's role is never checked ────────────────────────────────
#
# Flow Editor Access is "admins" by default, so test_user may not open the
# editor. A flow test_user owns still has the node-red account's rights.


@pytest.mark.asyncio
async def test_flow_owned_by_a_non_admin_uses_the_flow_tools(client, node_red_headers, test_user, db_session):
    flow_id = await _tab(db_session, test_user)

    resp = await client.post(
        "/api/tools/execute",
        json={"tool_name": "get_automation_activity", "args": {"flow_id": flow_id}},
        headers={**node_red_headers, "X-IntelFeed-Flow": flow_id},
    )
    assert resp.status_code == 200, resp.text
    assert "activity" in resp.text
    assert "flow editor access" not in resp.text


@pytest.mark.asyncio
async def test_a_person_without_editor_access_is_refused_the_flow_tools(client, auth_headers):
    resp = await client.post(
        "/api/tools/execute",
        json={"tool_name": "get_automation_activity", "args": {}},
        headers=auth_headers,
    )
    assert "flow editor access" in resp.json()["result"]


@pytest.mark.asyncio
async def test_flow_owned_by_a_non_admin_publishes_a_link(
    client, node_red_headers, test_user, db_session, tmp_path, monkeypatch
):
    from app.config import settings

    monkeypatch.setattr(settings, "automation_files_dir", str(tmp_path))
    monkeypatch.setattr(settings, "automation_public_links_enabled", True)
    monkeypatch.setattr(settings, "automation_public_links_who", "admins")
    flow_id = await _tab(db_session, test_user)

    resp = await client.post(
        "/api/automation/files",
        files={"file": ("report.csv", b"a,b\n1,2\n", "application/octet-stream")},
        data={"public_link": "file"},
        headers={**node_red_headers, "X-IntelFeed-Flow": flow_id, "X-IntelFeed-Node": "n1"},
    )
    assert resp.status_code == 201, resp.text


@pytest.mark.asyncio
async def test_flow_owned_by_a_non_admin_attaches_another_users_file(
    test_user, admin_user, db_session, tmp_path, monkeypatch
):
    from app.config import settings
    from app.models.outbox_event import clear_flow_cause, set_flow_cause
    from app.services.automation_files import store_file
    from app.tools.outbound_actions import _load_attachment

    monkeypatch.setattr(settings, "automation_files_dir", str(tmp_path))
    row = await store_file(
        db_session, data=b"a,b\n1,2\n", filename="report.csv", owner_user_id=admin_user.id, flow_id=None, node_id=None
    )

    # A person who does not own the file may not attach it.
    assert "error" in await _load_attachment(db_session, str(row.id), test_user.id)

    set_flow_cause("tab-attach", 0)
    try:
        attachment = await _load_attachment(db_session, str(row.id), test_user.id)
    finally:
        clear_flow_cause()
    assert attachment[0] == "report.csv"
