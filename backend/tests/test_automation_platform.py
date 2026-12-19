"""Group 4 of the Node-RED platform: facts, files, activity, strict mode, tools."""

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.automation_activity import AutomationActivity
from app.models.entry import Entry
from app.models.feed import Feed
from app.models.user import User

pytestmark = pytest.mark.asyncio


# ── Facts ─────────────────────────────────────────────────────────────


async def test_entry_facts_shape(client: AsyncClient, auth_headers: dict, test_entry: Entry, test_feed: Feed):
    resp = await client.get(f"/api/automation/entries/{test_entry.id}/facts", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    facts = resp.json()
    assert facts["entry_id"] == str(test_entry.id)
    assert facts["feed"]["id"] == str(test_feed.id)
    assert facts["feed"]["title"] == test_feed.title
    assert facts["is_read"] is False and facts["tags"] == []
    assert "content_text" not in facts

    with_content = (
        await client.get(f"/api/automation/entries/{test_entry.id}/facts?include_content=true", headers=auth_headers)
    ).json()
    assert "content_text" in with_content


async def test_entry_facts_reflect_owner_state(
    client: AsyncClient, auth_headers: dict, test_entry: Entry, db_session: AsyncSession, test_user: User
):
    from app.models.entry_state import UserEntryState

    db_session.add(UserEntryState(user_id=test_user.id, entry_id=test_entry.id, is_read=True, is_starred=True))
    await db_session.flush()
    facts = (await client.get(f"/api/automation/entries/{test_entry.id}/facts", headers=auth_headers)).json()
    assert facts["is_read"] is True and facts["is_starred"] is True


async def test_entry_facts_404(client: AsyncClient, auth_headers: dict):
    resp = await client.get(f"/api/automation/entries/{uuid.uuid4()}/facts", headers=auth_headers)
    assert resp.status_code == 404


async def test_facts_batch(client: AsyncClient, auth_headers: dict, test_entry: Entry):
    resp = await client.post(
        "/api/automation/facts/batch",
        json={"entry_ids": [str(test_entry.id), str(uuid.uuid4())]},
        headers=auth_headers,
    )
    assert resp.status_code == 200
    body = resp.json()
    assert list(body.keys()) == [str(test_entry.id)]


# ── Files ─────────────────────────────────────────────────────────────


def _upload(name: str, data: bytes = b"a,b\n1,2\n"):
    return {"file": (name, data, "application/octet-stream")}


async def test_file_roundtrip(client: AsyncClient, auth_headers: dict, tmp_path, monkeypatch):
    from app.config import settings

    monkeypatch.setattr(settings, "automation_files_dir", str(tmp_path))
    created = await client.post(
        "/api/automation/files",
        files=_upload("report.csv"),
        headers={**auth_headers, "X-IntelFeed-Flow": "tab-9", "X-IntelFeed-Node": "n1"},
    )
    assert created.status_code == 201, created.text
    row = created.json()
    assert row["filename"] == "report.csv"
    assert row["content_type"] == "text/csv"
    assert row["visibility"] == "owner"
    assert row["expires_at"] is not None

    listed = (await client.get("/api/automation/files", headers=auth_headers)).json()
    assert [f["id"] for f in listed] == [row["id"]]

    dl = await client.get(f"/api/automation/files/{row['id']}", headers=auth_headers)
    assert dl.status_code == 200
    assert dl.headers["content-disposition"].startswith("attachment")
    assert dl.headers["x-content-type-options"] == "nosniff"
    assert dl.content == b"a,b\n1,2\n"

    assert (await client.delete(f"/api/automation/files/{row['id']}", headers=auth_headers)).status_code == 204
    assert (await client.get(f"/api/automation/files/{row['id']}", headers=auth_headers)).status_code == 404


async def test_file_type_allowlist(client: AsyncClient, auth_headers: dict, tmp_path, monkeypatch):
    from app.config import settings

    monkeypatch.setattr(settings, "automation_files_dir", str(tmp_path))
    resp = await client.post("/api/automation/files", files=_upload("evil.svg", b"<svg/>"), headers=auth_headers)
    assert resp.status_code == 422


async def test_file_visibility(client: AsyncClient, auth_headers: dict, admin_headers: dict, tmp_path, monkeypatch):
    from app.config import settings

    monkeypatch.setattr(settings, "automation_files_dir", str(tmp_path))
    # Admin uploads an owner-visibility file; the regular user can't see it.
    created = (await client.post("/api/automation/files", files=_upload("mine.csv"), headers=admin_headers)).json()
    assert (await client.get(f"/api/automation/files/{created['id']}", headers=auth_headers)).status_code == 404
    # Shared with all: now they can.
    shared = await client.patch(
        f"/api/automation/files/{created['id']}", json={"visibility": "all"}, headers=admin_headers
    )
    assert shared.status_code == 200
    assert (await client.get(f"/api/automation/files/{created['id']}", headers=auth_headers)).status_code == 200


# ── Tools: strict mode, activity, new tools ──────────────────────────


async def test_strict_mode_maps_tool_error_to_422(client: AsyncClient, auth_headers: dict):
    ok = await client.post(
        "/api/tools/execute",
        json={"tool_name": "no_such_tool", "args": {}},
        headers=auth_headers,
    )
    assert ok.status_code == 200  # the legacy shape: 200 with {"error": …}
    strict = await client.post(
        "/api/tools/execute?strict=1",
        json={"tool_name": "no_such_tool", "args": {}},
        headers=auth_headers,
    )
    assert strict.status_code == 422
    assert strict.json()["error"]["code"] == "tool_failed"


@pytest.mark.committed_db
async def test_flow_header_writes_activity(
    client: AsyncClient, auth_headers: dict, test_entry: Entry, db_session: AsyncSession
):
    resp = await client.post(
        "/api/tools/execute",
        json={"tool_name": "add_tag", "args": {"entry_id": str(test_entry.id), "tag_name": "from-flow"}},
        headers={**auth_headers, "X-IntelFeed-Flow": "tab-7", "X-IntelFeed-Node": "n2"},
    )
    assert resp.status_code == 200, resp.text
    rows = (
        (await db_session.execute(select(AutomationActivity).where(AutomationActivity.flow_id == "tab-7")))
        .scalars()
        .all()
    )
    assert len(rows) == 1
    row = rows[0]
    assert (row.flow_id, row.node_id, row.kind, row.name) == ("tab-7", "n2", "tool", "add_tag")
    assert row.entry_id == test_entry.id and row.status == "success"


async def test_remove_tag_tool(client: AsyncClient, auth_headers: dict, test_entry: Entry):
    add = await client.post(
        "/api/tools/execute",
        json={"tool_name": "add_tag", "args": {"entry_id": str(test_entry.id), "tag_name": "temp"}},
        headers=auth_headers,
    )
    assert "error" not in add.json()["result"]
    removed = await client.post(
        "/api/tools/execute",
        json={"tool_name": "remove_tag", "args": {"entry_id": str(test_entry.id), "tag_name": "temp"}},
        headers=auth_headers,
    )
    assert '"removed": true' in removed.json()["result"]
    again = await client.post(
        "/api/tools/execute",
        json={"tool_name": "remove_tag", "args": {"entry_id": str(test_entry.id), "tag_name": "temp"}},
        headers=auth_headers,
    )
    assert '"not_tagged": true' in again.json()["result"]


async def test_send_webhook_refuses_private_targets(client: AsyncClient, auth_headers: dict):
    resp = await client.post(
        "/api/tools/execute",
        json={"tool_name": "send_webhook", "args": {"url": "http://169.254.169.254/latest/meta-data"}},
        headers=auth_headers,
    )
    assert "Refused to call" in resp.json()["result"]


async def test_send_email_without_smtp_is_an_error(client: AsyncClient, auth_headers: dict):
    resp = await client.post(
        "/api/tools/execute",
        json={"tool_name": "send_email", "args": {"to": ["a@example.com"], "subject": "x", "body": "y"}},
        headers=auth_headers,
    )
    assert "No SMTP server" in resp.json()["result"]
