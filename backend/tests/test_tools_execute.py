"""POST /api/tools/execute: strict error mode and the activity row a flow call writes."""

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.automation_activity import AutomationActivity
from app.models.entry import Entry


async def test_strict_mode_maps_tool_error_to_422(client: AsyncClient, auth_headers: dict):
    ok = await client.post(
        "/api/tools/execute",
        json={"tool_name": "no_such_tool", "args": {}},
        headers=auth_headers,
    )
    assert ok.status_code == 200  # without ?strict=1: 200 with {"error": …}
    strict = await client.post(
        "/api/tools/execute?strict=1",
        json={"tool_name": "no_such_tool", "args": {}},
        headers=auth_headers,
    )
    assert strict.status_code == 422
    assert strict.json()["error"]["code"] == "tool_failed"


@pytest.mark.committed_db
async def test_flow_header_writes_activity(
    client: AsyncClient, node_red_headers: dict, test_entry: Entry, db_session: AsyncSession
):
    resp = await client.post(
        "/api/tools/execute",
        json={"tool_name": "add_tag", "args": {"entry_id": str(test_entry.id), "tag_name": "from-flow"}},
        headers={**node_red_headers, "X-IntelFeed-Flow": "tab-7", "X-IntelFeed-Node": "n2"},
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


async def test_a_flows_tool_call_runs_its_ai_as_automation_not_as_the_owner(
    client: AsyncClient, node_red_headers: dict, auth_headers: dict, monkeypatch
):
    """An AI-calling tool run by a flow must not use the tab owner's own provider or allowance."""
    from app.ai.caller import current_caller
    from app.api import tools as tools_api

    seen = []

    async def fake_execute(_db, _name, _args, _user_id):
        seen.append(current_caller.get())
        return "{}"

    monkeypatch.setattr(tools_api, "execute_isolated", fake_execute)
    body = {"tool_name": "search_entries", "args": {"query": "x"}}

    await client.post("/api/tools/execute", json=body, headers={**node_red_headers, "X-IntelFeed-Flow": "tab-9"})
    await client.post("/api/tools/execute", json=body, headers=auth_headers)
    # The flow header from an ordinary account is ignored: that call is the person's own.
    await client.post("/api/tools/execute", json=body, headers={**auth_headers, "X-IntelFeed-Flow": "tab-9"})

    assert seen[0] is not None and seen[0].kind == "automation"
    assert seen[1] is None and seen[2] is None
