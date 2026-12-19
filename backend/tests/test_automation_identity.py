"""A flow's call acts as its tab's owner (docs/automation.md): facts,
attribution and the admin ceiling all follow the owner, not the token."""

import uuid

import pytest
from sqlalchemy import select

from app.models.automation_activity import AutomationActivity
from app.models.automation_flow import AutomationFlow


@pytest.mark.asyncio
async def test_tool_call_attributes_to_tab_owner(client, admin_headers, test_user, db_session):
    flow_id = f"tab{uuid.uuid4().hex[:12]}"
    db_session.add(AutomationFlow(tab_id=flow_id, label="t", owner_user_id=test_user.id))
    await db_session.commit()

    resp = await client.post(
        "/api/tools/execute",
        json={"tool_name": "search_entries", "args": {"query": "anything", "limit": 1}},
        headers={**admin_headers, "X-IntelFeed-Flow": flow_id},
    )
    assert resp.status_code == 200
    row = (
        (await db_session.execute(select(AutomationActivity).where(AutomationActivity.flow_id == flow_id)))
        .scalars()
        .first()
    )
    assert row is not None
    assert row.owner_user_id == test_user.id  # the tab owner, not the admin caller


@pytest.mark.asyncio
async def test_ceiling_blocks_admin_tools_for_user_owned_tab(client, admin_headers, test_user, db_session):
    flow_id = f"tab{uuid.uuid4().hex[:12]}"
    db_session.add(AutomationFlow(tab_id=flow_id, label="t", owner_user_id=test_user.id))
    await db_session.commit()

    # merge_threat_actors is in ADMIN_TOOLS; the tab's owner is a plain
    # user, so the flow call is refused even though the token is an admin's.
    resp = await client.post(
        "/api/tools/execute",
        json={"tool_name": "merge_entities", "args": {}},
        headers={**admin_headers, "X-IntelFeed-Flow": flow_id},
    )
    assert resp.status_code == 403


@pytest.mark.asyncio
async def test_unknown_tab_never_gets_admin_rights(client, admin_headers, db_session):
    resp = await client.post(
        "/api/tools/execute",
        json={"tool_name": "merge_entities", "args": {}},
        headers={**admin_headers, "X-IntelFeed-Flow": f"tab{uuid.uuid4().hex[:12]}"},
    )
    assert resp.status_code == 403
