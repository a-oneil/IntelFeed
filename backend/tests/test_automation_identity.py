"""A flow's call acts as its tab's owner (docs/automation.md): facts and
attribution follow the owner; admin rights follow the token."""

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
async def test_admin_token_keeps_admin_tools_on_a_user_owned_tab(client, admin_headers, test_user, db_session):
    flow_id = f"tab{uuid.uuid4().hex[:12]}"
    db_session.add(AutomationFlow(tab_id=flow_id, label="t", owner_user_id=test_user.id))
    await db_session.commit()

    # Rights follow the token (the node-red account is an admin), not the
    # tab's owner: merge_entities is in ADMIN_TOOLS and is not refused.
    resp = await client.post(
        "/api/tools/execute",
        json={"tool_name": "merge_entities", "args": {}},
        headers={**admin_headers, "X-IntelFeed-Flow": flow_id},
    )
    assert resp.status_code != 403, resp.text


@pytest.mark.asyncio
async def test_flow_header_never_raises_a_token(client, auth_headers, admin_user, db_session):
    flow_id = f"tab{uuid.uuid4().hex[:12]}"
    db_session.add(AutomationFlow(tab_id=flow_id, label="t", owner_user_id=admin_user.id))
    await db_session.commit()

    # Naming an admin's tab gains an ordinary token nothing.
    resp = await client.post(
        "/api/tools/execute",
        json={"tool_name": "merge_entities", "args": {}},
        headers={**auth_headers, "X-IntelFeed-Flow": flow_id},
    )
    assert resp.status_code == 403
