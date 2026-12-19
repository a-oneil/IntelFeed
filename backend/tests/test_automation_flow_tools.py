"""The copilot's flow tools: propose, list, read, activity."""

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.user import User
from app.tools.automation_flows import (
    _get_automation_activity,
    _list_automation_flows,
    _propose_automation_flow,
)

pytestmark = pytest.mark.asyncio


class _FakeResponse:
    def __init__(self, status_code=200, body=None):
        self.status_code = status_code
        self._body = body or {}
        self.text = "" if body is None else "x"

    def json(self):
        return self._body


class _FakeClient:
    sent: list[dict] = []

    def __init__(self, *a, **k):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def post(self, url, headers=None, content=None):
        _FakeClient.sent.append({"url": url, "headers": headers, "content": content})
        return _FakeResponse(200, {"id": "tab-new"})

    async def get(self, url, headers=None):
        return _FakeResponse(200, {"id": "tab-new", "nodes": []})


@pytest.fixture
def _fake_node_red(monkeypatch):
    import app.tools.automation_flows as mod

    _FakeClient.sent = []
    monkeypatch.setattr(mod.httpx, "AsyncClient", _FakeClient)
    return _FakeClient


NODES = [
    {"id": "n1", "type": "intelfeed-in", "types": "entry.scored", "wires": [["n2"]]},
    {"id": "n2", "type": "intelfeed-entry", "action": "tag", "value": "hot", "wires": [[]]},
]


async def test_propose_validates_nodes(db_session: AsyncSession, admin_user: User):
    out = await _propose_automation_flow(db_session, admin_user.id, "X", [])
    assert "at least one node" in out["error"]
    out = await _propose_automation_flow(db_session, admin_user.id, "X", [{"id": "t", "type": "tab"}])
    assert "tab is created" in out["error"]
    out = await _propose_automation_flow(db_session, admin_user.id, "X", [{"id": "n1", "type": "function"}])
    assert "Unknown node type" in out["error"]
    out = await _propose_automation_flow(
        db_session, admin_user.id, "X", [{"id": "n1", "type": "inject", "wires": [["ghost"]]}]
    )
    assert "unknown id ghost" in out["error"]


async def test_propose_refused_below_the_toggle(db_session: AsyncSession, test_user: User):
    out = await _propose_automation_flow(db_session, test_user.id, "X", NODES)
    assert "admin-only" in out["error"]


async def test_propose_posts_disabled_with_the_callers_credential(
    db_session: AsyncSession, admin_user: User, _fake_node_red
):
    out = await _propose_automation_flow(db_session, admin_user.id, "Morning run", NODES, info="note")
    assert out == {"created": True, "tab_id": "tab-new", "label": "Morning run", "disabled": True}
    sent = _fake_node_red.sent[0]
    assert sent["url"].endswith("/automation/flow")
    assert sent["headers"]["x-intelfeed-automation"]  # the confirming user's JWT
    import json

    body = json.loads(sent["content"])
    assert body["disabled"] is True and body["label"] == "Morning run" and len(body["nodes"]) == 2


async def test_list_and_activity(db_session: AsyncSession, admin_user: User):
    from app.models.automation_activity import AutomationActivity
    from app.models.automation_flow import AutomationFlow

    db_session.add(AutomationFlow(tab_id="tab-1", label="Briefing", owner_user_id=admin_user.id, disabled=False))
    db_session.add(AutomationActivity(flow_id="tab-1", kind="tool", name="add_tag", status="success"))
    await db_session.flush()

    flows = (await _list_automation_flows(db_session, admin_user.id))["flows"]
    assert flows[0]["label"] == "Briefing" and flows[0]["owner"] == admin_user.username

    activity = (await _get_automation_activity(db_session, admin_user.id, flow_id="tab-1"))["activity"]
    assert activity[0]["name"] == "add_tag"
