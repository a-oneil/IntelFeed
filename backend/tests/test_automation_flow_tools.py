"""The flow tools: read, create, change and delete Node-RED flows as the caller."""

import json

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.user import User
from app.tools.automation_flows import (
    _delete_automation_flow,
    _get_automation_activity,
    _get_automation_flow,
    _get_automation_template,
    _list_automation_flows,
    _list_automation_node_types,
    _propose_automation_flow,
    _update_automation_flow,
)

pytestmark = pytest.mark.asyncio

NODE_SETS = [
    {"module": "node-red", "enabled": True, "types": ["inject", "function", "switch", "http request", "http in"]},
    {"module": "node-red-intelfeed", "enabled": True, "types": ["intelfeed-in", "intelfeed-entry"]},
    {"module": "node-red", "enabled": False, "types": ["exec"]},
]

EXISTING = {
    "id": "tab-1",
    "label": "Briefing",
    "disabled": True,
    "info": "",
    "nodes": [{"id": "a1", "type": "inject", "z": "tab-1", "wires": [[]]}],
}


# Node-RED's own flow set: the tabs, their nodes, and the subflows built in
# the editor. A subflow is not an installed module, so "GET nodes" never
# mentions it and a subflow instance has to be checked against this.
FLOWS = [
    {"id": "tab-1", "type": "tab", "label": "Briefing"},
    {"id": "sf-1", "type": "subflow", "name": "Post to Discord"},
    {"id": "a1", "type": "inject", "z": "tab-1", "wires": [[]]},
]


class _FakeResponse:
    def __init__(self, status_code=200, body=None):
        self.status_code = status_code
        self._body = body
        self.content = b"" if body is None else b"x"

    def json(self):
        return self._body


class _FakeNodeRed:
    """Stands in for httpx.AsyncClient and records every admin API call."""

    sent: list[dict] = []

    def __init__(self, *a, **k):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def request(self, method, url, headers=None, params=None, content=None):
        path = url.split("/automation/", 1)[1]
        _FakeNodeRed.sent.append(
            {"method": method, "path": path, "headers": headers, "params": params, "content": content}
        )
        if (method, path) == ("GET", "nodes"):
            return _FakeResponse(200, NODE_SETS)
        if (method, path) == ("GET", "flows"):
            return _FakeResponse(200, json.loads(json.dumps(FLOWS)))
        if (method, path) == ("POST", "flow"):
            return _FakeResponse(200, {"id": "tab-new"})
        if (method, path) == ("GET", "flow/tab-1"):
            return _FakeResponse(200, json.loads(json.dumps(EXISTING)))
        if method in ("PUT", "DELETE") and path == "flow/tab-1":
            return _FakeResponse(204)
        if (method, path) == ("GET", "intelfeed-examples/flow"):
            return _FakeResponse(200, {"id": params["id"], "nodes": []})
        return _FakeResponse(404, {"message": "not found"})


@pytest.fixture
def node_red(monkeypatch):
    import app.tools.automation_flows as mod

    _FakeNodeRed.sent = []
    monkeypatch.setattr(mod.httpx, "AsyncClient", _FakeNodeRed)
    return _FakeNodeRed


def _sent(node_red, method: str) -> dict:
    return next(c for c in node_red.sent if c["method"] == method)


NODES = [
    {"id": "n1", "type": "intelfeed-in", "types": "entry.scored", "wires": [["n2"]]},
    {"id": "n2", "type": "function", "func": "return msg;", "wires": [[]]},
]


async def test_propose_validates_nodes(db_session: AsyncSession, admin_user: User, node_red):
    async def error(nodes):
        return (await _propose_automation_flow(db_session, admin_user.id, "X", nodes))["error"]

    assert "at least one node" in await error([])
    assert "tab is created" in await error([{"id": "t", "type": "tab"}])
    assert "not reachable from outside" in await error([{"id": "h", "type": "http in"}])
    assert "unknown id ghost" in await error([{"id": "n1", "type": "inject", "wires": [["ghost"]]}])
    assert "unique" in await error([{"id": "n1", "type": "inject"}, {"id": "n1", "type": "inject"}])
    assert "needs an id" in await error([{"type": "inject"}])
    # A type the runtime doesn't have, or has disabled, is named in the error.
    assert "no-such-node" in await error([{"id": "n1", "type": "no-such-node"}])
    assert "exec" in await error([{"id": "n1", "type": "exec"}])
    assert not [c for c in node_red.sent if c["method"] == "POST"]


async def test_tools_are_refused_without_editor_access(db_session: AsyncSession, test_user: User, node_red):
    for call in (
        _propose_automation_flow(db_session, test_user.id, "X", NODES),
        _update_automation_flow(db_session, test_user.id, "tab-1", enabled=True),
        _delete_automation_flow(db_session, test_user.id, "tab-1"),
        _get_automation_flow(db_session, test_user.id, "tab-1"),
        _list_automation_node_types(db_session, test_user.id),
        _list_automation_flows(db_session, test_user.id),
        _get_automation_activity(db_session, test_user.id),
    ):
        assert "flow editor access" in (await call)["error"]
    assert node_red.sent == []


async def test_all_users_mode_lets_a_user_in(db_session: AsyncSession, test_user: User, node_red, monkeypatch):
    from app.config import settings

    monkeypatch.setattr(settings, "automation_editor_access", "all_users")
    out = await _propose_automation_flow(db_session, test_user.id, "Mine", NODES)
    assert out["created"] is True


async def test_propose_posts_disabled_with_fresh_ids(db_session: AsyncSession, admin_user: User, node_red):
    out = await _propose_automation_flow(db_session, admin_user.id, "Morning run", NODES, info="note")
    assert out == {"created": True, "tab_id": "tab-new", "label": "Morning run", "disabled": True}
    post = _sent(node_red, "POST")
    assert post["headers"]["x-intelfeed-automation"]  # the caller's own JWT
    body = json.loads(post["content"])
    assert body["disabled"] is True and body["label"] == "Morning run"
    first, second = body["nodes"]
    assert {first["id"], second["id"]}.isdisjoint({"n1", "n2"})
    assert first["wires"] == [[second["id"]]]


async def test_update_enables_and_keeps_the_nodes(db_session: AsyncSession, admin_user: User, node_red):
    out = await _update_automation_flow(db_session, admin_user.id, "tab-1", enabled=True)
    assert out == {"updated": True, "tab_id": "tab-1", "label": "Briefing", "disabled": False, "node_count": 1}
    body = json.loads(_sent(node_red, "PUT")["content"])
    assert body["disabled"] is False and body["nodes"] == EXISTING["nodes"]


async def test_update_replaces_nodes_on_the_same_tab(db_session: AsyncSession, admin_user: User, node_red):
    out = await _update_automation_flow(db_session, admin_user.id, "tab-1", label="Renamed", nodes=NODES)
    assert out["node_count"] == 2 and out["label"] == "Renamed"
    body = json.loads(_sent(node_red, "PUT")["content"])
    # Neither id is on the tab yet, so both are new nodes and get fresh ids.
    first, second = body["nodes"]
    assert {first["id"], second["id"]}.isdisjoint({"n1", "n2"})
    assert first["wires"] == [[second["id"]]]
    assert all(n["z"] == "tab-1" for n in body["nodes"])


async def test_update_keeps_existing_ids_and_refreshes_added_ones(db_session: AsyncSession, admin_user: User, node_red):
    nodes = [
        {"id": "a1", "type": "inject", "wires": [["new"]]},
        {"id": "new", "type": "function", "func": "return msg;", "wires": [[]]},
    ]
    await _update_automation_flow(db_session, admin_user.id, "tab-1", nodes=nodes)
    kept, added = json.loads(_sent(node_red, "PUT")["content"])["nodes"]
    assert kept["id"] == "a1" and added["id"] != "new"
    assert kept["wires"] == [[added["id"]]]


async def test_env_is_set_on_create_and_replaced_on_update(db_session: AsyncSession, admin_user: User, node_red):
    env = [{"name": "SLACK_WEBHOOK_URL", "type": "cred", "value": ""}]
    await _propose_automation_flow(db_session, admin_user.id, "With env", NODES, env=env)
    assert json.loads(_sent(node_red, "POST")["content"])["env"] == env

    await _update_automation_flow(db_session, admin_user.id, "tab-1", env=env)
    assert json.loads(_sent(node_red, "PUT")["content"])["env"] == env

    bad = await _propose_automation_flow(db_session, admin_user.id, "X", NODES, env=[{"name": "bad name"}])
    assert "env entry needs a name" in bad["error"]
    bad = await _update_automation_flow(db_session, admin_user.id, "tab-1", env=[{"name": "A", "type": "secret"}])
    assert "env type" in bad["error"]


async def test_fresh_ids_rewrite_every_reference():
    from app.tools.automation_flows import _fresh_ids

    nodes = [
        {"id": "cfg", "type": "mqtt-broker"},
        {"id": "n1", "type": "mqtt in", "broker": "cfg", "z": "old-tab", "wires": [["n2"]]},
        {"id": "n2", "type": "catch", "scope": ["n1"], "wires": [[]]},
    ]
    cfg, first, second = _fresh_ids(nodes)
    assert first["broker"] == cfg["id"] != "cfg"
    assert first["wires"] == [[second["id"]]] and second["scope"] == [first["id"]]
    assert "z" not in first


async def test_update_needs_a_change_and_a_real_tab(db_session: AsyncSession, admin_user: User, node_red):
    assert "Nothing to change" in (await _update_automation_flow(db_session, admin_user.id, "tab-1"))["error"]
    assert "not found" in (await _update_automation_flow(db_session, admin_user.id, "tab-9", enabled=True))["error"]
    assert "not a Node-RED id" in (await _get_automation_flow(db_session, admin_user.id, "../flows"))["error"]


async def test_delete_is_two_step(db_session: AsyncSession, admin_user: User, node_red):
    first = await _delete_automation_flow(db_session, admin_user.id, "tab-1")
    assert first["status"] == "confirmation_required" and "Briefing" in first["message"]
    assert not [c for c in node_red.sent if c["method"] == "DELETE"]

    bad = await _delete_automation_flow(db_session, admin_user.id, "tab-1", confirmation_token="nope")
    assert "Invalid or expired" in bad["error"]

    done = await _delete_automation_flow(
        db_session, admin_user.id, "tab-1", confirmation_token=first["confirmation_token"]
    )
    assert done == {"deleted": True, "tab_id": "tab-1", "label": "Briefing"}


async def test_a_subflow_instance_is_a_deployable_type(db_session: AsyncSession, admin_user: User, node_red):
    """A flow built in the editor survives a round trip through the tools.

    Its delivery step is one node of type ``subflow:<id>``, which the node
    list never offers, so the type is checked against the runtime's flows.
    """
    nodes = [
        {"id": "n1", "type": "intelfeed-in", "types": "entry.scored", "wires": [["n2"]]},
        {"id": "n2", "type": "subflow:sf-1", "wires": [[]]},
    ]
    out = await _propose_automation_flow(db_session, admin_user.id, "With a subflow", nodes)
    assert out["created"] is True
    # Node ids are replaced; the subflow the type names is left alone.
    assert json.loads(_sent(node_red, "POST")["content"])["nodes"][1]["type"] == "subflow:sf-1"

    gone = [{"id": "n1", "type": "subflow:sf-nope", "wires": [[]]}]
    assert "subflow:sf-nope" in (await _propose_automation_flow(db_session, admin_user.id, "X", gone))["error"]


async def test_node_types_and_templates(db_session: AsyncSession, admin_user: User, node_red):
    out = await _list_automation_node_types(db_session, admin_user.id)
    modules = out["modules"]
    assert modules["node-red-intelfeed"] == ["intelfeed-entry", "intelfeed-in"]
    assert "exec" not in modules["node-red"]
    # The editor's subflows are usable too, so they are listed with them.
    assert out["subflows"] == [{"type": "subflow:sf-1", "name": "Post to Discord"}]

    template = await _get_automation_template(db_session, admin_user.id, "triage/tag-kev")
    assert template["id"] == "triage/tag-kev"
    assert "category" in (await _get_automation_template(db_session, admin_user.id, "../../etc/passwd"))["error"]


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
