"""Flow tools: how the copilot (and the CLI) reads and proposes Node-RED flows.

propose_automation_flow is mutating, so a copilot call is staged until the
user clicks Confirm — then IntelFeed posts the flow to Node-RED's admin
API, disabled, authenticated as the confirming user (their short-lived JWT
passes the editor's introspect, so the access toggle and their role still
decide, and the deploy audit makes them the tab's owner). The reads cover
the Flows list, one flow's JSON, and the activity log.
"""

import json
import uuid

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.tools import _tool

# Core node types a proposed flow may carry besides the intelfeed- ones.
_CORE_TYPES = frozenset(
    {
        "tab",
        "inject",
        "switch",
        "change",
        "template",
        "link in",
        "link out",
        "join",
        "split",
        "delay",
        "debug",
        "junction",
        "comment",
        "catch",
        "status",
    }
)


def _node_red_base() -> str:
    from app.config import settings

    return str(settings.node_red_url).rstrip("/")


async def _editor_credential(db: AsyncSession, user_id: uuid.UUID) -> tuple[str, object] | dict:
    """A short-lived JWT for the Node-RED admin API, or {'error': …}.

    The editor's introspect resolves it like any session, so the access
    toggle and the caller's role apply, and the deploy is attributed to
    them.
    """
    from app.api.automation_editor import _may_open, editor_mode
    from app.core.security import create_access_token
    from app.models.user import User

    user = await db.get(User, user_id)
    if user is None:
        return {"error": "Caller not found"}
    if not _may_open(user, editor_mode()):
        return {"error": "The flow editor is admin-only on this instance"}
    return create_access_token(user.id, user.role, user.username), user


@_tool(
    name="propose_automation_flow",
    description=(
        "Create a Node-RED automation flow, DISABLED, as a new tab the user can review and enable in the "
        "editor. nodes is the flow's node list (intelfeed-* nodes plus core nodes like inject and switch); "
        "wire ids must reference nodes in the list. The caller becomes the tab's owner. Refused when the "
        "access toggle keeps them out of the editor."
    ),
    input_schema={
        "properties": {
            "label": {"type": "string", "description": "The tab's name"},
            "nodes": {
                "type": "array",
                "items": {"type": "object"},
                "description": "Node objects without a tab node; ids only need to be unique within the list",
            },
            "info": {"type": "string", "description": "A note shown on the tab (optional)"},
        },
        "required": ["label", "nodes"],
    },
    mutating=True,
)
async def _propose_automation_flow(
    db: AsyncSession,
    user_id: uuid.UUID,
    label: str,
    nodes: list[dict],
    info: str | None = None,
) -> dict:
    if not nodes:
        return {"error": "A flow needs at least one node"}
    ids = {str(n.get("id")) for n in nodes if n.get("id")}
    for node in nodes:
        node_type = str(node.get("type", ""))
        if node_type == "tab":
            return {"error": "Pass the nodes only; the tab is created from label and info"}
        if not (node_type in _CORE_TYPES or node_type.startswith("intelfeed-")):
            return {"error": f"Unknown node type: {node_type}"}
        for port in node.get("wires") or []:
            for target in port:
                if str(target) not in ids:
                    return {"error": f"Node {node.get('id')} wires to unknown id {target}"}

    credential = await _editor_credential(db, user_id)
    if isinstance(credential, dict):
        return credential
    token, _user = credential

    try:
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.post(
                f"{_node_red_base()}/automation/flow",
                headers={"x-intelfeed-automation": token, "Content-Type": "application/json"},
                content=json.dumps({"label": label[:200], "info": info or "", "disabled": True, "nodes": nodes}),
            )
    except httpx.HTTPError as e:
        return {"error": f"Node-RED is not reachable ({e.__class__.__name__}); is the node-red container running?"}
    if resp.status_code not in (200, 204):
        return {"error": f"Node-RED refused the flow: HTTP {resp.status_code} {resp.text[:200]}"}
    body = resp.json() if resp.text else {}
    return {"created": True, "tab_id": body.get("id"), "label": label, "disabled": True}


@_tool(
    name="list_automation_flows",
    description="The Node-RED tabs IntelFeed knows: label, owner (the last editor), enabled state, last change.",
    input_schema={"properties": {}},
)
async def _list_automation_flows(db: AsyncSession, user_id: uuid.UUID) -> dict:
    from app.models.automation_flow import AutomationFlow
    from app.models.user import User

    rows = (
        await db.execute(select(AutomationFlow, User.username).outerjoin(User, User.id == AutomationFlow.owner_user_id))
    ).all()
    return {
        "flows": [
            {
                "tab_id": flow.tab_id,
                "label": flow.label,
                "disabled": flow.disabled,
                "owner": username,
                "updated_at": flow.updated_at.isoformat() if flow.updated_at else None,
            }
            for flow, username in rows
        ]
    }


@_tool(
    name="get_automation_flow",
    description="One flow's nodes, read from the Node-RED runtime. Needs editor access (the toggle applies).",
    input_schema={
        "properties": {"tab_id": {"type": "string", "description": "The tab id from list_automation_flows"}},
        "required": ["tab_id"],
    },
)
async def _get_automation_flow(db: AsyncSession, user_id: uuid.UUID, tab_id: str) -> dict:
    credential = await _editor_credential(db, user_id)
    if isinstance(credential, dict):
        return credential
    token, _user = credential
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.get(
                f"{_node_red_base()}/automation/flow/{tab_id}",
                headers={"x-intelfeed-automation": token},
            )
    except httpx.HTTPError as e:
        return {"error": f"Node-RED is not reachable ({e.__class__.__name__}); is the node-red container running?"}
    if resp.status_code != 200:
        return {"error": f"Flow {tab_id} not found (HTTP {resp.status_code})"}
    return resp.json()


@_tool(
    name="get_automation_activity",
    description="What flows did through IntelFeed, newest first: tool calls, AI runs, webhooks, emails, files.",
    input_schema={
        "properties": {
            "flow_id": {"type": "string", "description": "Limit to one tab (optional)"},
            "status": {"type": "string", "enum": ["success", "error"]},
            "limit": {"type": "integer", "default": 50},
        },
    },
)
async def _get_automation_activity(
    db: AsyncSession,
    user_id: uuid.UUID,
    flow_id: str | None = None,
    status: str | None = None,
    limit: int = 50,
) -> dict:
    from app.models.automation_activity import AutomationActivity

    q = select(AutomationActivity).order_by(AutomationActivity.created_at.desc()).limit(max(1, min(limit, 500)))
    if flow_id:
        q = q.where(AutomationActivity.flow_id == flow_id)
    if status:
        q = q.where(AutomationActivity.status == status)
    rows = (await db.execute(q)).scalars().all()
    return {
        "activity": [
            {
                "flow_id": r.flow_id,
                "node_id": r.node_id,
                "kind": r.kind,
                "name": r.name,
                "status": r.status,
                "error": r.error,
                "duration_ms": r.duration_ms,
                "entry_id": str(r.entry_id) if r.entry_id else None,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in rows
        ]
    }
