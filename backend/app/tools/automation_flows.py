"""Flow tools: read, create, change and delete Node-RED flows from the copilot or the CLI.

Every tool talks to Node-RED's admin API as the person who called it: a
short-lived JWT of theirs passes the editor's introspect, so the Flow
Editor Access setting and their role decide, and Node-RED's deploy report
makes them the owner of a tab they create or change.

The tools that change something are mutating, so a copilot call waits for
the user's Confirm. delete_automation_flow uses the two-step confirmation
token every delete tool uses.
"""

import json
import re
import uuid

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.tools import _tool
from app.tools.delete import _make_token, _verify_token

# Node types that only make sense in the editor or that IntelFeed keeps
# private: a tab is created from the label, and flow-built HTTP endpoints
# are not served outside the container.
_REFUSED_TYPES = {
    "tab": "Pass the nodes only; the tab is created from label and info",
    "http in": "Flow-built HTTP endpoints are not reachable from outside; start the flow from an event or a schedule",
    "http response": "Flow-built HTTP endpoints are not reachable from outside",
}

# Node-RED ids: letters, digits, dot, dash and underscore.
_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
# A subflow instance is a node whose type is "subflow:<the subflow's id>".
# Node-RED's node list covers installed modules, not the subflows someone
# built in the editor, so those types are checked against its own flows.
_SUBFLOW_TYPE_RE = re.compile(r"^subflow:([A-Za-z0-9._-]{1,64})$")
# Template ids are "<category>/<name>", as list_automation_templates returns them.
_TEMPLATE_RE = re.compile(r"^[a-z0-9-]+/[a-z0-9-]+$")

# Types a tab environment variable may have. ``cred`` is stored encrypted and
# is not included when a flow is exported.
_ENV_TYPES = frozenset({"str", "num", "bool", "json", "cred", "env"})

_NOT_REACHABLE = "Node-RED is not reachable ({error}); is the node-red container running?"

NO_EDITOR_ACCESS = {"error": "This needs flow editor access (Settings > Users > Flow Editor Access)"}


async def editor_user(db: AsyncSession, user_id: uuid.UUID):
    """The User the call uses the flow editor as, or None when it may not.

    A person: their own row, when Flow Editor Access lets them in. A flow's
    call is always allowed, whoever owns the tab: it acts as the tab's owner
    when the owner may open the editor, and as the node-red account
    otherwise.
    """
    from app.api.automation_editor import may_open_editor
    from app.models.outbox_event import in_flow_call
    from app.models.user import User
    from app.services.system_user import NODE_RED_USERNAME

    user = await db.get(User, user_id)
    if user is not None and may_open_editor(user):
        return user
    if in_flow_call():
        return (
            await db.execute(select(User).where(User.username == NODE_RED_USERNAME, User.role == "admin"))
        ).scalar_one_or_none()
    return None


def _node_red_base() -> str:
    from app.config import settings

    return str(settings.node_red_url).rstrip("/")


async def _editor_token(db: AsyncSession, user_id: uuid.UUID) -> str | dict:
    """A short-lived JWT for the Node-RED admin API, or {'error': …}.

    The JWT is for the user ``editor_user`` returns, and Node-RED records
    that user as the one who made the change.
    """
    from app.core.security import create_access_token

    user = await editor_user(db, user_id)
    if user is None:
        return NO_EDITOR_ACCESS
    return create_access_token(user.id, user.role, user.username)


async def _admin_api(
    db: AsyncSession,
    user_id: uuid.UUID,
    method: str,
    path: str,
    *,
    body: dict | None = None,
    params: dict | None = None,
) -> tuple[int, object] | dict:
    """Call Node-RED's admin API as the caller.

    Returns ``(status, parsed JSON body or None)``, or ``{'error': …}`` when
    the caller may not use the editor or Node-RED can't be reached.
    """
    token = await _editor_token(db, user_id)
    if isinstance(token, dict):
        return token
    headers = {"x-intelfeed-automation": token, "Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.request(
                method,
                f"{_node_red_base()}/automation/{path}",
                headers=headers,
                params=params,
                content=json.dumps(body) if body is not None else None,
            )
    except httpx.HTTPError as e:
        return {"error": _NOT_REACHABLE.format(error=e.__class__.__name__)}
    try:
        parsed = resp.json() if resp.content else None
    except ValueError:
        parsed = None
    return resp.status_code, parsed


async def _installed_types(db: AsyncSession, user_id: uuid.UUID) -> set[str] | dict:
    """Every node type the runtime has installed and enabled, or {'error': …}."""
    out = await _admin_api(db, user_id, "GET", "nodes")
    if isinstance(out, dict):
        return out
    status, sets = out
    if status != 200 or not isinstance(sets, list):
        return {"error": f"Node-RED did not list its node types (HTTP {status})"}
    return {t for s in sets if s.get("enabled", True) for t in s.get("types") or []}


async def _installed_subflows(db: AsyncSession, user_id: uuid.UUID) -> list[dict] | dict:
    """The subflows the runtime holds, as [{id, name}], or {'error': …}.

    A subflow is a reusable block of nodes built in the editor. A tab uses
    one as a single node of type ``subflow:<id>``. It is not an installed
    module, so it never appears in Node-RED's node list.
    """
    out = await _admin_api(db, user_id, "GET", "flows")
    if isinstance(out, dict):
        return out
    status, flows = out
    if status != 200 or not isinstance(flows, list):
        return {"error": f"Node-RED did not list its flows (HTTP {status})"}
    return [
        {"id": str(n.get("id")), "name": str(n.get("name") or "")}
        for n in flows
        if isinstance(n, dict) and n.get("type") == "subflow" and n.get("id")
    ]


async def _check_nodes(db: AsyncSession, user_id: uuid.UUID, nodes: list[dict]) -> dict | None:
    """Why this node list can't be deployed, or None when it can."""
    if not nodes:
        return {"error": "A flow needs at least one node"}
    ids = [str(n.get("id") or "") for n in nodes]
    for node_id in ids:
        if not _ID_RE.match(node_id):
            return {"error": f"Every node needs an id of letters, digits, '.', '-' or '_' (got {node_id!r})"}
    if len(set(ids)) != len(ids):
        return {"error": "Node ids must be unique within the flow"}
    known = set(ids)
    for node in nodes:
        node_type = str(node.get("type") or "")
        if node_type in _REFUSED_TYPES:
            return {"error": _REFUSED_TYPES[node_type]}
        for port in node.get("wires") or []:
            for target in port:
                if str(target) not in known:
                    return {"error": f"Node {node.get('id')} wires to unknown id {target}"}
    installed = await _installed_types(db, user_id)
    if isinstance(installed, dict):
        return installed
    unknown = sorted({str(n.get("type") or "") for n in nodes} - installed)
    # A subflow instance is as deployable as an installed type, as long as
    # the runtime still holds that subflow. Without this, a flow built in
    # the editor cannot be read and written back by these tools at all.
    if any(_SUBFLOW_TYPE_RE.match(t) for t in unknown):
        subflows = await _installed_subflows(db, user_id)
        if isinstance(subflows, dict):
            return subflows
        held = {s["id"] for s in subflows}
        unknown = sorted(t for t in unknown if not ((m := _SUBFLOW_TYPE_RE.match(t)) and m.group(1) in held))
    if unknown:
        return {
            "error": f"Node types not installed in this Node-RED: {', '.join(unknown)}. "
            "list_automation_node_types shows what is available."
        }
    return None


def _fresh_ids(nodes: list[dict], keep: set[str] | None = None) -> list[dict]:
    """The same nodes with new unique ids, and every reference to an old id rewritten.

    Node-RED refuses a flow whose node ids already exist in another tab, so
    a node never keeps the id it was written with. Ids in ``keep`` (the
    nodes a tab already has) stay as they are. A reference is any string
    equal to a replaced id, wherever it sits in a node: wires, link targets,
    catch and status scopes, a config node named in a property.
    """
    keep = keep or set()
    mapping = {str(n["id"]): uuid.uuid4().hex[:16] for n in nodes if str(n["id"]) not in keep}

    def rewrite(value):
        if isinstance(value, str):
            return mapping.get(value, value)
        if isinstance(value, list):
            return [rewrite(v) for v in value]
        if isinstance(value, dict):
            return {k: rewrite(v) for k, v in value.items()}
        return value

    return [{k: rewrite(v) for k, v in node.items() if k != "z"} for node in nodes]


def _check_env(env: list[dict] | None) -> dict | None:
    """Why this environment variable list can't be saved, or None when it can."""
    for var in env or []:
        if not isinstance(var, dict) or not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", str(var.get("name") or "")):
            return {"error": "Each env entry needs a name of letters, digits and '_' (e.g. SLACK_WEBHOOK_URL)"}
        if var.get("type", "str") not in _ENV_TYPES:
            return {"error": f"env type must be one of: {', '.join(sorted(_ENV_TYPES))}"}
    return None


def _refused(status: int, body: object) -> dict:
    detail = ""
    if isinstance(body, dict):
        detail = str(body.get("message") or body.get("error") or "")
    return {"error": f"Node-RED refused the change: HTTP {status} {detail}".strip()}


@_tool(
    name="list_automation_flows",
    description=(
        "The Node-RED flows (tabs) on this instance: tab_id, label, owner (the last person who changed it), "
        "disabled, last change. Needs flow editor access."
    ),
    input_schema={"properties": {}},
)
async def _list_automation_flows(db: AsyncSession, user_id: uuid.UUID) -> dict:
    from app.models.automation_flow import AutomationFlow
    from app.models.user import User

    if await editor_user(db, user_id) is None:
        return NO_EDITOR_ACCESS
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
    description=(
        "One flow as the Node-RED runtime holds it: label, info, disabled and every node with its settings "
        "and wires. Read it before update_automation_flow. Needs flow editor access."
    ),
    input_schema={
        "properties": {"tab_id": {"type": "string", "description": "The tab id from list_automation_flows"}},
        "required": ["tab_id"],
    },
)
async def _get_automation_flow(db: AsyncSession, user_id: uuid.UUID, tab_id: str) -> dict:
    if not _ID_RE.match(tab_id or ""):
        return {"error": "tab_id is not a Node-RED id"}
    out = await _admin_api(db, user_id, "GET", f"flow/{tab_id}")
    if isinstance(out, dict):
        return out
    status, flow = out
    if status != 200 or not isinstance(flow, dict):
        return {"error": f"Flow {tab_id} not found (HTTP {status})"}
    return flow


@_tool(
    name="list_automation_node_types",
    description=(
        "Every node type installed in this Node-RED, grouped by module: the intelfeed-* nodes and the core "
        "nodes (inject, function, switch, change, http request, …). A flow may use only these."
    ),
    input_schema={"properties": {}},
)
async def _list_automation_node_types(db: AsyncSession, user_id: uuid.UUID) -> dict:
    out = await _admin_api(db, user_id, "GET", "nodes")
    if isinstance(out, dict):
        return out
    status, sets = out
    if status != 200 or not isinstance(sets, list):
        return {"error": f"Node-RED did not list its node types (HTTP {status})"}
    modules: dict[str, list[str]] = {}
    for node_set in sets:
        if node_set.get("enabled", True):
            modules.setdefault(str(node_set.get("module") or "node-red"), []).extend(node_set.get("types") or [])
    out = {"modules": {name: sorted(types) for name, types in sorted(modules.items())}}
    # The subflows built in the editor. A tab uses one as a node of type
    # "subflow:<id>", which the flow tools accept like an installed type.
    subflows = await _installed_subflows(db, user_id)
    if not isinstance(subflows, dict):
        out["subflows"] = [
            {"type": f"subflow:{s['id']}", "name": s["name"]}
            for s in sorted(subflows, key=lambda s: (s["name"], s["id"]))
        ]
    return out


@_tool(
    name="list_automation_templates",
    description=(
        "The starter flows shipped with IntelFeed: id, name, category, what each does, node count. "
        "get_automation_template returns one's nodes, a working example of how the intelfeed-* nodes are set up."
    ),
    input_schema={"properties": {}},
)
async def _list_automation_templates(db: AsyncSession, user_id: uuid.UUID) -> dict:
    out = await _admin_api(db, user_id, "GET", "intelfeed-examples")
    if isinstance(out, dict):
        return out
    status, templates = out
    if status != 200 or not isinstance(templates, list):
        return {"error": f"Node-RED did not list its templates (HTTP {status})"}
    return {"templates": templates}


@_tool(
    name="get_automation_template",
    description=(
        "One starter flow's label, info and nodes. Use it as the model for a new flow, or pass its nodes to "
        "propose_automation_flow to add it as it is."
    ),
    input_schema={
        "properties": {
            "template_id": {
                "type": "string",
                "description": "An id from list_automation_templates, e.g. signals/watched-entity-alert",
            }
        },
        "required": ["template_id"],
    },
)
async def _get_automation_template(db: AsyncSession, user_id: uuid.UUID, template_id: str) -> dict:
    if not _TEMPLATE_RE.match(template_id or ""):
        return {"error": "template_id looks like <category>/<name>; list_automation_templates has them"}
    out = await _admin_api(db, user_id, "GET", "intelfeed-examples/flow", params={"id": template_id})
    if isinstance(out, dict):
        return out
    status, template = out
    if status != 200 or not isinstance(template, dict):
        return {"error": f"Template {template_id} not found (HTTP {status})"}
    return template


@_tool(
    name="propose_automation_flow",
    description=(
        "Create a Node-RED flow as a new tab, DISABLED, for the user to review. nodes is the flow's node list "
        "without a tab node: any installed type (list_automation_node_types) except http in / http response; "
        "each node needs an id unique within the list, and wires must name ids in the list. Ids are replaced "
        "with new ones on creation. env sets the tab's environment variables (a template's env goes here). "
        "Returns the new tab_id; update_automation_flow with enabled=true turns it on. The caller becomes "
        "the tab's owner. Needs flow editor access."
    ),
    input_schema={
        "properties": {
            "label": {"type": "string", "description": "The tab's name"},
            "nodes": {"type": "array", "items": {"type": "object"}, "description": "Node objects, no tab node"},
            "info": {"type": "string", "description": "A note shown on the tab: what the flow does (optional)"},
            "env": {
                "type": "array",
                "items": {"type": "object"},
                "description": (
                    "The tab's environment variables, read in nodes as ${NAME} or env.get('NAME'): "
                    "[{name, type, value}] with type str, num, bool, json, cred or env. Put API keys and "
                    "webhook URLs here as type cred, not in node code. Leave value empty for the user to "
                    "fill in the editor (double-click the tab) unless they gave you the value."
                ),
            },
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
    env: list[dict] | None = None,
) -> dict:
    problem = await _check_nodes(db, user_id, nodes) or _check_env(env)
    if problem:
        return problem
    body = {"label": label[:200], "info": info or "", "disabled": True, "nodes": _fresh_ids(nodes), "env": env or []}
    out = await _admin_api(db, user_id, "POST", "flow", body=body)
    if isinstance(out, dict):
        return out
    status, body = out
    if status not in (200, 204):
        return _refused(status, body)
    return {
        "created": True,
        "tab_id": body.get("id") if isinstance(body, dict) else None,
        "label": label[:200],
        "disabled": True,
    }


@_tool(
    name="update_automation_flow",
    description=(
        "Change an existing Node-RED flow: rename it, replace its note, replace its nodes, enable or disable "
        "it, or replace its environment variables. Pass only what changes. nodes replaces the whole node "
        "list, so read the flow with get_automation_flow first and send back every node you want to keep, "
        "with its existing id; a node with any other id is added and given a new id. env replaces the whole "
        "variable list. The change is deployed at once. The caller becomes the tab's owner. Needs flow "
        "editor access."
    ),
    input_schema={
        "properties": {
            "tab_id": {"type": "string", "description": "The tab id from list_automation_flows"},
            "label": {"type": "string", "description": "New name (optional)"},
            "info": {"type": "string", "description": "New note (optional)"},
            "nodes": {"type": "array", "items": {"type": "object"}, "description": "The full new node list (optional)"},
            "enabled": {"type": "boolean", "description": "true turns the flow on, false turns it off (optional)"},
            "env": {
                "type": "array",
                "items": {"type": "object"},
                "description": (
                    "The tab's environment variables, read in nodes as ${NAME} or env.get('NAME'): "
                    "[{name, type, value}] with type str, num, bool, json, cred or env. Put API keys and "
                    "webhook URLs here as type cred, not in node code. Leave value empty for the user to "
                    "fill in the editor (double-click the tab) unless they gave you the value. Optional."
                ),
            },
        },
        "required": ["tab_id"],
    },
    mutating=True,
)
async def _update_automation_flow(
    db: AsyncSession,
    user_id: uuid.UUID,
    tab_id: str,
    label: str | None = None,
    info: str | None = None,
    nodes: list[dict] | None = None,
    enabled: bool | None = None,
    env: list[dict] | None = None,
) -> dict:
    if label is None and info is None and nodes is None and enabled is None and env is None:
        return {"error": "Nothing to change: pass label, info, nodes, enabled or env"}
    problem = _check_env(env)
    if problem:
        return problem
    flow = await _get_automation_flow(db, user_id, tab_id)
    if "error" in flow:
        return flow
    if nodes is not None:
        problem = await _check_nodes(db, user_id, nodes)
        if problem:
            return problem
        existing = {str(n.get("id")) for n in flow.get("nodes") or []}
        flow["nodes"] = [{**n, "z": tab_id} for n in _fresh_ids(nodes, keep=existing)]
    if label is not None:
        flow["label"] = label[:200]
    if info is not None:
        flow["info"] = info
    if enabled is not None:
        flow["disabled"] = not enabled
    if env is not None:
        flow["env"] = env
    out = await _admin_api(db, user_id, "PUT", f"flow/{tab_id}", body=flow)
    if isinstance(out, dict):
        return out
    status, body = out
    if status not in (200, 204):
        return _refused(status, body)
    return {
        "updated": True,
        "tab_id": tab_id,
        "label": flow.get("label"),
        "disabled": bool(flow.get("disabled")),
        "node_count": len(flow.get("nodes") or []),
    }


@_tool(
    name="delete_automation_flow",
    description=(
        "Delete a Node-RED flow (the whole tab and its nodes). REQUIRES user confirmation: the first call "
        "returns a confirmation_token and what will be deleted; only call again with the confirmation_token "
        "after the user explicitly approves. Needs flow editor access."
    ),
    input_schema={
        "properties": {
            "tab_id": {"type": "string", "description": "The tab id from list_automation_flows"},
            "confirmation_token": {"type": "string", "description": "The token the first call returned"},
        },
        "required": ["tab_id"],
    },
    mutating=True,
)
async def _delete_automation_flow(
    db: AsyncSession,
    user_id: uuid.UUID,
    tab_id: str,
    confirmation_token: str | None = None,
) -> dict:
    flow = await _get_automation_flow(db, user_id, tab_id)
    if "error" in flow:
        return flow
    label = str(flow.get("label") or tab_id)
    if not confirmation_token:
        node_count = len(flow.get("nodes") or [])
        return {
            "status": "confirmation_required",
            "message": f"Delete the flow '{label}' and its {node_count} nodes? This cannot be undone.",
            "label": label,
            "confirmation_token": _make_token("automation_flow", tab_id, user_id),
        }
    if not _verify_token(confirmation_token, "automation_flow", tab_id, user_id):
        return {"error": "Invalid or expired confirmation token. Call again without it to get a new one."}
    out = await _admin_api(db, user_id, "DELETE", f"flow/{tab_id}")
    if isinstance(out, dict):
        return out
    status, body = out
    if status not in (200, 204):
        return _refused(status, body)
    return {"deleted": True, "tab_id": tab_id, "label": label}


@_tool(
    name="get_automation_activity",
    description=(
        "What flows did through IntelFeed, newest first: tool calls, AI runs, webhooks, emails, files, each "
        "with its status and error. Use it to check that a flow works. Needs flow editor access."
    ),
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

    if await editor_user(db, user_id) is None:
        return NO_EDITOR_ACCESS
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
