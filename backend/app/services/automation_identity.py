"""Which user a flow's call acts as.

The Node-RED runtime calls IntelFeed with its service token and names the
tab that made the call in the ``X-IntelFeed-Flow`` header. The tab's owner
(the last person who changed it) is who the call is attributed to: the
tags, read state and watches it reads and writes are the owner's, an AI
run is recorded under the owner's name, and the activity log names the
owner.

The owner's role is never checked. Rights come from the calling token: the
``node-red`` account is an admin, so every flow has admin rights and flow
editor access, whoever owns the tab and whatever Flow Editor Access is
set to.

The header is honoured only from the ``node-red`` account. Any other caller
acts as themselves and is not recorded as a flow.
"""

import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.user import User
from app.services.system_user import is_node_red_runtime


def trusted_flow_id(flow_id: str | None, caller: User) -> str | None:
    """The flow header's tab id when the caller is the Node-RED runtime, else None."""
    if not is_node_red_runtime(caller):
        return None
    return (flow_id or "").strip()[:64] or None


async def flow_acting_user(db: AsyncSession, flow_id: str | None, caller: User) -> tuple[User, bool, str | None]:
    """Resolve ``(acting user, admin rights, flow id)`` for one call.

    From the Node-RED runtime with a flow header, the tab's owner acts and
    the flow id is returned for the activity log. Every other call acts as
    the caller, with no flow id. Admin rights are always the caller's.

    The events this call writes are marked as caused by the flow when the
    request is authenticated (``_mark_flow_call`` in app.core.security),
    not here.
    """
    rights = caller.role == "admin"
    flow_id = trusted_flow_id(flow_id, caller)
    if not flow_id:
        return caller, rights, None

    from app.models.automation_flow import AutomationFlow

    flow = (await db.execute(select(AutomationFlow).where(AutomationFlow.tab_id == flow_id))).scalar_one_or_none()
    owner: User | None = None
    if flow is not None and flow.owner_user_id is not None:
        owner = await db.get(User, uuid.UUID(str(flow.owner_user_id)))
        if owner is not None and not owner.is_active:
            owner = None
    return owner or caller, rights, flow_id
