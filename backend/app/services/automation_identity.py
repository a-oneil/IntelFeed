"""Which user a flow's call acts as.

A Node-RED tab acts with its last editor's rights (docs/automation.md):
endpoints called with the service token and an ``X-IntelFeed-Flow``
header substitute the tab's owner for per-user facts, attribution,
billing and the activity log. The editor-access toggle stays the
ceiling — in ``all_users`` mode a tab never acts with admin rights,
whoever owns it. A header naming an unknown tab falls back to the
calling account with no admin rights: the service token alone must not
be a side door.
"""

import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.user import User


async def flow_acting_user(db: AsyncSession, flow_id: str | None, fallback: User) -> tuple[User, bool]:
    """Resolve ``(acting user, admin rights)`` for one call.

    Without a flow header the caller acts as themselves. With one, the
    tab's owner acts, capped at the toggle's ceiling.
    """
    from app.api.automation_editor import MODE_ALL_USERS, editor_mode

    if not flow_id:
        return fallback, fallback.role == "admin"

    from app.models.automation_flow import AutomationFlow

    flow = (await db.execute(select(AutomationFlow).where(AutomationFlow.tab_id == flow_id))).scalar_one_or_none()
    owner: User | None = None
    if flow is not None and flow.owner_user_id is not None:
        owner = await db.get(User, uuid.UUID(str(flow.owner_user_id)))
        if owner is not None and not owner.is_active:
            owner = None
    if owner is None:
        return fallback, False
    return owner, owner.role == "admin" and editor_mode() != MODE_ALL_USERS
