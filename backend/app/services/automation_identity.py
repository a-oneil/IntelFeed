"""Which user a flow's call acts as.

Endpoints called with the service token and an ``X-IntelFeed-Flow``
header substitute the tab's owner for per-user facts, attribution,
billing and the activity log (docs/automation.md). Rights come from the
calling token, not the owner: the ``node-red`` account is an admin, so
every flow has admin rights in both editor modes. A header never raises
a token's rights — naming an admin's tab gains an ordinary token nothing.
"""

import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.user import User


async def flow_acting_user(db: AsyncSession, flow_id: str | None, fallback: User) -> tuple[User, bool]:
    """Resolve ``(acting user, admin rights)`` for one call.

    Without a flow header the caller acts as themselves. With one, the
    tab's owner acts; admin rights stay the caller's.
    """
    rights = fallback.role == "admin"
    if not flow_id:
        return fallback, rights

    from app.models.automation_flow import AutomationFlow

    flow = (await db.execute(select(AutomationFlow).where(AutomationFlow.tab_id == flow_id))).scalar_one_or_none()
    owner: User | None = None
    if flow is not None and flow.owner_user_id is not None:
        owner = await db.get(User, uuid.UUID(str(flow.owner_user_id)))
        if owner is not None and not owner.is_active:
            owner = None
    if owner is None:
        return fallback, rights
    return owner, rights
