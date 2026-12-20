"""The automation activity log: one row per action a flow takes.

The tool, AI run and file endpoints read the X-IntelFeed-Flow and
X-IntelFeed-Node headers and call record_activity (the model's docstring
lists them). A flow's call to any other REST route is not recorded. The
row is written on its own session so it survives whatever happened to the
action's transaction, and recording never breaks the action it describes.
"""

import uuid
from datetime import datetime

import structlog
from sqlalchemy import delete
from sqlalchemy.ext.asyncio import AsyncSession

logger = structlog.get_logger("app.automation_activity")


async def record_activity(
    *,
    flow_id: str | None,
    node_id: str | None = None,
    owner_user_id: uuid.UUID | None = None,
    kind: str,
    name: str,
    status: str = "success",
    error: str | None = None,
    duration_ms: int | None = None,
    entry_id: uuid.UUID | None = None,
) -> None:
    """Write one activity row when a flow is identified; a no-op otherwise."""
    if not flow_id:
        return
    try:
        from app.database import async_session
        from app.models.automation_activity import AutomationActivity

        async with async_session() as db:
            db.add(
                AutomationActivity(
                    flow_id=flow_id[:64],
                    node_id=(node_id or None) and node_id[:64],
                    owner_user_id=owner_user_id,
                    kind=kind,
                    name=name[:100],
                    status=status,
                    error=(error or None) and str(error)[:2000],
                    duration_ms=duration_ms,
                    entry_id=entry_id,
                )
            )
            await db.commit()
    except Exception:
        logger.warning("automation activity write failed", kind=kind, name=name, exc_info=True)


async def prune_activity(db: AsyncSession, cutoff: datetime) -> int:
    """Delete activity rows created before ``cutoff``. The caller commits."""
    from app.models.automation_activity import AutomationActivity

    result = await db.execute(delete(AutomationActivity).where(AutomationActivity.created_at < cutoff))
    return result.rowcount or 0
