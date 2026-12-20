"""Work the default system flows start (node-red/packages/node-red-intelfeed/system/).

These used to be beat jobs. The work itself stays here, next to the data
and the AI queue; Node-RED owns when it runs and what it reacts to. Every
tool is safe to call twice: the summaries and briefs are cached, expiry is
a status check, and a disclosure alerts its watchers once.
"""

import uuid

from sqlalchemy.ext.asyncio import AsyncSession

from app.tools import _tool

#: How long a disclosure is remembered as alerted (Redis key TTL).
_ALERTED_TTL_SECONDS = 14 * 24 * 3600
_ALERTED_PREFIX = "ransomware_alerted:"


async def _queue(task_name: str, **kwargs) -> dict:
    from app.services import engine_switch
    from app.workers.celery_app import celery_app

    if await engine_switch.is_stopped_async():
        return {"error": "The engine is stopped; start it to run this"}
    result = celery_app.send_task(task_name, kwargs=kwargs or None)
    return {"status": "queued", "task_id": str(result.id)}


@_tool(
    name="generate_daily_summary",
    description=(
        "Queue the shared daily summary (reader day dividers, Morning Briefing, read-aloud) for one UTC "
        "day on the AI worker. Cached per day: a repeat call does nothing new unless force is true. "
        "When it finishes, IntelFeed emits daily_summary.generated; read the text with get_daily_summary. "
        "Returns {status: queued, day}."
    ),
    input_schema={
        "properties": {
            "day": {
                "type": "string",
                "default": "yesterday",
                "description": "yesterday, today, or a YYYY-MM-DD date",
            },
            "force": {"type": "boolean", "default": False, "description": "Write it again even if cached"},
        },
    },
    mutating=True,
)
async def _generate_daily_summary(
    db: AsyncSession, user_id: uuid.UUID, day: str = "yesterday", force: bool = False
) -> dict:
    from datetime import date as date_cls

    from app.services.daily_briefing import today_key, yesterday_key

    raw = (day or "yesterday").strip().lower()
    if raw == "yesterday":
        day_key = yesterday_key()
    elif raw == "today":
        day_key = today_key()
    else:
        try:
            day_key = date_cls.fromisoformat(raw).isoformat()
        except ValueError:
            return {"error": f"Invalid day '{day}': use yesterday, today or YYYY-MM-DD"}
    result = await _queue(
        "app.workers.daily_summary_tasks.generate_daily_summaries", day_key=day_key, force=bool(force)
    )
    if "error" not in result:
        result["day"] = day_key
    return result


@_tool(
    name="generate_threat_briefs",
    description=(
        "Queue the two-sentence AI summary for each open Threats and vulnerability row, written from the "
        "articles in its window. Rows whose articles haven't changed keep their cached summary. "
        "Returns {status: queued}."
    ),
    input_schema={
        "properties": {
            "limit": {
                "type": "integer",
                "default": 30,
                "minimum": 1,
                "maximum": 200,
                "description": "Rows per board half to summarize",
            },
        },
    },
    mutating=True,
)
async def _generate_threat_briefs(db: AsyncSession, user_id: uuid.UUID, limit: int = 30) -> dict:
    limit = max(1, min(int(limit), 200))
    return await _queue("app.workers.maintenance.generate_threat_briefs", limit=limit)


@_tool(
    name="expire_requirements",
    description=(
        "Mark active intelligence requirements past their expiry date as expired (each emits "
        "requirement.expired, carrying its owner). Returns {expired: n, requirements: [{id, title, "
        "owner_user_id, owner}]}."
    ),
    input_schema={"properties": {}},
    mutating=True,
)
async def _expire_requirements(db: AsyncSession, user_id: uuid.UUID) -> dict:
    from sqlalchemy import select

    from app.intelligence.requirement_matching import expire_due_requirements
    from app.models.user import User

    rows = await expire_due_requirements(db)
    await db.commit()
    owner_ids = {r.created_by for r in rows if r.created_by}
    names = {}
    if owner_ids:
        names = dict((await db.execute(select(User.id, User.username).where(User.id.in_(owner_ids)))).all())
    return {
        "expired": len(rows),
        "requirements": [
            {
                "id": str(r.id),
                "title": r.title,
                "owner_user_id": str(r.created_by) if r.created_by else None,
                "owner": names.get(r.created_by),
            }
            for r in rows
        ],
    }


@_tool(
    name="alert_disclosure_watchers",
    description=(
        "Find the analysts watching one ransomware leak-site disclosure (its victim, group or sector) "
        "and, unless in_app is false, send each the in-app alert. The in-app alert goes once per "
        "disclosure; a repeat returns already_alerted: true and sends nothing. Returns the disclosure "
        "and the watchers {user_id, username, reason}, so a flow can route them elsewhere too."
    ),
    input_schema={
        "properties": {
            "disclosure_id": {"type": "string", "description": "VictimDisclosure UUID (ransomware.disclosure payload)"},
            "in_app": {
                "type": "boolean",
                "default": True,
                "description": "Send the in-app alert. False only returns the watchers.",
            },
        },
        "required": ["disclosure_id"],
    },
    mutating=True,
)
async def _alert_disclosure_watchers(
    db: AsyncSession, user_id: uuid.UUID, disclosure_id: str, in_app: bool = True
) -> dict:
    from sqlalchemy import select

    from app.intelligence import ransomware_sync
    from app.models.user import User
    from app.services.redis_client import get_redis

    try:
        did = uuid.UUID(str(disclosure_id))
    except ValueError:
        return {"error": f"Not a disclosure id: {disclosure_id}"}
    record = await ransomware_sync.disclosure_alert_record(db, did)
    if record is None:
        return {"error": f"Disclosure {disclosure_id} not found"}
    [(_, reasons)] = await ransomware_sync.disclosure_watchers(db, [record])
    names = {}
    if reasons:
        ids = [uuid.UUID(u) for u in reasons]
        names = {str(k): v for k, v in (await db.execute(select(User.id, User.username).where(User.id.in_(ids)))).all()}
    watchers = [{"user_id": uid, "username": names.get(uid), "reason": why} for uid, why in sorted(reasons.items())]
    out = {"disclosure": record, "watchers": watchers, "sent": 0}
    if not in_app:
        return out
    redis = await get_redis()
    if not await redis.set(f"{_ALERTED_PREFIX}{did}", "1", nx=True, ex=_ALERTED_TTL_SECONDS):
        return {**out, "already_alerted": True}
    for w in watchers:
        ransomware_sync.publish_event(w["user_id"], "ransomware_disclosure", {**record, "reason": w["reason"]})
    out["sent"] = len(watchers)
    return out
