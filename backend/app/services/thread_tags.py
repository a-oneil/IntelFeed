"""Who sees which tag on a story thread.

A story thread carries its own tags, separate from its member articles' tags,
under the same scope rule as `app.services.entry_tags`: a global tag has one
shared `ThreadTag` row per thread (`user_id` NULL) that everyone sees; a
personal tag has one row per (thread, user) that only that user sees. Scope
flips and merges re-home these rows alongside the entry rows (see
`entry_tags.make_tag_global` and friends). Threads are not in the search index,
so nothing here pushes to Meilisearch.
"""

import uuid
from collections.abc import Iterable

from sqlalchemy import ColumnElement, and_, or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.tag import Tag, ThreadTag
from app.services.entry_tags import assignment_owner

ASSIGNMENT_UNIQUE = "uq_thread_tags_thread_tag_user"


def visible_to(user_id: uuid.UUID | str | None) -> ColumnElement[bool]:
    """Filter clause for the `ThreadTag` rows a user can see: global tags'
    shared rows plus their own. Same rule as `entry_tags.visible_to`."""
    shared = and_(
        ThreadTag.user_id.is_(None),
        ThreadTag.tag_id.in_(select(Tag.id).where(Tag.is_global.is_(True))),
    )
    if user_id is None:
        return shared
    return or_(shared, ThreadTag.user_id == uuid.UUID(str(user_id)))


async def ensure_assignment(db: AsyncSession, thread_id: uuid.UUID, tag: Tag, user_id: uuid.UUID | str | None) -> bool:
    """Put `tag` on `thread_id` under the tag's scope rule. True if a row was added."""
    owner = assignment_owner(tag, user_id)
    stmt = (
        pg_insert(ThreadTag)
        .values(id=uuid.uuid4(), thread_id=thread_id, tag_id=tag.id, user_id=owner)
        .on_conflict_do_nothing(constraint=ASSIGNMENT_UNIQUE)
    )
    result = await db.execute(stmt)
    return bool(result.rowcount)


async def add_tags_by_id(
    db: AsyncSession, thread_id: uuid.UUID, tag_ids: Iterable[uuid.UUID], user_id: uuid.UUID | str | None
) -> int:
    """Put the tags with these ids on one thread, as `user_id`. Unknown ids and
    tags the thread already has are skipped. Returns the number added."""
    tag_ids = list(tag_ids)
    if not tag_ids:
        return 0
    added = []
    for tag in (await db.execute(select(Tag).where(Tag.id.in_(tag_ids)))).scalars().all():
        if await ensure_assignment(db, thread_id, tag, user_id):
            added.append(tag)
    await db.flush()
    if added:
        from app.services import analyst_events

        await analyst_events.thread_tagged(db, thread_id, user_id, added)
    return len(added)


async def load_thread_tags(
    db: AsyncSession, thread_ids: Iterable[uuid.UUID], user_id: uuid.UUID | str | None
) -> dict[uuid.UUID, list[dict]]:
    """The tags each thread carries as `user_id` sees them, in one query.

    Same item shape as `entry_tags.load_entry_tags`: `{id, name, color,
    display_as_chip, description, is_global, personal}`, ordered by name.
    """
    ids = list(thread_ids)
    if not ids:
        return {}
    result = await db.execute(
        select(ThreadTag.thread_id, ThreadTag.user_id, Tag)
        .join(Tag, Tag.id == ThreadTag.tag_id)
        .where(ThreadTag.thread_id.in_(ids), visible_to(user_id))
        .order_by(Tag.name)
    )
    by_thread: dict[uuid.UUID, dict[uuid.UUID, dict]] = {}
    for thread_id, owner, tag in result.all():
        tags = by_thread.setdefault(thread_id, {})
        item = tags.get(tag.id)
        if item is None:
            tags[tag.id] = {
                "id": str(tag.id),
                "name": tag.name,
                "color": tag.color,
                "display_as_chip": tag.display_as_chip,
                "description": tag.description,
                "is_global": tag.is_global,
                "personal": owner is not None,
            }
        elif owner is None:
            item["personal"] = False
    return {thread_id: list(tags.values()) for thread_id, tags in by_thread.items()}
