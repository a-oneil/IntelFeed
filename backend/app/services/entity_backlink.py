"""Retro match-scan dispatch for entities whose match surface grew.

Creating an entity fires ``link_new_entity_to_entries`` so it retroactively picks
up articles that already mention it. Adding an alias widens exactly the same
match surface — the autolinker searches name + aliases — so every path that
grows an entity's alias list queues the same scan.

The task itself is idempotent (junction inserts use ON CONFLICT DO NOTHING) and
guarded by a per-entity Redis lock, so overlapping dispatches are harmless.
"""

import logging
import uuid

from app import entity_types

logger = logging.getLogger(__name__)


# The retro scan can only search types the autolinker knows how to match on.
# app.intelligence.autolinker isn't imported here: it pulls in the whole
# model/Redis stack, and this module is imported from API request paths.
_SCANNABLE = entity_types.AUTOLINKABLE


def dispatch_entity_backlink(entity_type: str, entity_id: str | uuid.UUID) -> bool:
    """Queue a Celery task to search existing entries for mentions of an entity.

    Returns whether a scan was queued. Types the autolinker has no match surface
    for (campaign, victim, detection_rule, ...) are skipped here rather than
    queued and failed inside the worker.
    """
    entity_type = entity_types.normalize_entity_type(entity_type)
    if entity_type not in _SCANNABLE:
        logger.debug("No autolinker vocabulary for %s — skipping backlink scan for %s", entity_type, entity_id)
        return False
    try:
        from app.workers.intel_feed_tasks import link_new_entity_to_entries

        link_new_entity_to_entries.apply_async(
            kwargs={"entity_type": entity_type, "entity_id": str(entity_id)},
            countdown=5,  # Small delay to let the transaction commit
        )
        return True
    except Exception:
        logger.warning("Failed to dispatch entity backlink task for %s/%s", entity_type, entity_id, exc_info=True)
        return False


def dispatch_backlink_for_added_aliases(
    entity_type: str,
    entity_id: str | uuid.UUID,
    old_aliases: list[str] | None,
    new_aliases: list[str] | None,
) -> bool:
    """Queue a retro scan iff ``new_aliases`` introduces a name not already present.

    Compared case-insensitively: matching is case-insensitive too, so a re-cased
    alias matches nothing the entity wasn't already matching. Returns whether a
    scan was dispatched.
    """
    old_set = {a.lower() for a in (old_aliases or []) if a}
    added = {a.lower() for a in (new_aliases or []) if a} - old_set
    if not added:
        return False
    if not dispatch_entity_backlink(entity_type, entity_id):
        return False
    logger.info("Aliases added to %s/%s (%s) — queued retro match scan", entity_type, entity_id, sorted(added))
    return True


async def note_aliases_changed(db, entity_type: str, entity_id, old_aliases, new_aliases) -> None:
    """Emit entity.aliases_changed when the alias set actually changed."""
    old_set = {a.lower() for a in (old_aliases or []) if a}
    new_set = {a.lower() for a in (new_aliases or []) if a}
    if old_set == new_set:
        return
    # The created-rows hook (app/models/outbox_hooks.py) announces an alias
    # list changed through the ORM. Whichever of the two runs first marks the
    # entity on the session, so one change is one event.
    from app.models.outbox_hooks import ALIASES_EMITTED, ALIASES_NOTED

    key = (entity_types.normalize_entity_type(entity_type), str(entity_id))
    info = db.sync_session.info if hasattr(db, "sync_session") else db.info
    if key in info.get(ALIASES_EMITTED, ()):
        return
    info.setdefault(ALIASES_NOTED, set()).add(key)
    from app.services.outbox import emit_event

    await emit_event(
        db,
        "entity.aliases_changed",
        subject_type=entity_types.normalize_entity_type(entity_type),
        subject_id=entity_id,
        audience="all",
        payload={
            "added": sorted(a for a in (new_aliases or []) if a and a.lower() not in old_set)[:20],
            "removed": sorted(a for a in (old_aliases or []) if a and a.lower() not in new_set)[:20],
        },
    )
