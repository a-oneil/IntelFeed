"""Anti-join predicates over `user_entry_states`.

Every "entries this user hasn't read" count used to be written as
``~Entry.id.in_(select(UserEntryState.entry_id).where(...))``. Postgres does
not flatten ``NOT IN (subquery)`` into an anti-join; it plans a hashed SubPlan,
and once the subquery result outgrows ``work_mem`` (4MB — ~283k read-state
rows on prod exceed it) it degrades to an un-hashed SubPlan that
rescans the materialized id list for every outer row. The widget counts that
depended on it went from milliseconds to minutes, which is what the frontend
saw as `timeout of 15000ms exceeded`.

``NOT EXISTS`` is the correlated form Postgres always flattens into a
(Parallel) Hash Anti Join, so it stays sub-second at any table size. Use these
helpers instead of hand-rolling the subquery.
"""

import uuid
from datetime import timedelta

from sqlalchemy import ColumnElement, or_, select

from app.models.entry import Entry
from app.models.entry_state import UserEntryState

# Entries that arrive already older than this (backdated publish date vs. when we
# first fetched them — e.g. NVD backfilling old CVEs, blogs reposting old content)
# are treated as already-read for the unread views and counts, so they don't sit
# unread at the bottom of the feed. Tunable; promote to a system setting if it
# needs to be UI-editable.
_STALE_ON_ARRIVAL_DAYS = 14


def exclude_stale_on_arrival(query):
    """Drop entries that arrived already older than ``_STALE_ON_ARRIVAL_DAYS``.

    Backdated content (an old ``published_at`` fetched only now) otherwise sinks to
    the bottom of the feed as unread entries nobody scrolls to. We treat
    it as already-read for unread views and counts only — it stays visible when
    Hide-Read is off (sorted by its publish date) and is always reachable via
    search. Entries with no publish date are never considered stale.
    """
    return query.where(
        or_(
            Entry.published_at.is_(None),
            Entry.published_at >= Entry.fetched_at - timedelta(days=_STALE_ON_ARRIVAL_DAYS),
        )
    )


def unread_by_user(user_id: uuid.UUID) -> ColumnElement[bool]:
    """Entries with no `is_read` state row for this user.

    Entries the user has never opened have no `user_entry_states` row at all,
    so "unread" is the absence of a read-flagged row, not `is_read == False`.
    """
    return ~(
        select(UserEntryState.id)
        .where(
            UserEntryState.entry_id == Entry.id,
            UserEntryState.user_id == user_id,
            UserEntryState.is_read.is_(True),
        )
        .exists()
    )


def has_no_state_for_user(user_id: uuid.UUID) -> ColumnElement[bool]:
    """Entries with no `user_entry_states` row for this user at all.

    The insert half of mark-as-read: rows to create, as opposed to update.
    """
    return ~(
        select(UserEntryState.id)
        .where(
            UserEntryState.entry_id == Entry.id,
            UserEntryState.user_id == user_id,
        )
        .exists()
    )
