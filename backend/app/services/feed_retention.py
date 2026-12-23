"""A feed's retention window: one rule for the nightly delete and for ingest.

The delete removes a feed's entries published before the cutoff. Ingest skips
an item published before the same cutoff, so an article the delete removed is
not stored again on the next fetch while the source still lists it.
"""

from datetime import UTC, datetime, timedelta

from sqlalchemy import exists, or_

from app.models.entry import Entry
from app.models.entry_state import UserEntryState
from app.models.feed import Feed
from app.models.note import Note


def retention_cutoff(feed: Feed, now: datetime | None = None) -> datetime | None:
    """Entries published before this are outside the feed's window. None: keep everything."""
    days = feed.retention_days
    if not isinstance(days, int) or days <= 0:
        return None
    return (now or datetime.now(UTC)) - timedelta(days=days)


def published_before_cutoff(published_at: datetime | None, cutoff: datetime | None) -> bool:
    """True when an item is already outside the window. An undated item never is."""
    if cutoff is None or published_at is None:
        return False
    if published_at.tzinfo is None:
        published_at = published_at.replace(tzinfo=UTC)
    return published_at < cutoff


def kept_by_a_user():
    """SQL condition: some user starred or bookmarked the entry, or it has a note.

    The retention delete leaves these entries in place.
    """
    return or_(
        exists().where(
            UserEntryState.entry_id == Entry.id,
            or_(UserEntryState.is_starred.is_(True), UserEntryState.is_bookmarked.is_(True)),
        ),
        exists().where(Note.entry_id == Entry.id),
    )
