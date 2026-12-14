"""Story threads API: the articles covering one unfolding story, grouped into one thread.

Read-only over what the sweeper (app.intelligence.story_threads) and the
narrator (app.services.thread_narrative) have already written, plus the
per-analyst writes a story supports like an article does: opening it, and
starring or bookmarking the story itself. Tags and notes on a story live in
the tags and notes routers.
"""

import uuid

from fastapi import APIRouter, Depends, Path, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import AppError
from app.core.security import get_current_user, get_viewer
from app.database import get_db
from app.intelligence import story_threads
from app.models.story_thread import StoryThread, StoryThreadEntry
from app.models.user import User
from app.schemas.thread import (
    NearestThread,
    ThreadBeat,
    ThreadBookmarkResponse,
    ThreadDetail,
    ThreadEntity,
    ThreadListResponse,
    ThreadMember,
    ThreadStarResponse,
    ThreadSummary,
    ThreadYield,
)
from app.services.thread_narrative import collect_members, heuristic_beats

router = APIRouter()


@router.get(
    "",
    response_model=ThreadListResponse,
    summary="List story threads",
    description=(
        "Open story threads, most recently active first. Each row carries the counts a reading "
        "surface needs to fold the pile: unread members, members added since this analyst last "
        "opened it, the score of the best beat (read or not), and every member id so a list view can "
        "absorb them into the thread row. Pass `q` to search titles instead, for a picker that "
        "needs one named story rather than the recent ones. `starred`, `bookmarked` and `tag_id` "
        "keep only the stories this analyst starred, bookmarked or tagged; with any of them set the "
        "status filter defaults to `any`. A visitor gets an empty list for those filters."
    ),
)
async def list_threads(
    status: str | None = Query(
        None, description="open, dormant, closed, or 'any'. Defaults to open, or to any when a per-user filter is set"
    ),
    limit: int = Query(40, ge=1, le=200, description="Maximum threads returned"),
    q: str | None = Query(None, max_length=200, description="Substring match on the thread title"),
    starred: bool | None = Query(None, description="Only stories this analyst has (true) or has not (false) starred"),
    bookmarked: bool | None = Query(
        None, description="Only stories this analyst has (true) or has not (false) bookmarked"
    ),
    tag_id: uuid.UUID | None = Query(None, description="Only stories carrying this tag, as this analyst sees it"),
    user: User = Depends(get_viewer),
    db: AsyncSession = Depends(get_db),
):
    per_user = starred is not None or bookmarked is not None or tag_id is not None
    if status is None:
        status = "any" if per_user else "open"
    rows = await story_threads.list_threads(
        db, user.id, status=status, limit=limit, q=q, starred=starred, bookmarked=bookmarked, tag_id=tag_id
    )
    return ThreadListResponse(threads=[ThreadSummary.from_row(r) for r in rows], total=len(rows))


@router.get(
    "/{slug}",
    response_model=ThreadDetail,
    summary="Read one story thread",
    description=(
        "The thread's spine (one beat per wave of coverage), every member article with its role "
        "(origin, beat, or folded echo), what the story has yielded, and the threads it most "
        "resembles."
    ),
)
async def get_thread(
    slug: str = Path(..., description="Thread slug", examples=["shai-hulud-npm-supply-chain-worm"]),
    user: User = Depends(get_viewer),
    db: AsyncSession = Depends(get_db),
):
    row = await story_threads.get_thread(db, slug, user.id)
    if row is not None and user.is_anonymous:
        shaped = await story_threads.visitor_thread_rows(db, [row])
        row = shaped[0] if shaped else None
    if row is None:
        raise AppError("not_found", f"No story thread with slug '{slug}'", status_code=404)

    thread_id = row["id"]
    members = await story_threads.thread_members(db, thread_id, user.id)
    if user.is_anonymous:
        # The thread tables are read with raw SQL, so the ORM's visitor filter
        # does not apply: a visitor's thread is rebuilt from its visible members
        # only. The stored spine (beats drawn from every member, or written by
        # AI) is replaced by a day-grouped spine over those members, computed
        # here and not stored; the yield counts only those members; nearest
        # threads are left out, because their titles come from their own members.
        shown = set(row["entry_ids"])
        members = [
            {**m, "duplicate_of_entry_id": m["duplicate_of_entry_id"] if m["duplicate_of_entry_id"] in shown else None}
            for m in members
            if m["entry_id"] in shown
        ]
        spine_members = [m for m in await collect_members(db, thread_id) if m["entry_id"] in shown]
        beats = [
            {**beat, "id": uuid.uuid5(thread_id, f"visitor-beat:{beat['position']}")}
            for beat in heuristic_beats(spine_members)
        ]
        yields = await story_threads.thread_yield(db, thread_id, entry_ids=list(shown))
        nearest = []
    else:
        beats = await story_threads.thread_beats(db, thread_id)
        yields = await story_threads.thread_yield(db, thread_id)
        nearest = await story_threads.nearest_threads(db, thread_id)

    if not user.is_anonymous:
        # An article in a feed this reader doesn't follow is never listed for
        # them and can't be marked read, so it never counts as unread: the
        # same rule the thread list applies, or the page and the row disagree.
        from app.services.feed_visibility import subscriptions_enabled, visible_feed_ids_query

        feed_query = visible_feed_ids_query(user.id, enabled=await subscriptions_enabled(db), include_muted=True)
        followed = {row[0] for row in (await db.execute(feed_query)).all()}
        members = [{**m, "is_read": m["is_read"] or m["feed_id"] not in followed} for m in members]
    unread = [m for m in members if not m["is_read"]]
    # Members arrive in publication order; the thread's rank is its best beat,
    # read or not, so the entry reported alongside that score has to be the
    # same one.
    best = max(
        (m for m in members if m["role"] != "echo"),
        key=lambda m: m["priority_raw"] or 0,
        default=None,
    )
    unread_beats = [m for m in unread if m["role"] != "echo"]
    # Newest first among equals, as the list query breaks the tie.
    top_unread = max(
        reversed(unread_beats),
        key=lambda m: m["priority_raw"] or 0,
        default=None,
    )
    last_opened = row.get("last_opened_at")
    summary = ThreadSummary.from_row(
        {
            **row,
            "unread_count": len(unread),
            # A visitor's row already carries its own counts and has no "new" article.
            **(
                {}
                if user.is_anonymous
                else {
                    "unread_beats": len(unread_beats),
                    "top_unread_entry_id": top_unread["entry_id"] if top_unread else None,
                    "top_unread_title": top_unread["title"] if top_unread else None,
                    "top_unread_source": top_unread["source_key"] if top_unread else None,
                    "top_unread_score": top_unread["priority_score"] if top_unread else None,
                }
            ),
            "new_since_opened": 0
            if user.is_anonymous
            else sum(1 for m in members if last_opened is None or (m["added_at"] and m["added_at"] > last_opened)),
            "top_score": (best["priority_score"] or 0) if best else None,
            "top_entry_id": best["entry_id"] if best else None,
            "entry_ids": [m["entry_id"] for m in members],
        }
    )

    return ThreadDetail(
        **summary.model_dump(),
        beats=[
            ThreadBeat(
                id=b["id"],
                position=b["position"],
                occurred_at=b["occurred_at"],
                kind=b["kind"],
                headline=b["headline"],
                body=b["body"],
                lead_entry_id=b["lead_entry_id"],
                entry_ids=[str(e) for e in (b["entry_ids"] or [])],
                collapsed_count=b["collapsed_count"] or 0,
                is_ai=bool(b["is_ai"]),
            )
            for b in beats
        ],
        members=[
            ThreadMember(
                entry_id=m["entry_id"],
                title=m["title"],
                url=m["url"],
                published_at=m["published_at"],
                priority_score=m["priority_score"],
                feed_title=m["feed_title"],
                source=m["source_key"],
                role=m["role"],
                similarity=float(m["similarity"] or 0),
                duplicate_of_entry_id=m["duplicate_of_entry_id"],
                is_read=bool(m["is_read"]),
                added_at=m.get("added_at"),
            )
            for m in members
        ],
        thread_yield=ThreadYield(**{k: int(v or 0) for k, v in yields.items()}),
        nearest=[
            NearestThread(
                slug=n["slug"],
                title=n["title"],
                status=n["status"],
                entry_count=n["entry_count"] or 0,
                similarity=round(float(n["similarity"] or 0), 3),
            )
            for n in nearest
        ],
    )


async def _require_thread(db: AsyncSession, thread_id: uuid.UUID) -> None:
    """404 rather than a foreign-key violation for a thread that is gone.

    Threads are deleted — merged into one another, or pruned when their articles
    age out — so a stale bookmark or an open tab addressing one by id is routine.
    """
    exists = await db.execute(select(StoryThread.id).where(StoryThread.id == thread_id))
    if exists.scalar_one_or_none() is None:
        raise AppError("not_found", f"No story thread with id '{thread_id}'", status_code=404)


@router.post(
    "/{thread_id}/open",
    summary="Stamp a thread as opened",
    description=(
        "Records that this analyst has seen the thread as it currently stands. The 'N new' count "
        "on the thread row is measured from this timestamp."
    ),
)
async def open_thread(
    thread_id: uuid.UUID = Path(..., description="Thread UUID"),
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    await _require_thread(db, thread_id)
    await story_threads.mark_opened(db, thread_id, user.id)
    return {"status": "ok"}


@router.put(
    "/{thread_id}/star",
    response_model=ThreadStarResponse,
    summary="Toggle the star on a story",
    description=(
        "Stars or unstars the story itself for this analyst, like `PUT /entries/{id}/star` does for "
        "an article. Member articles are not starred. 404 for a thread that no longer exists."
    ),
)
async def toggle_thread_star(
    thread_id: uuid.UUID = Path(..., description="Thread UUID"),
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    await _require_thread(db, thread_id)
    return ThreadStarResponse(is_starred=await story_threads.toggle_flag(db, thread_id, user.id, "is_starred"))


@router.put(
    "/{thread_id}/bookmark",
    response_model=ThreadBookmarkResponse,
    summary="Toggle the bookmark on a story",
    description=(
        "Bookmarks or unbookmarks the story itself for this analyst, like `PUT /entries/{id}/bookmark` "
        "does for an article. Member articles are not bookmarked. 404 for a thread that no longer exists."
    ),
)
async def toggle_thread_bookmark(
    thread_id: uuid.UUID = Path(..., description="Thread UUID"),
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    await _require_thread(db, thread_id)
    return ThreadBookmarkResponse(
        is_bookmarked=await story_threads.toggle_flag(db, thread_id, user.id, "is_bookmarked")
    )


@router.get(
    "/{thread_id}/entities",
    response_model=list[ThreadEntity],
    summary="List every entity in a story",
    description=(
        "Every entity linked to any member article of the story (actors, malware, tools, CVEs, "
        "CWEs, techniques, vendors, products, countries, sectors, mitigations, observables), with "
        "`count` = how many members mention it. Sorted by count, then label. A visitor sees only "
        "the members and entities they may read. 404 for a thread that no longer exists."
    ),
)
async def list_thread_entities(
    thread_id: uuid.UUID = Path(..., description="Thread UUID"),
    user: User = Depends(get_viewer),
    db: AsyncSession = Depends(get_db),
):
    await _require_thread(db, thread_id)
    if user.is_anonymous:
        # The membership table is read with raw SQL, outside the visitor
        # filter: a visitor's members are the visible ones only.
        from app.services.public_view import visitor_thread_view

        view = (await visitor_thread_view(db, [thread_id])).get(thread_id)
        if view is None:
            raise AppError("not_found", f"No story thread with id '{thread_id}'", status_code=404)
        entry_ids = list(view["entry_ids"])
    else:
        entry_ids = list(
            (
                await db.execute(select(StoryThreadEntry.entry_id).where(StoryThreadEntry.thread_id == thread_id))
            ).scalars()
        )
    return [ThreadEntity(**e) for e in await story_threads.thread_entities(db, entry_ids)]
