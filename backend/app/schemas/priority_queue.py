"""Priority Queue — the ranked reading queue, entries and story threads in one list.

The queue is not just a sorted entry list: a story covered by eleven outlets is
one row, not eleven, and the thread row ranks by its highest-scoring article, read or not.
Assembling that server-side means every consumer (the reader, the CLI, an agent)
sees the same queue in the same order.
"""

import uuid
from typing import Literal

from pydantic import BaseModel, Field

from app.schemas.entry import EntryResponse
from app.schemas.thread import ThreadSummary


class PriorityQueueRow(BaseModel):
    """One row of the queue: either a single entry or a folded story thread."""

    kind: Literal["entry", "thread"] = Field(description="Which of `entry` / `thread` is populated")
    score: float = Field(
        description=(
            "Rank of this row on the 0–10 priority scale. For an entry it is its stored priority "
            "score; for a thread, the score of its best "
            "beat, read or not. Rows arrive sorted by this score, highest first."
        )
    )
    entry: EntryResponse | None = Field(None, description="Populated when kind is `entry`")
    thread: ThreadSummary | None = Field(None, description="Populated when kind is `thread`")
    absorbed_entry_ids: list[uuid.UUID] = Field(
        default_factory=list,
        description="Thread rows only: members this row stands for, kept out of the queue as standalone entries",
    )
    awaiting_story: bool = Field(
        False,
        description=(
            "Entry rows only: the article hasn't been checked against story threads yet (it is checked within "
            "minutes of being embedded). It may still join a story and fold into that story's row, so an alert "
            "on it can wait for the check."
        ),
    )


class PriorityQueueResponse(BaseModel):
    items: list[PriorityQueueRow]
    next_cursor: str | None = Field(None, description="Pass back as `cursor` for the next page")
    has_more: bool
    radar_threshold: float | None = Field(
        None,
        description=(
            "Score (0–10) an entry must clear to enter the queue. Null when the signal engine is not surfacing, "
            "in which case the queue is every unread entry ranked by score rather than a filtered set."
        ),
    )


class ReadingListRow(BaseModel):
    """One row of the reading list: a single entry, or a story standing for the articles it folded."""

    kind: Literal["entry", "thread"] = Field(description="Which of `entry` / `thread` is populated")
    section: Literal["ranked", "rest"] | None = Field(
        None,
        description=(
            "Priority sort only. `ranked`: the row's score clears the radar threshold. `rest`: a lower-priority "
            "row, an article the queue does not hold or a story under the threshold, listed after the ranked "
            "rows by date. Null under every other sort."
        ),
    )
    score: float | None = Field(
        None,
        description=(
            "The row's score on the 0–10 priority scale, or null when it has none to show. An entry outside "
            "the ranked rows has one only when it clears the radar threshold; a story takes the score of its "
            "best article that is not a re-report, under the same rule."
        ),
    )
    entry: EntryResponse | None = Field(None, description="Populated when kind is `entry`")
    thread: ThreadSummary | None = Field(None, description="Populated when kind is `thread`")
    absorbed_entry_ids: list[uuid.UUID] = Field(
        default_factory=list,
        description="Thread rows only: members this row stands for, kept out of the list as standalone entries",
    )
    awaiting_story: bool = Field(
        False, description="Ranked entry rows only: the article hasn't been checked against story threads yet"
    )


class ReadingListDay(BaseModel):
    """How many rows one day of the priority sort holds, loaded or not."""

    day: str | None = Field(description="Local day, YYYY-MM-DD in the request's `tz`. Null for the rows with no date")
    ranked: int = Field(description="Rows of the day that clear the radar threshold")
    lower: int = Field(description="The day's lower-priority rows")
    total: int = Field(description="Every row of the day. A story counts once; the articles it folds are not counted")


class ReadingListResponse(BaseModel):
    items: list[ReadingListRow]
    next_cursor: str | None = Field(None, description="Pass back as `cursor` for the next page")
    has_more: bool
    radar_threshold: float | None = Field(
        None, description="Score (0–10) an entry must clear to be ranked. Null when the signal engine is not surfacing"
    )
    total: int | None = Field(
        None,
        description=(
            "First page of every sort but priority: how many rows the whole list holds. A story counts once and the "
            "articles it folds are not counted."
        ),
    )
    days: list[ReadingListDay] | None = Field(
        None,
        description=(
            "Priority sort only: one entry for each day whose rows start on this page, with how many rows each "
            "of its two parts holds in all. A day that continues from the previous page is not repeated."
        ),
    )


class UnreadRowsResponse(BaseModel):
    """Unread rows of the reader's main list. A story is one row."""

    total: int = Field(description="Every unread row, undated ones included")
    days: dict[str, int] = Field(
        description="Unread rows per local day, keyed YYYY-MM-DD. A day with none is left out",
        json_schema_extra={"example": {"2026-12-25": 2}},
    )
