"""Base adapter for feed source types."""

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import urlsplit

# Browsers drop ASCII control characters and spaces around and inside a scheme
# ("java\tscript:" runs), so the check sees the URL the way a browser would.
_URL_NOISE = re.compile(r"[\x00-\x20\x7f]")


def web_url_or_none(url: str | None) -> str | None:
    """``url`` when it is safe to store and render as a link, else None.

    A feed's <link> is attacker-controlled and the SPA renders it as "Open
    original" (and on public share pages), so a javascript: or data: URL there
    is one click from running script. Absolute URLs must be http(s); relative
    ones carry no scheme and pass through unchanged.
    """
    if url is None:
        return None
    try:
        scheme = urlsplit(_URL_NOISE.sub("", url)).scheme.lower()
    except ValueError:
        return None
    return url if scheme in ("", "http", "https") else None


# Feeds fill a missing date with a zero value instead of leaving it out: Hugo
# writes "Mon, 01 Jan 0001" for undated pages, and other generators emit the
# Unix epoch. Year 1 is datetime.min, which asyncpg stores as -infinity, and
# .timestamp() on that fails. Nothing real was published at or before the epoch.
PLACEHOLDER_DATE_CUTOFF = datetime(1970, 1, 1, tzinfo=UTC)


def real_date_or_none(value: datetime | None) -> datetime | None:
    """``value``, or None when it is a feed's placeholder for "no date"."""
    if value is None:
        return None
    aware = value if value.tzinfo else value.replace(tzinfo=UTC)
    return None if aware <= PLACEHOLDER_DATE_CUTOFF else value


class AdapterHTTPError(Exception):
    """An API a feed adapter reads answered with a failure status.

    Adapters raise this instead of returning an empty list, so the fetch is
    counted as a failure and not as "nothing new". The message becomes the
    feed's `last_error`. A plain failure reads "HTTP <status>: ...", the form
    auto-pause recognises as a client error when the status is 4xx. A
    rate-limit answer reads "Rate limited (HTTP <status>): ...": it backs the
    feed off like any error, but is not a sign the source is gone, so it never
    counts toward auto-pause.
    """

    def __init__(self, status_code: int, what: str, *, rate_limited: bool = False):
        self.status_code = status_code
        self.rate_limited = rate_limited
        prefix = f"Rate limited (HTTP {status_code})" if rate_limited else f"HTTP {status_code}"
        super().__init__(f"{prefix}: {what}")


def _header(response, name: str) -> str | None:
    value = response.headers.get(name) if getattr(response, "headers", None) is not None else None
    return value if isinstance(value, str) else None


def github_rate_limited(response) -> bool:
    """GitHub answers 429, or 403 with the quota at zero or a Retry-After, when rate limiting."""
    if response.status_code == 429:
        return True
    if response.status_code != 403:
        return False
    return _header(response, "x-ratelimit-remaining") == "0" or _header(response, "retry-after") is not None


def raise_for_adapter_status(response, what: str, *, rate_limited: bool | None = None) -> None:
    """Raise AdapterHTTPError unless the response is a 200.

    ``rate_limited`` overrides the default rule that only a 429 is a rate limit.
    """
    if response.status_code == 200:
        return
    if rate_limited is None:
        rate_limited = response.status_code == 429
    raise AdapterHTTPError(response.status_code, what, rate_limited=rate_limited)


@dataclass
class ParsedEntry:
    """Normalized entry from any feed type."""

    guid: str
    url: str | None = None
    title: str = "Untitled"
    author: str | None = None
    content_html: str | None = None
    summary: str | None = None
    published_at: datetime | None = None
    metadata: dict = field(default_factory=dict)
    # Primary media attachment (if any)
    media: "ParsedMedia | None" = None
    # Extra attachments — only the Telegram adapter populates this today, when an
    # album of grouped messages collapses into a single entry. Kept as a separate
    # list so existing single-media adapters don't change shape.
    additional_media: list["ParsedMedia"] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.url = web_url_or_none(self.url)
        self.published_at = real_date_or_none(self.published_at)


@dataclass
class ParsedMedia:
    """Media attachment parsed from a feed entry."""

    media_type: str  # audio, video, image, document
    url: str
    mime_type: str | None = None
    file_size: int | None = None
    duration_seconds: int | None = None
    thumbnail_url: str | None = None
    transcript_url: str | None = None
    metadata: dict = field(default_factory=dict)


@dataclass
class ParsedFeedMeta:
    """Feed-level metadata returned after parsing."""

    title: str | None = None
    description: str | None = None
    site_url: str | None = None
    icon_url: str | None = None
    language: str | None = None
    # Podcast show-level metadata
    podcast_author: str | None = None
    podcast_categories: list[str] = field(default_factory=list)
    podcast_explicit: bool = False
    podcast_type: str = "episodic"
    podcast_artwork_url: str | None = None
    # Generic bag for adapter-specific state (e.g. GitHub head SHA)
    extra: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.site_url = web_url_or_none(self.site_url)


class BaseAdapter(ABC):
    """Abstract base for feed source adapters.

    Each adapter knows how to parse a specific feed type and return
    normalized ParsedEntry objects.
    """

    @abstractmethod
    def parse_entries(self, feed_url: str, content: str) -> tuple[ParsedFeedMeta, list[ParsedEntry]]:
        """Parse raw feed content and return (feed_metadata, entries).

        Args:
            feed_url: The URL this content was fetched from.
            content: Raw response body (XML, JSON, etc.).

        Returns:
            Tuple of (feed-level metadata, list of parsed entries).
        """

    @staticmethod
    def detect_feed_type(url: str, content: str) -> str:
        """Detect feed type from URL and content. Returns feed_type string."""
        import feedparser

        if "youtube.com" in url:
            return "youtube"

        parsed = feedparser.parse(content)

        # Check for podcast indicators
        feed = parsed.feed
        if hasattr(feed, "itunes_type") or hasattr(feed, "itunes_author"):
            return "podcast"

        for entry in parsed.entries[:5]:
            for enclosure in getattr(entry, "enclosures", []):
                if enclosure.get("type", "").startswith("audio/"):
                    return "podcast"

        if "atom" in getattr(parsed, "version", "").lower():
            return "atom"

        return "rss"


class ExtendedAdapter(ABC):
    """Base for API-based source adapters that fetch entries directly.

    Unlike BaseAdapter (which parses raw feed text), ExtendedAdapter
    makes its own HTTP requests to external APIs and returns parsed entries.
    """

    @abstractmethod
    async def fetch_entries(
        self, config: dict, since: datetime | None = None
    ) -> tuple[ParsedFeedMeta, list[ParsedEntry]]:
        """Fetch entries from the external source.

        Args:
            config: Adapter-specific configuration from the Feed model.
            since: Only fetch entries newer than this timestamp.

        Returns:
            Tuple of (feed-level metadata, list of parsed entries).
        """

    @abstractmethod
    def get_feed_meta(self, config: dict) -> ParsedFeedMeta:
        """Return feed-level metadata for display without fetching entries."""
