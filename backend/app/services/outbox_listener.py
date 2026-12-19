"""In-process fan-out of Postgres ``NOTIFY outbox`` to the stream endpoints.

One LISTEN connection per API process, created lazily; every open
/api/events/stream connection waits on it instead of polling. If the
connection can't be made or drops, waiters simply time out at their ping
interval and re-query, so the stream degrades to slow polling rather than
breaking.
"""

import asyncio
import logging

from app.config import settings
from app.services.outbox import OUTBOX_CHANNEL

logger = logging.getLogger(__name__)


class _OutboxListener:
    def __init__(self) -> None:
        self._conn = None
        self._lock = asyncio.Lock()
        self._event = asyncio.Event()
        self.version = 0

    def _on_notify(self, *_args) -> None:
        self.version += 1
        self._event.set()

    async def _ensure_connection(self) -> None:
        if self._conn is not None and not self._conn.is_closed():
            return
        async with self._lock:
            if self._conn is not None and not self._conn.is_closed():
                return
            import asyncpg

            conn = await asyncpg.connect(dsn=settings.database_url_sync, timeout=10)
            await conn.add_listener(OUTBOX_CHANNEL, self._on_notify)
            self._conn = conn
            logger.info("outbox listener connected")

    async def wait_for_change(self, known_version: int, timeout: float) -> int:
        """Wait until a notify lands (or the timeout passes); returns the version seen."""
        try:
            await self._ensure_connection()
        except Exception:
            # No LISTEN available: behave as a plain sleep, the caller re-queries.
            logger.debug("outbox listener unavailable; falling back to polling", exc_info=True)
            self._conn = None
            await asyncio.sleep(timeout)
            return self.version
        self._event.clear()
        if self.version != known_version:
            return self.version
        try:
            await asyncio.wait_for(self._event.wait(), timeout)
        except TimeoutError:
            pass
        return self.version


listener = _OutboxListener()
