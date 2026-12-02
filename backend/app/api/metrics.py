"""Prometheus metrics endpoint."""

import ipaddress
import logging

from fastapi import APIRouter, Depends, Request
from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, generate_latest
from prometheus_client.core import CounterMetricFamily, GaugeMetricFamily
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.responses import Response

from app.database import get_db
from app.services.engine_switch import queue_depths

router = APIRouter()
logger = logging.getLogger(__name__)

# Default allowed networks for metrics scraping (loopback + RFC 1918)
_ALLOWED_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
]


def _is_allowed(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return any(ip in net for net in _ALLOWED_NETWORKS)
    except ValueError:
        return False


class _Snapshot:
    """Metrics read from shared state at scrape time, so every api worker
    reports the same numbers. Counters kept in a Celery worker's memory (such
    as ``intelfeed_entries_ingested_total``) never reach this endpoint: the
    api and each worker process have registries of their own."""

    def __init__(self, inserted: int | None, depths: dict[str, int | None]):
        self.inserted = inserted
        self.depths = depths

    def collect(self):
        if self.inserted is not None:
            yield CounterMetricFamily(
                "intelfeed_entries_inserted",
                "Rows inserted into entries, from PostgreSQL's table statistics (resets with them)",
                value=self.inserted,
            )
        queues = GaugeMetricFamily(
            "intelfeed_celery_queue_length", "Tasks waiting in each Celery queue", labels=["queue"]
        )
        for queue, depth in self.depths.items():
            if depth is not None:
                queues.add_metric([queue], depth)
        yield queues


async def _entries_inserted(db: AsyncSession) -> int | None:
    try:
        return await db.scalar(
            text(
                "SELECT n_tup_ins FROM pg_stat_user_tables WHERE relname = 'entries' AND schemaname = current_schema()"
            )
        )
    except SQLAlchemyError:
        logger.warning("Metrics: could not read the entries insert count", exc_info=True)
        return None


@router.get("/metrics")
async def metrics(request: Request, db: AsyncSession = Depends(get_db)):
    """Expose Prometheus metrics for scraping."""
    # The direct peer only: X-Real-IP is whatever the caller sent unless a proxy
    # overwrote it, so it can't vouch for anyone. Scrapers reach api:8000 from
    # inside the compose network; nginx never proxies /metrics.
    client_ip = request.client.host if request.client else None
    if not client_ip or not _is_allowed(client_ip):
        logger.warning("Metrics access denied from %s", client_ip)
        return Response(status_code=403, content="Forbidden")
    scraped = CollectorRegistry(auto_describe=False)
    scraped.register(_Snapshot(await _entries_inserted(db), await queue_depths()))
    return Response(
        content=generate_latest() + generate_latest(scraped),
        media_type=CONTENT_TYPE_LATEST,
    )
