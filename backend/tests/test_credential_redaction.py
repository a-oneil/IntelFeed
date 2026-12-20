"""Paths that carry a credential are redacted in logs, metrics, events and error reports."""

import uuid

from httpx import AsyncClient


def test_credential_paths_are_redacted():
    from app.core.rate_limit import loggable_path

    assert loggable_path("/api/hooks/AbC123secret") == "/api/hooks/{redacted}"
    assert loggable_path("/api/public/files/tok_en-1") == "/api/public/files/{redacted}"
    assert loggable_path("/api/hooks/") == "/api/hooks/"
    assert loggable_path("/api/entries/123") == "/api/entries/123"


async def test_request_logs_never_hold_a_webhook_address(client: AsyncClient, caplog):
    import logging

    with caplog.at_level(logging.INFO):
        await client.post("/api/hooks/very-secret-address", json={})
        await client.get("/api/public/files/very-secret-token")
    logged = " ".join(str(r.msg) for r in caplog.records)
    assert "very-secret" not in logged
    assert "/api/hooks/{redacted}" in logged and "/api/public/files/{redacted}" in logged


async def test_metrics_label_the_route_not_the_path(client: AsyncClient):
    from prometheus_client import REGISTRY

    marker = f"probe-{uuid.uuid4().hex}"
    await client.post(f"/api/hooks/{marker}", json={})
    await client.get(f"/api/no-such-route/{marker}")

    paths = {
        sample.labels["path"]
        for metric in REGISTRY.collect()
        if metric.name == "intelfeed_http_requests"
        for sample in metric.samples
        if "path" in sample.labels
    }
    assert "/api/hooks/{public_id}" in paths and "unmatched" in paths
    assert not any(marker in p for p in paths)


async def test_rate_limit_event_redacts_the_path(monkeypatch):
    """The ratelimit.hit event and log line name the route prefix, not the webhook address."""
    from starlette.requests import Request

    from app.core import rate_limit

    seen = []

    async def record(key, event_type, payload):
        seen.append((event_type, payload))

    class _Script:
        async def __call__(self, keys, args):
            return (0, 5, 120, 0)

    class _Redis:
        def register_script(self, _source):
            return _Script()

    async def fake_redis():
        return _Redis()

    monkeypatch.setattr(rate_limit, "audit_once", record)
    monkeypatch.setattr("app.services.redis_client.get_redis_bytes", fake_redis)
    request = Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/api/hooks/secret-address",
            "headers": [],
            "query_string": b"",
            "client": ("203.0.113.9", 1),
        }
    )

    async def never(_request):
        raise AssertionError("a refused request must not reach the app")

    response = await rate_limit.RateLimitMiddleware(app=None).dispatch(request, never)
    assert response.status_code == 429
    assert seen == [
        ("ratelimit.hit", {"bucket": "inbound_webhooks", "identity": "ip:203.0.113.9", "path": "/api/hooks/{redacted}"})
    ]


async def test_sentry_events_carry_no_webhook_address_or_link_token():
    from app.main import _sentry_scrub

    event = _sentry_scrub(
        {
            "request": {"url": "https://intel.example/api/hooks/AbC123secret?x=1"},
            "transaction": "/api/public/files/tok_en-1",
        }
    )
    assert event["request"]["url"] == "https://intel.example/api/hooks/{redacted}?x=1"
    assert event["transaction"] == "/api/public/files/{redacted}"
    assert _sentry_scrub({"message": "no request"}) == {"message": "no request"}


async def test_an_unhandled_error_logs_the_redacted_path(caplog):
    import logging

    from starlette.requests import Request

    from app.main import unhandled_exception_handler

    request = Request({"type": "http", "method": "POST", "path": "/api/hooks/very-secret-address", "headers": []})
    with caplog.at_level(logging.ERROR):
        response = await unhandled_exception_handler(request, RuntimeError("boom"))
    assert response.status_code == 500
    logged = " ".join(r.getMessage() for r in caplog.records)
    assert "very-secret" not in logged and "/api/hooks/{redacted}" in logged


async def test_a_refused_anonymous_write_event_redacts_and_caps_the_path(monkeypatch):
    from starlette.requests import Request

    from app.core.public_access import AnonymousWriteLockMiddleware
    from app.core.rate_limit import AUDIT_PATH_MAX_CHARS

    events: list[tuple] = []

    async def record(type, **kwargs):
        events.append((type, kwargs["payload"]))

    monkeypatch.setattr("app.services.outbox.emit_event_standalone", record)

    async def never(_request):
        raise AssertionError("a refused request must not reach the app")

    long_path = "/api/entries/" + "a" * 500
    for path in ("/api/hooks/secret-address", long_path):
        request = Request({"type": "http", "method": "DELETE", "path": path, "headers": [], "query_string": b""})
        response = await AnonymousWriteLockMiddleware(app=None).dispatch(request, never)
        assert response.status_code == 401

    assert events == [
        ("public.write_refused", {"method": "DELETE", "path": "/api/hooks/{redacted}"}),
        ("public.write_refused", {"method": "DELETE", "path": long_path[:AUDIT_PATH_MAX_CHARS]}),
    ]


async def test_sentry_spans_carry_no_webhook_address_or_link_token():
    from app.main import _sentry_scrub_span

    span = _sentry_scrub_span(
        {
            "name": "POST /api/hooks/AbC123secret",
            "attributes": {"url.full": "https://intel.example/api/public/files/tok_en-1", "http.status_code": 404},
        }
    )
    assert span["name"] == "POST /api/hooks/{redacted}"
    assert span["attributes"] == {
        "url.full": "https://intel.example/api/public/files/{redacted}",
        "http.status_code": 404,
    }
    assert _sentry_scrub_span({"name": "db"}) == {"name": "db"}
