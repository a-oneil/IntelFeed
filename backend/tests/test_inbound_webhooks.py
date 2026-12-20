"""Inbound webhooks: management needs editor access; the receiver verifies each request."""

import hashlib
import hmac
import json
import time

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.inbound_webhook import InboundWebhookDelivery
from app.models.outbox_event import OutboxEvent

pytestmark = pytest.mark.asyncio


async def _create(client: AsyncClient, headers: dict, **body) -> dict:
    resp = await client.post("/api/automation/webhooks", json={"name": "test hook", **body}, headers=headers)
    assert resp.status_code == 201, resp.text
    return resp.json()


async def _events(db: AsyncSession, webhook_id: str) -> list[OutboxEvent]:
    rows = await db.execute(
        select(OutboxEvent).where(OutboxEvent.type == "webhook.received", OutboxEvent.subject_id == webhook_id)
    )
    return list(rows.scalars().all())


async def _body(client: AsyncClient, headers: dict, event: OutboxEvent) -> dict:
    """The body of the delivery an event names, read the way a flow reads it."""
    resp = await client.get(f"/api/automation/webhooks/deliveries/{event.payload['delivery_id']}", headers=headers)
    assert resp.status_code == 200, resp.text
    return resp.json()["body"]


class _Settings:
    """Stands in for app.config.settings with chosen values."""

    def __init__(self, **values):
        self.values = values

    def get(self, key: str):
        return self.values.get(key)


async def test_management_needs_editor_access(client: AsyncClient, auth_headers: dict, admin_headers: dict):
    assert (await client.get("/api/automation/webhooks")).status_code == 401
    assert (await client.get("/api/automation/webhooks", headers=auth_headers)).status_code == 403
    denied = await client.post("/api/automation/webhooks", json={"name": "x", "auth_mode": "url"}, headers=auth_headers)
    assert denied.status_code == 403
    assert (await client.get("/api/automation/webhooks", headers=admin_headers)).json() == []


async def test_secret_is_returned_once_and_never_listed(client: AsyncClient, admin_headers: dict):
    made = await _create(client, admin_headers, auth_mode="secret")
    assert made["secret"] and made["path"] == f"/api/hooks/{made['public_id']}"
    listed = (await client.get("/api/automation/webhooks", headers=admin_headers)).json()
    assert [h["id"] for h in listed] == [made["id"]]
    assert "secret" not in listed[0] and "secret_encrypted" not in listed[0]


async def test_secret_mode_accepts_header_or_bearer_and_emits_the_event(
    client: AsyncClient, admin_headers: dict, db_session: AsyncSession
):
    made = await _create(client, admin_headers, auth_mode="secret")
    body = {"alert": "disk full", "host": "db1"}

    assert (await client.post(made["path"], json=body)).status_code == 401
    assert (await client.post(made["path"], json=body, headers={"X-Webhook-Secret": "wrong"})).status_code == 401
    assert await _events(db_session, made["id"]) == []

    ok = await client.post(
        made["path"], json=body, headers={"X-Webhook-Secret": made["secret"], "User-Agent": "siem/1.0"}
    )
    assert ok.status_code == 202 and ok.json() == {"received": True}
    bearer = await client.post(made["path"], json=body, headers={"Authorization": f"Bearer {made['secret']}"})
    assert bearer.status_code == 202

    events = await _events(db_session, made["id"])
    assert len(events) == 2
    event = events[0]
    assert event.audience == "admin" and event.subject_type == "webhook"
    # The event names the delivery and never carries the body.
    assert set(event.payload) == {"webhook_id", "name", "delivery_id", "content_type", "size", "headers"}
    assert event.payload["name"] == "test hook"
    assert event.payload["content_type"] == "application/json"
    assert event.payload["size"] == len(json.dumps(body, separators=(",", ":")))
    assert event.payload["headers"]["user-agent"] == "siem/1.0"

    stored = (await db_session.execute(select(InboundWebhookDelivery))).scalars().all()
    assert len(stored) == 2 and json.loads(stored[0].body) == body

    url = f"/api/automation/webhooks/deliveries/{event.payload['delivery_id']}"
    assert (await client.get(url)).status_code == 401
    fetched = (await client.get(url, headers=admin_headers)).json()
    assert fetched["body"] == body and fetched["name"] == "test hook" and fetched["webhook_id"] == made["id"]
    assert fetched["headers"]["user-agent"] == "siem/1.0" and fetched["size"] == event.payload["size"]
    unknown = "/api/automation/webhooks/deliveries/00000000-0000-0000-0000-000000000000"
    assert (await client.get(unknown, headers=admin_headers)).status_code == 404

    listed = (await client.get("/api/automation/webhooks", headers=admin_headers)).json()[0]
    assert listed["received_count"] == 2 and listed["last_received_at"]


async def test_hmac_mode_checks_the_signature_over_the_raw_body(client: AsyncClient, admin_headers: dict):
    made = await _create(client, admin_headers, auth_mode="hmac")
    assert made["signature_header"] == "X-Hub-Signature-256"
    raw = json.dumps({"action": "opened"}).encode()
    digest = hmac.new(made["secret"].encode(), raw, hashlib.sha256).hexdigest()
    headers = {"Content-Type": "application/json", "X-GitHub-Event": "issues"}

    signed = {**headers, "X-Hub-Signature-256": f"sha256={digest}"}
    assert (await client.post(made["path"], content=raw, headers=signed)).status_code == 202
    bare = {**headers, "X-Hub-Signature-256": digest}
    assert (await client.post(made["path"], content=raw, headers=bare)).status_code == 202
    # The same signature over a different body fails.
    assert (await client.post(made["path"], content=raw + b" ", headers=signed)).status_code == 401
    assert (await client.post(made["path"], content=raw, headers=headers)).status_code == 401


async def test_slack_mode_checks_signature_and_age(client: AsyncClient, admin_headers: dict, db_session: AsyncSession):
    signing_secret = "slack-signing-secret-for-tests"
    missing = await client.post(
        "/api/automation/webhooks", json={"name": "slack", "auth_mode": "slack"}, headers=admin_headers
    )
    assert missing.status_code == 422
    made = await _create(client, admin_headers, name="slack-rfi", auth_mode="slack", secret=signing_secret)
    assert made["secret"] is None

    raw = b"command=%2Frfi&text=what+is+new+on+APT29&response_url=https%3A%2F%2Fhooks.slack.example%2Fr"

    def sign(timestamp: int) -> dict:
        base = b"v0:" + str(timestamp).encode() + b":" + raw
        return {
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Slack-Request-Timestamp": str(timestamp),
            "X-Slack-Signature": "v0=" + hmac.new(signing_secret.encode(), base, hashlib.sha256).hexdigest(),
        }

    now = int(time.time())
    # Slack shows the response body to the person who ran the command: 200 and empty.
    acked = await client.post(made["path"], content=raw, headers=sign(now))
    assert (acked.status_code, acked.content) == (200, b"")
    # A correctly signed request from ten minutes ago is a replay.
    assert (await client.post(made["path"], content=raw, headers=sign(now - 600))).status_code == 401

    (event,) = await _events(db_session, made["id"])
    body = await _body(client, admin_headers, event)
    assert body["text"] == "what is new on APT29"
    assert body["response_url"] == "https://hooks.slack.example/r"


async def test_slack_url_verification_gets_its_challenge_back(
    client: AsyncClient, admin_headers: dict, db_session: AsyncSession
):
    """Slack's Events API checks a URL once with a challenge; it is answered, not stored."""
    signing_secret = "slack-signing-secret-for-tests"
    made = await _create(client, admin_headers, name="slack-events", auth_mode="slack", secret=signing_secret)
    raw = json.dumps({"type": "url_verification", "challenge": "abc123"}).encode()
    timestamp = str(int(time.time()))
    base = b"v0:" + timestamp.encode() + b":" + raw
    signature = "v0=" + hmac.new(signing_secret.encode(), base, hashlib.sha256).hexdigest()
    headers = {"Content-Type": "application/json", "X-Slack-Request-Timestamp": timestamp}

    unsigned = await client.post(made["path"], content=raw, headers={**headers, "X-Slack-Signature": "v0=00"})
    assert unsigned.status_code == 401
    ok = await client.post(made["path"], content=raw, headers={**headers, "X-Slack-Signature": signature})
    assert ok.status_code == 200 and ok.json() == {"challenge": "abc123"}
    assert await _events(db_session, made["id"]) == []


async def test_secret_mode_accepts_the_gitlab_token_header(client: AsyncClient, admin_headers: dict):
    made = await _create(client, admin_headers, auth_mode="secret")
    assert (await client.post(made["path"], json={}, headers={"X-Gitlab-Token": "wrong"})).status_code == 401
    assert (await client.post(made["path"], json={}, headers={"X-Gitlab-Token": made["secret"]})).status_code == 202


async def test_url_mode_disabled_unknown_and_oversized(client: AsyncClient, admin_headers: dict):
    made = await _create(client, admin_headers, auth_mode="url")
    assert made["secret"] is None
    assert (await client.post(made["path"], content=b"plain text")).status_code == 202
    assert (await client.post("/api/hooks/no-such-webhook", json={})).status_code == 404
    assert (await client.get(made["path"])).status_code in (404, 405)

    # 1 MB is under the default limit of 5 MB.
    assert (await client.post(made["path"], content=b"x" * (1024 * 1024))).status_code == 202

    off = await client.patch(f"/api/automation/webhooks/{made['id']}", json={"enabled": False}, headers=admin_headers)
    assert off.json()["enabled"] is False
    assert (await client.post(made["path"], content=b"x")).status_code == 404

    rotate = await client.post(f"/api/automation/webhooks/{made['id']}/rotate", headers=admin_headers)
    assert rotate.status_code == 400  # a url-mode webhook has no secret to rotate
    assert (await client.delete(f"/api/automation/webhooks/{made['id']}", headers=admin_headers)).status_code == 204
    assert (await client.get("/api/automation/webhooks", headers=admin_headers)).json() == []


async def test_a_body_over_the_size_setting_is_a_413(client: AsyncClient, admin_headers: dict, monkeypatch):
    from app.services import inbound_webhooks as service

    monkeypatch.setattr(service, "settings", _Settings(inbound_webhook_max_body_mb=1))
    made = await _create(client, admin_headers, auth_mode="url")
    assert (await client.post(made["path"], content=b"x" * (1024 * 1024))).status_code == 202
    assert (await client.post(made["path"], content=b"x" * (1024 * 1024 + 1))).status_code == 413

    # The setting is held between 1 and 50 MB, and a missing value means 5.
    megabyte = 1024 * 1024
    for value, expected in ((0, 5), (None, 5), (3, 3), (500, 50), (-2, 1)):
        monkeypatch.setattr(service, "settings", _Settings(inbound_webhook_max_body_mb=value))
        assert service.max_body_bytes() == expected * megabyte, value


async def test_old_deliveries_are_pruned_and_a_deleted_webhook_takes_its_deliveries(
    client: AsyncClient, admin_headers: dict, db_session: AsyncSession
):
    from datetime import UTC, datetime, timedelta

    from sqlalchemy import func, update

    from app.services.inbound_webhooks import prune_deliveries

    made = await _create(client, admin_headers, auth_mode="url")
    for _ in range(3):
        assert (await client.post(made["path"], json={"n": 1})).status_code == 202
    events = await _events(db_session, made["id"])
    old_id = events[0].payload["delivery_id"]
    await db_session.execute(
        update(InboundWebhookDelivery)
        .where(InboundWebhookDelivery.id == old_id)
        .values(received_at=datetime.now(UTC) - timedelta(days=60))
    )

    assert await prune_deliveries(db_session) == 1
    gone = await client.get(f"/api/automation/webhooks/deliveries/{old_id}", headers=admin_headers)
    assert gone.status_code == 404
    count = select(func.count()).select_from(InboundWebhookDelivery)
    assert (await db_session.execute(count)).scalar_one() == 2

    assert (await client.delete(f"/api/automation/webhooks/{made['id']}", headers=admin_headers)).status_code == 204
    db_session.expire_all()
    assert (await db_session.execute(count)).scalar_one() == 0


async def test_rotating_the_secret_retires_the_old_one(client: AsyncClient, admin_headers: dict):
    made = await _create(client, admin_headers, auth_mode="secret")
    rotated = (await client.post(f"/api/automation/webhooks/{made['id']}/rotate", headers=admin_headers)).json()
    assert rotated["secret"] and rotated["secret"] != made["secret"]
    old = await client.post(made["path"], json={}, headers={"X-Webhook-Secret": made["secret"]})
    new = await client.post(made["path"], json={}, headers={"X-Webhook-Secret": rotated["secret"]})
    assert (old.status_code, new.status_code) == (401, 202)


async def test_receiver_works_for_anonymous_callers_in_public_read_only_mode(
    client: AsyncClient, admin_headers: dict, monkeypatch
):
    """The anonymous write lock lets the receiver through and nothing else under /api/hooks."""
    from app.core.public_access import anonymous_write_allowed

    made = await _create(client, admin_headers, auth_mode="url")
    assert anonymous_write_allowed("POST", made["path"])
    assert not anonymous_write_allowed("POST", made["path"] + "/extra")
    assert not anonymous_write_allowed("DELETE", made["path"])
    assert not anonymous_write_allowed("POST", "/api/automation/webhooks")


async def test_receiver_is_rate_limited_by_ip_whatever_bearer_is_sent():
    from starlette.requests import Request

    from app.core.rate_limit import _get_limits, _trusted_identity

    path = "/api/hooks/abc"
    request = Request(
        {
            "type": "http",
            "method": "POST",
            "path": path,
            "headers": [(b"authorization", b"Bearer ift_" + b"z" * 40)],
            "client": ("203.0.113.9", 1234),
        }
    )
    assert await _trusted_identity(request, path) == "ip:203.0.113.9"
    bucket, windows = _get_limits(path, "POST", anonymous=True)
    assert bucket == "inbound_webhooks" and windows == ((120, 60),)


async def test_tools_create_and_list(db_session: AsyncSession, admin_user, test_user):
    from app.tools.inbound_webhooks import _create_inbound_webhook, _list_inbound_webhooks

    assert "error" in await _list_inbound_webhooks(db_session, test_user.id)
    made = await _create_inbound_webhook(db_session, admin_user.id, "from-cli", "hmac")
    assert made["secret"] and made["path"].startswith("/api/hooks/")
    listed = (await _list_inbound_webhooks(db_session, admin_user.id))["webhooks"]
    assert [h["name"] for h in listed] == ["from-cli"] and "secret" not in listed[0]
    assert "auth_mode" in (await _create_inbound_webhook(db_session, admin_user.id, "bad", "nope"))["error"]


async def test_names_are_unique_whatever_their_case(client: AsyncClient, admin_headers: dict, db_session, admin_user):
    from app.tools.inbound_webhooks import _create_inbound_webhook

    first = await _create(client, admin_headers, name="Slack-RFI", auth_mode="url")
    again = await client.post(
        "/api/automation/webhooks", json={"name": "slack-rfi", "auth_mode": "url"}, headers=admin_headers
    )
    assert again.status_code == 409
    assert "already exists" in (await _create_inbound_webhook(db_session, admin_user.id, "SLACK-RFI", "url"))["error"]

    other = await _create(client, admin_headers, name="github", auth_mode="url")
    url = f"/api/automation/webhooks/{other['id']}"
    assert (await client.patch(url, json={"name": "slack-rfi"}, headers=admin_headers)).status_code == 409
    # A webhook keeps its own name, in any case.
    own = await client.patch(
        f"/api/automation/webhooks/{first['id']}", json={"name": "slack-rfi"}, headers=admin_headers
    )
    assert own.status_code == 200 and own.json()["name"] == "slack-rfi"


async def test_a_non_ascii_signature_is_a_401(client: AsyncClient, admin_headers: dict):
    """A header with characters outside ASCII fails verification; it must not crash the comparison."""
    odd = "sha256=caf\u00e9".encode("latin-1")
    hmac_hook = await _create(client, admin_headers, name="h", auth_mode="hmac")
    assert (
        await client.post(hmac_hook["path"], content=b"{}", headers={"X-Hub-Signature-256": odd})
    ).status_code == 401
    secret_hook = await _create(client, admin_headers, name="s", auth_mode="secret")
    assert (await client.post(secret_hook["path"], content=b"{}", headers={"X-Webhook-Secret": odd})).status_code == 401
    slack_hook = await _create(
        client, admin_headers, name="k", auth_mode="slack", secret="slack-signing-secret-for-tests"
    )
    headers = {
        "X-Slack-Request-Timestamp": str(int(time.time())),
        "X-Slack-Signature": "v0=caf\u00e9".encode("latin-1"),
    }
    assert (await client.post(slack_hook["path"], content=b"{}", headers=headers)).status_code == 401
    # A superscript digit passes str.isdigit but is not a timestamp.
    headers = {"X-Slack-Request-Timestamp": "\u00b2".encode("latin-1"), "X-Slack-Signature": "v0=00"}
    assert (await client.post(slack_hook["path"], content=b"{}", headers=headers)).status_code == 401


async def test_nul_characters_and_deep_json_do_not_break_the_receiver(
    client: AsyncClient, admin_headers: dict, db_session: AsyncSession
):
    made = await _create(client, admin_headers, auth_mode="url")
    json_headers = {"Content-Type": "application/json"}
    ok = await client.post(
        made["path"], content=b'{"a\\u0000b": "x\\u0000y", "list": ["\\u0000"]}', headers=json_headers
    )
    assert ok.status_code == 202
    await db_session.flush()
    (event,) = await _events(db_session, made["id"])
    assert await _body(client, admin_headers, event) == {"ab": "xy", "list": [""]}

    # JSON nested too deeply to parse is accepted and read back as text.
    for deep in (b"[" * 200 + b"]" * 200, b"[" * 100_000 + b"]" * 100_000):
        assert (await client.post(made["path"], content=deep, headers=json_headers)).status_code == 202
    events = await _events(db_session, made["id"])
    assert len(events) == 3
    assert await _body(client, admin_headers, events[1]) == {"text": "[" * 200 + "]" * 200}
    assert set(await _body(client, admin_headers, events[2])) == {"text"}


async def test_a_url_webhook_is_capped_per_minute(client: AsyncClient, admin_headers: dict, monkeypatch):
    from app.services import inbound_webhooks as service

    monkeypatch.setattr(service, "URL_MODE_LIMIT", (2, 60))
    made = await _create(client, admin_headers, auth_mode="url")
    codes = [(await client.post(made["path"], content=b"x")).status_code for _ in range(3)]
    assert codes == [202, 202, 429]
    # A webhook with a secret is not capped this way: its sender has proved itself.
    signed = await _create(client, admin_headers, name="signed", auth_mode="secret")
    headers = {"X-Webhook-Secret": signed["secret"]}
    assert [(await client.post(signed["path"], json={}, headers=headers)).status_code for _ in range(3)] == [202] * 3


async def test_a_body_that_is_not_plain_json_is_never_a_500(
    client: AsyncClient, admin_headers: dict, db_session: AsyncSession
):
    made = await _create(client, admin_headers, auth_mode="url")
    post = {"headers": {"Content-Type": "application/json"}}

    # Half of a surrogate pair: valid JSON, but not valid text. It is replaced.
    resp = await client.post(made["path"], content=b'{"a": "x\\ud800y", "\\udc00": 1}', **post)
    assert resp.status_code == 202, resp.text
    await db_session.flush()
    assert await _body(client, admin_headers, (await _events(db_session, made["id"]))[0]) == {"a": "x?y", "?": 1}

    # NaN and Infinity are not JSON: the body is read back as text.
    for body in (b'{"a": NaN}', b'{"a": [1e999]}', b'{"a": -Infinity}'):
        resp = await client.post(made["path"], content=body, **post)
        assert resp.status_code == 202, body
        event = (await _events(db_session, made["id"]))[-1]
        assert await _body(client, admin_headers, event) == {"text": body.decode()}


async def test_a_name_taken_at_the_same_moment_is_a_409(
    client: AsyncClient, admin_headers: dict, db_session: AsyncSession, monkeypatch
):
    """Two creates can both pass the name check; the unique index decides, and the answer is still 409."""
    from app.services import inbound_webhooks as service

    first = await _create(client, admin_headers, name="Pager", auth_mode="url")
    other = await _create(client, admin_headers, name="Other", auth_mode="url")

    async def passes(*_args, **_kwargs):
        return None

    monkeypatch.setattr(service, "ensure_name_free", passes)
    resp = await client.post(
        "/api/automation/webhooks", json={"name": "pager", "auth_mode": "url"}, headers=admin_headers
    )
    assert resp.status_code == 409, resp.text
    resp = await client.patch(f"/api/automation/webhooks/{other['id']}", json={"name": "PAGER"}, headers=admin_headers)
    assert resp.status_code == 409, resp.text

    # The session is still usable and nothing changed.
    listed = (await client.get("/api/automation/webhooks", headers=admin_headers)).json()
    assert sorted(h["name"] for h in listed) == ["Other", "Pager"]
    assert first["id"] in {h["id"] for h in listed}


async def test_deliveries_are_counted_in_the_database(
    client: AsyncClient, admin_headers: dict, db_session: AsyncSession
):
    """The count is added to the stored value, so a stale copy of the row cannot lose one."""
    from sqlalchemy import update

    from app.models.inbound_webhook import InboundWebhook

    made = await _create(client, admin_headers, auth_mode="url")
    # Another delivery, counted by a different request, that this session's copy has not seen.
    await db_session.execute(
        update(InboundWebhook)
        .where(InboundWebhook.public_id == made["public_id"])
        .values(received_count=41)
        .execution_options(synchronize_session=False)
    )
    assert (await client.post(made["path"], json={})).status_code == 202
    listed = (await client.get("/api/automation/webhooks", headers=admin_headers)).json()[0]
    assert listed["received_count"] == 42
