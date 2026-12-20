"""The SMTP mailer, the test-email endpoint and the send_email tool."""

import json
from unittest.mock import AsyncMock, patch

import aiosmtplib
import pytest
import pytest_asyncio
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.system_setting import SystemSettings
from app.models.user import User
from app.services.mailer import (
    MAX_RECIPIENTS,
    MailError,
    SmtpConfig,
    check_recipients,
    parse_recipients,
    send_mail,
)
from app.services.system_settings import invalidate_cache, update_settings
from app.tools import execute_tool

SMTP = {
    "smtp_host": "mail.example.com",
    "smtp_port": 587,
    "smtp_username": "intelfeed",
    "smtp_password": "hunter2",
    "smtp_from_address": "IntelFeed <alerts@example.com>",
}


def _cfg(**overrides) -> SmtpConfig:
    values = {
        "host": "mail.example.com",
        "port": 587,
        "security": "starttls",
        "username": "intelfeed",
        "password": "hunter2",
        "from_address": "IntelFeed <alerts@example.com>",
    }
    return SmtpConfig(**{**values, **overrides})


class _FakeRedis:
    """The counter calls the hourly limit makes, kept off the dev stack's Redis."""

    def __init__(self):
        self.counts: dict[str, int] = {}
        self.fail = False

    async def incr(self, key):
        if self.fail:
            raise ConnectionError("redis down")
        self.counts[key] = self.counts.get(key, 0) + 1
        return self.counts[key]

    async def decr(self, key):
        self.counts[key] -= 1
        return self.counts[key]

    async def expire(self, key, seconds):
        return True


@pytest.fixture(autouse=True)
def fake_redis(monkeypatch):
    fake = _FakeRedis()

    async def get_fake():
        return fake

    monkeypatch.setattr("app.services.mailer._counter_redis", get_fake)
    return fake


@pytest_asyncio.fixture(autouse=True)
async def _settings_row(db_session: AsyncSession):
    # create_all skips the data migration that seeds the singleton row.
    if await db_session.get(SystemSettings, 1) is None:
        db_session.add(SystemSettings(id=1, settings={}, secrets={}))
        await db_session.flush()
    invalidate_cache()
    yield
    invalidate_cache()


async def _send_email(db: AsyncSession, user: User, **args) -> dict:
    call = {"subject": "Digest", "body": "Two things happened.", **args}
    return json.loads(await execute_tool("send_email", call, db, user.id))


def test_parse_recipients_splits_validates_and_dedupes():
    valid, invalid = parse_recipients("a@example.com; Jane <jane@example.com>, A@example.com, not-an-address")
    assert valid == ["a@example.com", "Jane <jane@example.com>"]
    assert invalid == ["not-an-address"]
    assert parse_recipients(["x@example.com", "y@example.com"]) == (["x@example.com", "y@example.com"], [])
    assert parse_recipients(None) == ([], [])


def test_check_recipients():
    assert check_recipients(["a@example.com"], [], []) is None
    assert check_recipients(["a@example.com"], [], ["nope"]) == "Not a valid email address: nope"
    assert check_recipients([], [], []) == "No recipients: set 'to'"
    many = [f"r{i}@example.com" for i in range(MAX_RECIPIENTS)]
    assert check_recipients(many, [], []) is None
    assert "Too many recipients" in check_recipients(many, ["cc@example.com"], [])


async def test_hourly_limit_stops_sending(fake_redis):
    cfg = _cfg(max_per_hour=2)
    with patch("app.services.mailer.aiosmtplib.send", new_callable=AsyncMock) as send:
        for _ in range(2):
            await send_mail(cfg, to=["soc@example.com"], subject="s", text_body="b")
        with pytest.raises(MailError, match=r"Hourly email limit reached \(2 per hour"):
            await send_mail(cfg, to=["soc@example.com"], subject="s", text_body="b")
    assert send.await_count == 2
    # A refused send does not use up the budget.
    assert list(fake_redis.counts.values()) == [2]


async def test_hourly_limit_sends_when_redis_is_down(fake_redis):
    fake_redis.fail = True
    with patch("app.services.mailer.aiosmtplib.send", new_callable=AsyncMock) as send:
        for _ in range(2):
            await send_mail(_cfg(max_per_hour=1), to=["soc@example.com"], subject="s", text_body="b")
    assert send.await_count == 2


async def test_unencrypted_connection_is_refused(fake_redis):
    with patch("app.services.mailer.aiosmtplib.send", new_callable=AsyncMock) as send:
        with pytest.raises(MailError, match="Connection Security 'none' is not supported"):
            await send_mail(_cfg(security="none", max_per_hour=5), to=["soc@example.com"], subject="s", text_body="b")
    send.assert_not_awaited()
    # Refused before the hourly budget is touched.
    assert fake_redis.counts == {}


async def test_subject_is_one_line():
    with patch("app.services.mailer.aiosmtplib.send", new_callable=AsyncMock) as send:
        await send_mail(_cfg(), to=["soc@example.com"], subject="Bad\nBcc: evil@example.com", text_body="b")
    msg = send.await_args.args[0]
    assert msg["Subject"] == "Bad Bcc: evil@example.com"
    assert msg["Bcc"] is None


async def test_test_email_endpoint(client: AsyncClient, admin_headers: dict, auth_headers: dict, db_session):
    url = "/api/system-settings/email/test"
    r = await client.post(url, json={"to": "me@example.com"}, headers=admin_headers)
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "email_not_configured"

    await update_settings(db_session, SMTP)
    with patch("app.services.mailer.aiosmtplib.send", new_callable=AsyncMock) as send:
        r = await client.post(url, json={"to": "me@example.com"}, headers=admin_headers)
        assert r.status_code == 200, r.text
        send.assert_awaited_once()

        r = await client.post(url, json={"to": "me@example.com, you@example.com"}, headers=admin_headers)
        assert r.status_code == 400
        assert r.json()["error"]["code"] == "invalid_recipient"

        r = await client.post(url, json={"to": "me@example.com"}, headers=auth_headers)
        assert r.status_code == 403
        send.assert_awaited_once()


async def test_test_email_failure_is_a_400_with_the_reason(
    client: AsyncClient, admin_headers: dict, db_session: AsyncSession
):
    await update_settings(db_session, SMTP)
    with patch(
        "app.services.mailer.aiosmtplib.send",
        new_callable=AsyncMock,
        side_effect=aiosmtplib.SMTPAuthenticationError(535, "bad credentials"),
    ):
        r = await client.post("/api/system-settings/email/test", json={"to": "me@example.com"}, headers=admin_headers)
    assert r.status_code == 400
    assert r.json()["error"]["message"] == "SMTP login failed: bad credentials"


async def test_send_email_tool_sends(db_session: AsyncSession, admin_user: User):
    await update_settings(db_session, SMTP)
    with patch("app.services.mailer.aiosmtplib.send", new_callable=AsyncMock) as send:
        result = await _send_email(db_session, admin_user, to=["soc@example.com", "Jane <jane@example.com>"])
    assert result == {"sent": True, "recipients": 2}
    msg = send.await_args.args[0]
    assert msg["To"] == "soc@example.com, Jane <jane@example.com>"
    assert msg["From"] == "IntelFeed <alerts@example.com>"
    assert "<p>" in msg.get_body(("html",)).get_content()


async def test_send_email_tool_refuses_bad_recipients(db_session: AsyncSession, admin_user: User):
    await update_settings(db_session, SMTP)
    too_many = [f"r{i}@example.com" for i in range(MAX_RECIPIENTS + 1)]
    cases = [
        (["soc@example.com", "nope"], "Not a valid email address: nope"),
        (too_many, "Too many recipients"),
        ([" "], "No recipients"),
    ]
    with patch("app.services.mailer.aiosmtplib.send", new_callable=AsyncMock) as send:
        for to, expected in cases:
            result = await _send_email(db_session, admin_user, to=to)
            assert expected in result["error"], result
    send.assert_not_awaited()
