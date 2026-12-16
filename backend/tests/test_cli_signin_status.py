"""The Claude Code CLI's sign-in status.

The CLI's access token (``expiresAt``) lasts about 8 hours and is renewed on
the CLI's next run from the refresh token, which lasts about a month
(``refreshTokenExpiresAt``). The status must judge the login by the refresh
token, or it reports "expired" every day the CLI sits idle for 8 hours.
"""

import json
import time

import pytest

from app.ai.providers import claude_code_provider
from app.ai.providers.claude_code_provider import ClaudeCodeProvider

HOUR_MS = 3_600_000
DAY_MS = 24 * HOUR_MS


@pytest.fixture
def credentials(tmp_path, monkeypatch):
    path = tmp_path / ".credentials.json"
    monkeypatch.setattr(claude_code_provider, "CREDENTIALS_PATH", str(path))

    def write(**oauth):
        path.write_text(json.dumps({"claudeAiOauth": {"subscriptionType": "max", **oauth}}))

    return write


def _cli_says(monkeypatch, logged_in: bool) -> None:
    status = {"loggedIn": logged_in, "authMethod": "claude.ai"}
    monkeypatch.setattr(claude_code_provider, "_claude_auth_status", lambda: status)


def _now_ms() -> float:
    return time.time() * 1000


def test_expired_access_token_with_live_refresh_token_is_valid(credentials, monkeypatch):
    _cli_says(monkeypatch, logged_in=True)
    refresh_expires = _now_ms() + 28 * DAY_MS
    credentials(expiresAt=_now_ms() - 3 * HOUR_MS, refreshTokenExpiresAt=refresh_expires)

    snap = ClaudeCodeProvider.sign_in_status()

    assert snap["valid"] is True
    assert snap["exists"] is True
    assert snap["expires_at"] == refresh_expires
    assert snap["access_token_expires_at"] < _now_ms()


def test_expired_refresh_token_is_invalid(credentials, monkeypatch):
    _cli_says(monkeypatch, logged_in=True)
    credentials(expiresAt=_now_ms() - DAY_MS, refreshTokenExpiresAt=_now_ms() - HOUR_MS)

    snap = ClaudeCodeProvider.sign_in_status()

    assert snap["valid"] is False
    assert snap["exists"] is True


def test_without_refresh_expiry_the_cli_decides(credentials, monkeypatch):
    _cli_says(monkeypatch, logged_in=True)
    credentials(expiresAt=_now_ms() - 3 * HOUR_MS)

    snap = ClaudeCodeProvider.sign_in_status()

    assert snap["valid"] is True
    assert "expires_at" not in snap


def test_logged_out_cli_is_invalid(credentials, monkeypatch):
    _cli_says(monkeypatch, logged_in=False)
    credentials(expiresAt=_now_ms() + HOUR_MS, refreshTokenExpiresAt=_now_ms() + 28 * DAY_MS)

    assert ClaudeCodeProvider.sign_in_status()["valid"] is False


def test_no_credentials_file_does_not_exist(tmp_path, monkeypatch):
    monkeypatch.setattr(claude_code_provider, "CREDENTIALS_PATH", str(tmp_path / "missing.json"))
    _cli_says(monkeypatch, logged_in=False)

    snap = ClaudeCodeProvider.sign_in_status()

    assert snap["exists"] is False
    assert snap["valid"] is False


def test_a_fresh_login_reports_the_login_expiry(credentials):
    refresh_expires = _now_ms() + 28 * DAY_MS
    credentials(expiresAt=_now_ms() + 8 * HOUR_MS, refreshTokenExpiresAt=refresh_expires)

    fresh = ClaudeCodeProvider.signed_in_since(started_at=time.time() - 5, exited=False)

    assert fresh["expires_at"] == refresh_expires
    assert fresh["subscription_type"] == "max"


def test_a_credentials_file_older_than_the_login_is_not_a_new_sign_in(credentials):
    credentials(expiresAt=_now_ms() + 8 * HOUR_MS)

    # Written before this login started, and the login is still running.
    assert ClaudeCodeProvider.signed_in_since(started_at=time.time() + 60, exited=False) is None
