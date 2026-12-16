"""The CLI registry (app/ai/cli_registry.py) is the one list of CLI providers; everything else reads it.

A new CLI that is missing a piece fails here rather than in a sign-in or a copilot turn.
"""

import re

import pytest

from app.ai import capabilities, cli_registry
from app.ai.providers.cli_base import CliProvider

SPECS = list(cli_registry.CLIS.values())


@pytest.mark.parametrize("spec", SPECS, ids=lambda s: s.type)
def test_each_cli_points_at_a_complete_provider(spec):
    cls = spec.provider_class()
    assert issubclass(cls, CliProvider)
    assert cls.provider_type == spec.type
    assert isinstance(cls.sign_in_url, re.Pattern)
    # Each sign-in step is the CLI's own, not the base class's placeholder.
    for step in ("sign_in_command", "sign_in_status", "signed_in_since"):
        assert getattr(cls, step).__func__ is not getattr(CliProvider, step).__func__, step
    assert spec.models and spec.sign_in is not None


@pytest.mark.parametrize("spec", SPECS, ids=lambda s: s.type)
def test_each_cli_settings_field_is_named_once(spec):
    keys = [f.key for f in spec.settings]
    assert len(keys) == len(set(keys))


def test_capabilities_follow_the_registry():
    assert capabilities.CLI_PROVIDER_TYPES == set(cli_registry.CLIS)
    assert capabilities.CLI_PROVIDER_TYPES <= capabilities.TOOL_CAPABLE_PROVIDER_TYPES
    searching = {s.type for s in SPECS if s.web_search}
    assert capabilities.WEB_SEARCH_PROVIDER_TYPES == {"claude"} | searching


def test_a_provider_row_accepts_every_cli_type():
    from app.schemas.ai import AIProviderCreate

    for spec in SPECS:
        assert AIProviderCreate(name="x", provider_type=spec.type).provider_type == spec.type


async def test_the_cli_catalog_says_which_are_on(client, admin_headers, auth_headers, monkeypatch):
    from app.config import settings

    monkeypatch.setattr(settings, "ai_cli_providers", "agy")
    resp = await client.get("/api/ai/cli-sign-in/clis", headers=admin_headers)
    assert resp.status_code == 200
    by_type = {c["type"]: c for c in resp.json()}
    assert set(by_type) == set(cli_registry.CLIS)
    assert by_type["agy"]["enabled"] is True and by_type["claude_code"]["enabled"] is False
    assert {f["key"] for f in by_type["agy"]["settings"]} == {"timeout_seconds", "cli_retries"}
    # Admins only: signing in and adding a CLI are admin work.
    assert (await client.get("/api/ai/cli-sign-in/clis", headers=auth_headers)).status_code == 403


async def test_an_unknown_cli_is_refused(client, admin_headers):
    resp = await client.get("/api/ai/cli-sign-in/status?cli=codex", headers=admin_headers)
    assert resp.status_code == 404 and resp.json()["error"]["code"] == "unknown_cli"
