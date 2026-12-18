"""A CLI agent's note about its work is never kept as the work.

Both CLIs (Claude Code, agy) are coding agents whose own instructions end a
task with a report. Asked for {"summary": ...}, one saved the daily briefing as
"Completed the daily cyber threat intelligence briefing covering all 19
articles from 2026-12-16 in the requested Markdown and JSON format." A schema
run now says the JSON is the work, and an answer that is still only a report
fails the run. The agy side of this is in test_agy_provider.py.
"""

import asyncio
import json

import pytest

from app.ai.prompts.defaults import SYSTEM_TASKS
from app.ai.providers import claude_code_provider as ccp
from app.ai.providers.claude_code_provider import ClaudeCodeProvider
from app.ai.providers.cli_base import (
    STRUCTURED_OUTPUT_NOTE,
    looks_like_work_report,
    refuse_work_report,
    with_structured_output_note,
)

OBSERVED = (
    "Completed the daily cyber threat intelligence briefing covering all 19 articles "
    "from 2026-12-16 in the requested Markdown and JSON format."
)


# ----------------------------------------------------------- what is a report


@pytest.mark.parametrize(
    "text",
    [
        OBSERVED,
        "I've completed the daily briefing for 2026-12-16.",
        "I’ve now written the summary of the article.",
        "Successfully generated the threat brief.",
        "The daily threat intelligence briefing has been written in Markdown.",
        "Your report section has been drafted.",
        "Done. The briefing is in the requested Markdown format.",
    ],
)
def test_reports_on_the_work_are_recognized(text):
    assert looks_like_work_report(text)


@pytest.mark.parametrize(
    "text",
    [
        # Real output names its subject, even when it opens with a verb.
        "LockBit affiliates exploited CVE-2026-1234 in Citrix NetScaler to breach three hospitals.",
        "Written in Go, the new Lumma variant drops a loader that sideloads a signed DLL.",
        "Completed in 2024, the Volt Typhoon intrusion set reached utilities in Guam.",
        "The CISA report has been published alongside an emergency directive.",
        "Attackers compiled a list of exposed Fortinet appliances before the campaign.",
        # A briefing that opens with the forbidden words is still a briefing.
        "## TL;DR\nCompleted the daily briefing in the requested Markdown and JSON format.",
        "Completed the rollout of a patched build. " + "Details follow in the advisory. " * 15,
        "",
    ],
)
def test_real_output_is_not_a_report(text):
    assert not looks_like_work_report(text)


def test_only_a_single_text_answer_is_refused():
    with pytest.raises(ValueError, match="note about the task") as e:
        refuse_work_report({"summary": OBSERVED, "key_topics": []}, "agy")
    assert e.value.args[0].startswith("agy answered") and '"summary"' in str(e.value)
    assert "run the task again" in str(e.value)
    # Several fields filled in: structured work, not a one-line report.
    refuse_work_report({"summary": OBSERVED, "ttps": [{"technique_id": "T1566"}]}, "agy")
    refuse_work_report({"count": 3}, "agy")
    refuse_work_report([OBSERVED], "agy")
    refuse_work_report({"summary": "## TL;DR\nLockBit hit three hospitals."}, "agy")


def test_the_note_follows_the_system_text():
    assert with_structured_output_note("be terse") == f"be terse\n\n{STRUCTURED_OUTPUT_NOTE}"
    assert with_structured_output_note(None) == STRUCTURED_OUTPUT_NOTE
    assert with_structured_output_note("  ") == STRUCTURED_OUTPUT_NOTE


def test_every_single_text_task_says_what_its_field_holds():
    """The field an agent can mistake for a report on its work says what goes in it."""
    single_text = []
    for task in SYSTEM_TASKS:
        props = (task.get("output_schema") or {}).get("properties") or {}
        if len(props) == 1 and next(iter(props.values())).get("type") == "string":
            single_text.append(task["name"])
            (field,) = props.values()
            assert "not a note" in field.get("description", ""), task["name"]
    assert {"daily_summary", "intelligence_briefing", "article_summary"} <= set(single_text)


# --------------------------------------------------------------- Claude Code


class _FakeProc:
    returncode = 0

    def __init__(self, stdout: bytes):
        self._stdout = stdout

    async def communicate(self, input=None):
        return self._stdout, b""

    def kill(self):
        pass

    async def wait(self):
        return 0


@pytest.fixture
def fake_claude(monkeypatch):
    """A provider whose CLI is faked: records each argv, answers with the queued payloads."""
    calls: list[list[str]] = []
    outputs: list[dict] = []

    async def fake_exec(*argv, **kwargs):
        calls.append(list(argv))
        return _FakeProc(json.dumps(outputs.pop(0)).encode())

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    provider = ClaudeCodeProvider(config={})
    monkeypatch.setattr(provider, "_resolve_cli", lambda: "/usr/bin/claude")
    provider._supported_flags = {k: True for k in ccp._KNOWN_OPTIONAL_FLAGS} | {"dangerously_skip_perms": False}
    return provider, calls, outputs


_SCHEMA = {"type": "object", "properties": {"summary": {"type": "string"}}}


def _payload(structured: dict | None = None, result: str = "Done.") -> dict:
    body = {"type": "result", "subtype": "success", "result": result, "usage": {}}
    if structured is not None:
        body["structured_output"] = structured
    return body


async def test_claude_schema_runs_carry_the_note(fake_claude):
    provider, calls, outputs = fake_claude
    outputs.append(_payload({"summary": "## TL;DR\nLockBit hit three hospitals."}))
    resp = await provider.complete("Write the briefing", system="You are an analyst.", response_format=_SCHEMA)
    assert json.loads(resp.content)["summary"].startswith("## TL;DR")
    system = calls[0][calls[0].index("--append-system-prompt") + 1]
    assert system == f"You are an analyst.\n\n{STRUCTURED_OUTPUT_NOTE}"


async def test_claude_text_runs_are_left_alone(fake_claude):
    provider, calls, outputs = fake_claude
    outputs.append(_payload(result="Plain answer."))
    resp = await provider.complete("Say something", system="You are an analyst.")
    assert resp.content == "Plain answer."
    assert calls[0][calls[0].index("--append-system-prompt") + 1] == "You are an analyst."


async def test_claude_report_in_place_of_the_briefing_fails_the_run(fake_claude):
    provider, _, outputs = fake_claude
    outputs.append(_payload({"summary": OBSERVED}, result=OBSERVED))
    with pytest.raises(ValueError, match="claude CLI answered with a note about the task"):
        await provider.complete("Write the briefing", system="sys", response_format=_SCHEMA)
