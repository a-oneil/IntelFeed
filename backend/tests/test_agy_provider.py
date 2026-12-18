"""The Antigravity CLI (agy) provider, the AI_CLI_PROVIDERS gate, and agy's sign-in.

No agy binary runs here: subprocesses are faked with the JSON shapes agy 1.5.31
printed on the prod box.
"""

import asyncio
import json
import uuid

import pytest

from app.ai import cli_providers
from app.ai.capabilities import enabled_cli_types
from app.ai.providers import agy_provider
from app.ai.providers.agy_provider import AgyProvider
from app.ai.providers.claude_code_provider import ClaudeCodeProvider, QuotaExhaustedError
from app.ai.providers.cli_base import STRUCTURED_OUTPUT_NOTE
from app.ai.providers.remote_cli import RemoteCliProvider
from app.config import settings
from app.workers import cli_signin_tasks

# ------------------------------------------------------------------ the gate


def test_enabled_cli_types_parses_and_ignores_unknown_names():
    assert enabled_cli_types("") == frozenset()
    assert enabled_cli_types(None) == frozenset()
    assert enabled_cli_types(" agy , Claude_Code ,ollama") == {"agy", "claude_code"}


def test_cli_types_are_off_by_default(monkeypatch):
    monkeypatch.setattr(settings, "ai_cli_providers", "")
    assert cli_providers.is_disabled("claude_code")
    assert cli_providers.is_disabled("agy")
    assert not cli_providers.is_disabled("ollama")
    with pytest.raises(cli_providers.CliProviderDisabledError, match="AI_CLI_PROVIDERS"):
        cli_providers.require_enabled("agy")


def test_engine_refuses_a_disabled_cli_row_and_builds_an_enabled_one(monkeypatch):
    from app.ai.engine import _get_provider_instance
    from app.models.ai_provider import AIProvider as AIProviderModel

    row = AIProviderModel(name="Antigravity CLI", provider_type="agy", config={})
    monkeypatch.setattr(settings, "ai_cli_providers", "claude_code")
    assert row.cli_disabled is True
    with pytest.raises(cli_providers.CliProviderDisabledError):
        _get_provider_instance(row)

    monkeypatch.setattr(settings, "ai_cli_providers", "agy")
    assert row.cli_disabled is False
    # On the AI worker, which holds the sign-in, the real provider runs agy.
    monkeypatch.setenv("INTELFEED_CLI_HOST", "1")
    assert isinstance(_get_provider_instance(row), AgyProvider)
    # Anywhere else (the api) the call is sent to that worker.
    monkeypatch.delenv("INTELFEED_CLI_HOST")
    remote = _get_provider_instance(row)
    assert isinstance(remote, RemoteCliProvider)
    assert remote.provider_type == "agy"
    assert remote.runs_cli is True


# ------------------------------------------------------------- command line


def test_every_run_denies_reads_writes_and_shell():
    provider = AgyProvider()
    argv = provider._argv("/agy", "hi", "gemini-4-neon-low", "json", tools=False)
    settings_json = json.loads(argv[argv.index("--settings") + 1])
    assert set(settings_json["permissions"]["deny"]) >= {"read_file(*)", "write_file(*)", "command(*)", "mcp(*)"}
    assert "allow" not in settings_json["permissions"]
    assert argv[1] == "-p=hi"
    assert argv[argv.index("--model") + 1] == "gemini-4-neon-low"
    assert "--disable-slash-commands" in argv


def test_tool_runs_allow_only_the_intelfeed_server():
    argv = AgyProvider()._argv("/agy", "hi", None, "stream-json", tools=True)
    perms = json.loads(argv[argv.index("--settings") + 1])["permissions"]
    assert perms["allow"] == ["mcp(intelfeed/*)"]
    assert "mcp(*)" not in perms["deny"] and "read_file(*)" in perms["deny"]
    assert "--model" not in argv


def test_prompt_starting_with_a_dash_stays_the_prompt():
    argv = AgyProvider()._argv("/agy", "--help me", None, "json", tools=False)
    assert argv[1] == "-p=--help me"


def test_system_text_leads_the_prompt_and_size_is_capped():
    assert AgyProvider._full_prompt("question", "be terse") == "be terse\n\n---\n\nquestion"
    assert AgyProvider._full_prompt("question", None) == "question"
    with pytest.raises(ValueError, match="command-line"):
        AgyProvider._full_prompt("x" * (agy_provider.MAX_PROMPT_BYTES + 1), None)


def test_only_intelfeed_tool_names_attach_tools():
    assert AgyProvider._wants_intelfeed(["IntelFeed"])
    assert AgyProvider._wants_intelfeed(["Bash"])  # the Claude provider's legacy alias
    assert not AgyProvider._wants_intelfeed(["WebSearch", "WebFetch"])
    assert not AgyProvider._wants_intelfeed(None)


def test_agy_env_keeps_its_own_home_and_drops_secrets(monkeypatch):
    monkeypatch.setenv("SECRET_KEY", "s3cret")
    monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN", "claude-token")
    monkeypatch.setenv("AGY_CA_CERT", "/certs/ca.pem")
    env = agy_provider.agy_env({"INTELFEED_TOKEN": "t"})
    assert env["HOME"] == agy_provider.AGY_HOME
    assert env["PATH"].startswith(f"{agy_provider.AGY_HOME}/.local/bin:")
    assert env["AGY_CA_CERT"] == "/certs/ca.pem" and env["INTELFEED_TOKEN"] == "t"
    assert "SECRET_KEY" not in env and "CLAUDE_CODE_OAUTH_TOKEN" not in env


# ------------------------------------------------------------------ complete


class _FakeProc:
    def __init__(self, stdout: bytes, stderr: bytes = b"", returncode: int = 0):
        self._stdout, self._stderr, self.returncode = stdout, stderr, returncode

    async def communicate(self, input=None):
        return self._stdout, self._stderr

    def kill(self):
        pass

    async def wait(self):
        return self.returncode


@pytest.fixture
def fake_agy(monkeypatch):
    """Fake the binary and the subprocess; record each argv and env."""
    calls: list[dict] = []
    outputs: list[_FakeProc] = []

    async def fake_exec(*argv, **kwargs):
        calls.append({"argv": list(argv), "env": kwargs.get("env"), "cwd": kwargs.get("cwd")})
        return outputs.pop(0)

    monkeypatch.setattr(agy_provider, "ensure_installed", lambda: "/agy/bin/agy")
    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    return calls, outputs


def _payload(**fields) -> bytes:
    base = {"conversation_id": "c", "status": "SUCCESS", "response": "OK\n", "num_turns": 1}
    base["usage"] = {"input_tokens": 100, "output_tokens": 20, "thinking_tokens": 12, "cache_read_tokens": 50}
    base.update(fields)
    return json.dumps(base).encode()


async def test_complete_returns_text_and_tokens(fake_agy):
    calls, outputs = fake_agy
    outputs.append(_FakeProc(_payload()))
    resp = await AgyProvider().complete("Say OK", system="sys", model="gemini-4-neon-low")
    assert resp.content == "OK\n"
    assert resp.tokens_input == 150 and resp.tokens_output == 20 and resp.cost_usd is None
    assert calls[0]["argv"][1] == "-p=sys\n\n---\n\nSay OK"
    assert calls[0]["env"]["HOME"] == agy_provider.AGY_HOME


async def test_complete_uses_structured_output_for_a_schema(fake_agy):
    _, outputs = fake_agy
    schema = {"type": "object", "properties": {"color": {"type": "string"}}, "required": ["color"]}
    outputs.append(_FakeProc(_payload(response='{"color":"blue"}\n', structured_output={"color": "blue"})))
    resp = await AgyProvider().complete("Name a color", response_format=schema)
    assert json.loads(resp.content) == {"color": "blue"}


async def test_complete_rejects_json_that_breaks_the_schema(fake_agy):
    _, outputs = fake_agy
    schema = {"type": "object", "required": ["color"]}
    outputs.append(_FakeProc(_payload(response="{}", structured_output={})))
    with pytest.raises(ValueError, match="schema validation"):
        await AgyProvider().complete("Name a color", response_format=schema)


async def test_schema_runs_say_the_json_is_the_work(fake_agy):
    calls, outputs = fake_agy
    schema = {"type": "object", "properties": {"summary": {"type": "string"}}}
    outputs.append(_FakeProc(_payload(structured_output={"summary": "## TL;DR\nLockBit hit three hospitals."})))
    await AgyProvider().complete("Write the briefing", system="sys", response_format=schema)
    assert calls[0]["argv"][1] == f"-p=sys\n\n{STRUCTURED_OUTPUT_NOTE}\n\n---\n\nWrite the briefing"


async def test_a_report_on_the_work_is_not_kept_as_the_briefing(fake_agy):
    """agy once answered a daily briefing with a line saying it had written one."""
    _, outputs = fake_agy
    schema = {"type": "object", "properties": {"summary": {"type": "string"}}}
    report = (
        "Completed the daily cyber threat intelligence briefing covering all 19 articles "
        "from 2026-12-16 in the requested Markdown and JSON format."
    )
    outputs.append(_FakeProc(_payload(response=report, structured_output={"summary": report})))
    with pytest.raises(ValueError, match="agy answered with a note about the task"):
        await AgyProvider().complete("Write the briefing", response_format=schema)


async def test_error_status_with_exit_zero_is_a_failure(fake_agy):
    """agy exits 0 when it fails; the JSON status is what says so."""
    _, outputs = fake_agy
    outputs.append(_FakeProc(_payload(status="ERROR", response="", error="authentication failed or timed out")))
    with pytest.raises(RuntimeError, match="not signed in"):
        await AgyProvider().complete("hi")


async def test_quota_errors_pause_the_provider(fake_agy):
    _, outputs = fake_agy
    outputs.append(_FakeProc(_payload(status="ERROR", error="RESOURCE_EXHAUSTED: quota exceeded, retry in 30 minutes")))
    with pytest.raises(QuotaExhaustedError) as e:
        await AgyProvider().complete("hi")
    assert e.value.reset_at is not None


async def test_no_json_output_reports_stderr(fake_agy):
    _, outputs = fake_agy
    outputs.append(_FakeProc(b"", b"error: invalid model selection (--model nope)"))
    with pytest.raises(RuntimeError, match="invalid model"):
        await AgyProvider().complete("hi", model="nope")


async def test_tool_run_registers_mcp_and_passes_the_token_through_env(fake_agy, monkeypatch, tmp_path):
    calls, outputs = fake_agy
    server = tmp_path / "intelfeed_mcp.py"
    server.write_text("")
    registered = []
    monkeypatch.setattr(agy_provider, "_register_mcp", lambda cli, py, path: registered.append((cli, path)))
    monkeypatch.setattr("app.core.security.create_agent_token", lambda *a, **k: "agent-token")
    outputs.append(_FakeProc(_payload()))
    provider = AgyProvider(config={"allowed_tools": ["IntelFeed"], "mcp_server_path": str(server)})
    await provider.complete("Look up APT29", agent_user_id=uuid.uuid4())
    assert registered == [("/agy/bin/agy", str(server))]
    env = calls[0]["env"]
    assert env["INTELFEED_TOKEN"] == "agent-token" and env["INTELFEED_API_URL"] == "http://api:8000"
    perms = json.loads(calls[0]["argv"][calls[0]["argv"].index("--settings") + 1])["permissions"]
    assert perms["allow"] == ["mcp(intelfeed/*)"]


async def test_tools_without_a_user_run_without_tools(fake_agy):
    calls, outputs = fake_agy
    outputs.append(_FakeProc(_payload()))
    await AgyProvider(config={"allowed_tools": ["IntelFeed"]}).complete("hi")
    assert "INTELFEED_TOKEN" not in calls[0]["env"]
    perms = json.loads(calls[0]["argv"][calls[0]["argv"].index("--settings") + 1])["permissions"]
    assert "mcp(*)" in perms["deny"]


# ------------------------------------------------------------------- stream


def test_stream_events_map_to_the_copilot_shapes():
    seen: set[str] = set()
    lines = [
        {"event": "init", "init": {"tools": ["call_mcp_tool"]}},
        {"event": "step_update", "step_update": {"step_index": 0, "state": "DONE", "step_type": "user_input"}},
        {
            "event": "step_update",
            "step_update": {
                "step_index": 4,
                "state": "ACTIVE",
                "step_type": "tool",
                "tool_name": "call_mcp_tool",
                "tool_info": {
                    "name": "call_mcp_tool",
                    "parameters": {"Arguments": {"q": "apt29"}, "ServerName": "intelfeed", "ToolName": "search"},
                },
            },
        },
        {
            "event": "step_update",
            "step_update": {
                "step_index": 4,
                "state": "DONE",
                "step_type": "tool",
                "tool_name": "call_mcp_tool",
                "tool_info": {"name": "call_mcp_tool", "parameters": {"ToolName": "search"}, "output": "3  results"},
            },
        },
        {
            "event": "step_update",
            "step_update": {"step_index": 5, "state": "ACTIVE", "step_type": "agent_response", "text_delta": "Found "},
        },
        {"event": "result", "result": {"status": "SUCCESS", "usage": {"input_tokens": 10, "output_tokens": 4}}},
    ]
    events = [ev for line in lines for ev in AgyProvider._map_stream_event(line, seen)]
    assert events == [
        {"kind": "tool_call", "id": "step-4", "name": "search", "args": {"q": "apt29"}},
        {"kind": "tool_result", "id": "step-4", "status": "success", "summary": "3 results"},
        {"kind": "text", "text": "Found "},
        {
            "kind": "done",
            "usage": {"tokens_input": 10, "tokens_output": 4, "cache_read_input_tokens": 0, "total_cost_usd": None},
        },
    ]


def test_a_tool_seen_only_when_done_still_gets_its_call():
    step = {"step_index": 2, "state": "ERROR", "step_type": "tool", "tool_name": "read_file"}
    events = AgyProvider._map_stream_event({"event": "step_update", "step_update": step}, set())
    assert [e["kind"] for e in events] == ["tool_call", "tool_result"]
    assert events[1]["status"] == "error"


# ------------------------------------------------------------------ sign-in


def test_agy_sign_in_url_is_found_and_claudes_pattern_is_not_used():
    buf = (
        "Open this URL in a browser to sign in with Google:\r\n\r\n  "
        "https://accounts.google.com/o/oauth2/auth?client_id=x&code_challenge=c&redirect_uri=https%3A%2F%2F"
        "antigravity.google%2Foauth-callback&state=s\r\n\r\nPaste the authorization code"
    )
    url = cli_signin_tasks._extract_url(buf, AgyProvider.sign_in_url)
    assert url.startswith("https://accounts.google.com/o/oauth2/auth?") and url.endswith("state=s")
    assert cli_signin_tasks._extract_url(buf, ClaudeCodeProvider.sign_in_url) is None


def test_agy_status_without_a_binary_is_not_signed_in(monkeypatch, tmp_path):
    monkeypatch.setattr(agy_provider, "agy_bin", lambda: str(tmp_path / "missing"))
    snap = cli_signin_tasks.read_credential_status("agy")
    assert snap["installed"] is False and snap["valid"] is False and snap["exists"] is False


class _SilentProc:
    """A CLI that starts and then never writes a line."""

    def __init__(self):
        self.returncode = None
        self.killed = False
        self.stdout = self
        self.stderr = None

    async def readline(self):
        await asyncio.sleep(3600)

    def kill(self):
        self.killed = True
        self.returncode = -9

    async def wait(self):
        return self.returncode


def test_a_silent_stream_is_stopped_and_the_cli_killed(fake_agy):
    _, outputs = fake_agy
    proc = _SilentProc()
    outputs.append(proc)

    async def run():
        async for _ in AgyProvider(config={}).stream_agent(prompt="hi", timeout_seconds=0.05):
            pass

    with pytest.raises(TimeoutError, match="agy sent nothing"):
        asyncio.run(run())
    assert proc.killed
