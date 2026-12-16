"""Google Antigravity CLI (``agy``) provider.

Runs the ``agy`` binary in print mode (``agy -p``) on the AI worker, like the
Claude Code provider runs ``claude``, under a Google sign-in rather than an
API key. Opt-in: only when AI_CLI_PROVIDERS lists ``agy``.

Everything agy owns lives in one volume, ``AGY_HOME`` (``/home/appuser/agy``
in the AI worker): the binary (``.local/bin/agy``, installed there by Google's
installer on first use and kept current by agy itself), its sign-in
(``.gemini/antigravity-cli/``) and its MCP server list
(``.gemini/config/mcp_config.json``). agy runs with ``HOME`` set to that
folder, so its login is separate from any agy on the host.

How agy differs from the Claude CLI, as measured on agy 1.5.31:

* The prompt goes on the command line; ``-p`` doesn't read stdin. There is no
  system-prompt flag, so the system text leads the prompt.
* It exits 0 on failure and reports ``"status": "ERROR"`` in its JSON.
* MCP servers come only from its saved config, not a per-run flag. The
  IntelFeed server is registered once behind a shell guard that starts it only
  when ``INTELFEED_TOKEN`` is set, and the per-run token reaches it through
  agy's own environment (a stdio server inherits it).
* Per-run ``--settings`` carry permission rules and are never saved.
"""

from __future__ import annotations

import asyncio
import fcntl
import json
import logging
import os
import re
import subprocess
import sys
import tempfile
import time
import uuid
from collections.abc import AsyncGenerator
from typing import ClassVar

from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError as JsonSchemaError

from app.ai.providers.base import AIResponse
from app.ai.providers.claude_code_provider import (
    _INTELFEED_ALIASES,
    _QUOTA_SENTINELS,
    QuotaExhaustedError,
    _parse_reset_hint,
)
from app.ai.providers.cli_base import CliProvider

logger = logging.getLogger(__name__)

AGY_HOME = os.environ.get("AGY_HOME", "/home/appuser/agy")
INSTALL_URL = "https://antigravity.google/cli/install.sh"
MCP_SERVER_NAME = "intelfeed"

# Linux refuses a single argument over 128 KiB (MAX_ARG_STRLEN) and agy only
# takes its prompt as an argument. Leave room for the system text.
MAX_PROMPT_BYTES = 120_000

_DEFAULT_TIMEOUT = 180.0
_HEARTBEAT_INTERVAL_SECONDS = 30.0

# ---------------------------------------------------------------- tool policy
#
# Prompts carry text nobody here wrote (article text, extracted names), the
# same reason the Claude provider gives the agent no shell, file or fetch tools.
# Headless agy already refuses tools that need permission (shell commands, MCP
# tools) and reads outside its folder, but it writes files anywhere the user
# may, /tmp and the Claude CLI's ~/.claude included. Every run therefore denies
# reads, writes and shell commands outright; a deny rule beats any allow. The
# IntelFeed tools are the one thing a run may be allowed. The browser and
# URL-reading tools need an interactive /browser step and are unavailable here.
_DENIED = ("read_file(*)", "write_file(*)", "command(*)")

# Environment agy may inherit: what it needs to run, plus its own AGY_* knobs
# (e.g. AGY_CA_CERT). Never the worker's secrets or the Claude CLI's variables.
_ENV_KEEP = frozenset(
    {
        "LANG", "LC_ALL", "LC_CTYPE", "TZ", "TMPDIR", "USER", "LOGNAME",
        "SSL_CERT_FILE", "SSL_CERT_DIR",
        "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
    }
)  # fmt: skip
_ENV_KEEP_PREFIXES = ("AGY_",)

_mcp_registered_for: tuple[str, str] | None = None


def agy_bin() -> str:
    return os.path.join(AGY_HOME, ".local", "bin", "agy")


def is_installed() -> bool:
    """Whether agy is in AGY_HOME yet. The first sign-in or call installs it (ensure_installed); a Test doesn't."""
    return os.access(agy_bin(), os.X_OK)


def agy_env(overlay: dict[str, str] | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k in _ENV_KEEP or k.startswith(_ENV_KEEP_PREFIXES)}
    env["HOME"] = AGY_HOME
    env["PATH"] = f"{os.path.join(AGY_HOME, '.local', 'bin')}:/usr/local/bin:/usr/bin:/bin"
    if overlay:
        env.update(overlay)
    return env


def _runs(path: str) -> bool:
    try:
        return subprocess.run([path, "--version"], capture_output=True, timeout=20, env=agy_env()).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def ensure_installed() -> str:
    """The agy binary in AGY_HOME, installed with Google's script when missing.

    Blocking; call it from a thread. A file lock keeps two workers from
    installing at once. After the first install agy updates itself.
    """
    path = agy_bin()
    if os.access(path, os.X_OK) and _runs(path):
        return path
    os.makedirs(AGY_HOME, exist_ok=True)
    with open(os.path.join(AGY_HOME, ".install.lock"), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if os.access(path, os.X_OK) and _runs(path):
            return path
        logger.info("agy: installing the Antigravity CLI into %s", AGY_HOME)
        with tempfile.NamedTemporaryFile(prefix="agy-install-", suffix=".sh", delete=False) as script:
            script_path = script.name
        try:
            # To a file, then bash: a piped install leaves the binary reading a
            # closed pipe as its stdin. The script checks the download's checksum.
            subprocess.run(
                ["curl", "-fsSL", "--connect-timeout", "15", INSTALL_URL, "-o", script_path],
                check=True,
                capture_output=True,
                timeout=120,
                env=agy_env(),
            )
            done = subprocess.run(
                ["bash", script_path],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=900,
                env=agy_env(),
                cwd=AGY_HOME,
            )
        except subprocess.CalledProcessError as e:
            raise RuntimeError(f"Could not download the agy installer from {INSTALL_URL}: {e.stderr!r}") from e
        finally:
            os.unlink(script_path)
        if not (os.access(path, os.X_OK) and _runs(path)):
            tail = (done.stderr or done.stdout or "")[-500:]
            raise RuntimeError(f"The agy installer finished but {path} doesn't run. Installer output: {tail}")
        logger.info("agy: installed %s", path)
        return path


def _register_mcp(cli: str, python: str, server_path: str) -> None:
    """Add the IntelFeed MCP server to agy's saved config (once per process).

    The shell guard starts the server only when the run passed a token, so a
    run without tools pays nothing for it and an unguarded run can't reach the
    API with leftover credentials.
    """
    global _mcp_registered_for
    if _mcp_registered_for == (python, server_path):
        return
    guard = 'if [ -n "$INTELFEED_TOKEN" ]; then exec "$0" "$1"; fi'
    done = subprocess.run(
        [cli, "mcp", "add", MCP_SERVER_NAME, "--", "/bin/sh", "-c", guard, python, server_path],
        capture_output=True,
        text=True,
        timeout=30,
        env=agy_env(),
    )
    if done.returncode != 0:
        raise RuntimeError(f"agy mcp add failed: {(done.stderr or done.stdout)[:300]}")
    _mcp_registered_for = (python, server_path)


class AgyProvider(CliProvider):
    """Provider that runs Google's Antigravity CLI."""

    provider_type: ClassVar[str] = "agy"
    sign_in_url: ClassVar[re.Pattern[str]] = re.compile(r"https://accounts\.google\.com/o/oauth2/\S+")
    # Google's installer runs on the first sign-in (~350 MB). The wait covers the
    # whole install (download 120s + installer 900s), so the code wait isn't eaten.
    sign_in_setup_seconds: ClassVar[int] = 1020

    # ------------------------------------------------------------------ sign-in

    @classmethod
    def sign_in_command(cls) -> tuple[list[str], dict[str, str]]:
        return [ensure_installed(), "login", "--no-browser"], agy_env({"TERM": "xterm-256color"})

    @classmethod
    def sign_in_status(cls) -> dict:
        """From ``agy login --status`` (exit 0 = signed in). Never installs agy.

        A Google sign-in has no expiry to show: agy renews its hour-long access
        token from a refresh token that lasts until it is revoked.
        """
        snap: dict = {"auth_method": "google", "installed": is_installed()}
        logged_in = False
        if snap["installed"]:
            try:
                done = subprocess.run([agy_bin(), "login", "--status"], capture_output=True, timeout=30, env=agy_env())
                logged_in = done.returncode == 0
            except (OSError, subprocess.TimeoutExpired):
                pass
        snap["logged_in"] = snap["valid"] = snap["exists"] = logged_in
        return snap

    @classmethod
    def signed_in_since(cls, started_at: float, exited: bool) -> dict | None:
        """Once ``agy login`` has finished, whether it reports a sign-in."""
        return {} if exited and cls.sign_in_status()["valid"] else None

    @classmethod
    def not_ready(cls) -> str | None:
        # A Test must stay short, so it doesn't install agy; a sign-in or the first call does.
        return None if is_installed() else "agy isn't installed yet. Sign in to install it."

    def __init__(self, base_url: str | None = None, api_key: str | None = None, config: dict | None = None):
        super().__init__(base_url=base_url, api_key=api_key, config=config)
        cfg_timeout = self.config.get("timeout_seconds")
        self.timeout_seconds: float | None = float(cfg_timeout) if cfg_timeout is not None else None
        self.cli_retries: int = int(self.config.get("cli_retries", 1))
        # "IntelFeed" (or the Claude provider's aliases) attaches the IntelFeed
        # MCP server. agy has no safe built-in tool to offer, so every other
        # name is dropped.
        self.allowed_tools: list[str] = list(self.config.get("allowed_tools") or [])
        self.extra_args: list[str] = list(self.config.get("extra_args", []))
        self.mcp_server_path: str = self.config.get("mcp_server_path") or os.environ.get(
            "INTELFEED_MCP_SERVER_PATH", "/opt/intelfeed-mcp/intelfeed_mcp.py"
        )
        self.agent_api_url: str = self.config.get("agent_api_url") or os.environ.get(
            "INTELFEED_AGENT_API_URL", "http://api:8000"
        )

    # ------------------------------------------------------------------ helpers

    @staticmethod
    def _wants_intelfeed(tools: list[str] | None) -> bool:
        names = {str(t).strip() for t in (tools or [])}
        dropped = sorted(n for n in names if n and n not in _INTELFEED_ALIASES)
        if dropped:
            logger.warning("agy: tools %s are not offered to the agent (only the IntelFeed tools are)", dropped)
        return bool(names & _INTELFEED_ALIASES)

    def _tool_env(
        self,
        cli: str,
        agent_user_id: uuid.UUID | None,
        ttl_seconds: float,
        *,
        conversation_id: uuid.UUID | None = None,
        turn_id: uuid.UUID | None = None,
    ) -> dict[str, str] | None:
        """agy's environment additions that turn the IntelFeed tools on, or None.

        The token is minted per run, lives no longer than the run, and is
        read-only, or with ``conversation_id`` a propose token whose writes wait
        for the user's click. agy can't read its own environment: shell and file
        tools are denied.
        """
        if agent_user_id is None:
            logger.warning("agy: IntelFeed tools requested without a user to act for; answering without them")
            return None
        if not os.path.isfile(self.mcp_server_path):
            logger.warning("agy: IntelFeed MCP server not found at %s; answering without it", self.mcp_server_path)
            return None
        _register_mcp(cli, sys.executable, self.mcp_server_path)
        from app.core.security import create_agent_token

        env = {
            "INTELFEED_API_URL": self.agent_api_url,
            "INTELFEED_TOKEN": create_agent_token(
                agent_user_id, ttl_seconds, conversation_id=conversation_id, turn_id=turn_id
            ),
            "INTELFEED_MCP_RESULT_CHARS": "20000",
        }
        if conversation_id:
            env["INTELFEED_MCP_PROPOSE_WRITES"] = "1"
        if self.agent_api_url.startswith("http://"):
            env["INTELFEED_ALLOW_INSECURE_HTTP"] = "1"
        return env

    @staticmethod
    def _settings(tools: bool) -> str:
        """Per-run permission rules: deny reads, writes and shell; allow only IntelFeed's tools."""
        rules: dict[str, list[str]] = {"deny": list(_DENIED)}
        if tools:
            rules["allow"] = [f"mcp({MCP_SERVER_NAME}/*)"]
        else:
            rules["deny"].append("mcp(*)")
        return json.dumps({"permissions": rules}, separators=(",", ":"))

    @staticmethod
    def _full_prompt(prompt: str, system: str | None) -> str:
        text = f"{system.strip()}\n\n---\n\n{prompt}" if system and system.strip() else prompt
        if len(text.encode("utf-8")) > MAX_PROMPT_BYTES:
            raise ValueError(
                f"Prompt is {len(text.encode('utf-8')):,} bytes; agy takes its prompt as a command-line "
                f"argument, which is limited to {MAX_PROMPT_BYTES:,}. Shorten the input or use another provider."
            )
        return text

    def _argv(
        self,
        cli: str,
        prompt: str,
        model: str | None,
        output_format: str,
        tools: bool,
        json_schema: dict | None = None,
    ) -> list[str]:
        # -p=<prompt>: attached to the flag, so a prompt starting with "-" is
        # never read as an option.
        argv = [cli, f"-p={prompt}", "--output-format", output_format, "--disable-slash-commands"]
        if model:
            argv += ["--model", model]
        if json_schema is not None:
            argv += ["--json-schema", json.dumps(json_schema, separators=(",", ":"))]
        argv += ["--settings", self._settings(tools)]
        return argv + self.extra_args

    @staticmethod
    def _usage(payload: dict | None) -> dict:
        """Token counts from agy's ``usage`` (output_tokens already includes thinking)."""
        usage = (payload or {}).get("usage")
        usage = usage if isinstance(usage, dict) else {}

        def _int(key: str) -> int:
            val = usage.get(key)
            return int(val) if isinstance(val, (int, float)) else 0

        cache_read = _int("cache_read_tokens")
        return {
            "tokens_input": _int("input_tokens") + cache_read,
            "tokens_output": _int("output_tokens"),
            "cache_read_input_tokens": cache_read,
            "total_cost_usd": None,
        }

    @staticmethod
    def _raise_for_error(message: str) -> None:
        lower = message.lower()
        if any(s in lower for s in _QUOTA_SENTINELS) or "quota" in lower or "resource_exhausted" in lower:
            raise QuotaExhaustedError(message[:500], reset_at=_parse_reset_hint(message))
        if "authentication" in lower or "sign in" in lower or "log in" in lower or "login" in lower:
            raise RuntimeError(
                "agy is not signed in. Sign in from Settings > AI Configuration on the Antigravity "
                f"provider. agy said: {message[:300]}"
            )
        raise RuntimeError(f"agy failed: {message[:500]}")

    @staticmethod
    def _parse_payload(stdout: bytes, stderr: bytes) -> dict:
        raw = stdout.decode("utf-8", errors="replace").strip()
        lines = [line for line in raw.splitlines() if line.strip().startswith("{")]
        for line in reversed(lines):
            try:
                payload = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(payload, dict):
                return payload
        err = (stderr.decode("utf-8", errors="replace").strip() or raw)[:500]
        AgyProvider._raise_for_error(err or "no output")
        raise AssertionError("unreachable")

    def _resolve_timeout(self, override: float | None) -> float:
        if override is not None:
            return float(override)
        return self.timeout_seconds if self.timeout_seconds is not None else _DEFAULT_TIMEOUT

    @staticmethod
    async def _heartbeat(label: str, started: float) -> None:
        try:
            while True:
                await asyncio.sleep(_HEARTBEAT_INTERVAL_SECONDS)
                logger.warning("agy: still waiting on %s — %.0fs elapsed", label, time.monotonic() - started)
        except asyncio.CancelledError:
            return

    @staticmethod
    async def _cli() -> str:
        return await asyncio.to_thread(ensure_installed)

    # ---------------------------------------------------------------- AIProvider

    async def complete(
        self,
        prompt: str,
        system: str | None = None,
        temperature: float = 0.0,
        max_tokens: int = 4096,
        response_format: dict | None = None,
        model: str | None = None,
        timeout_seconds: float | None = None,
        heartbeat_label: str | None = None,
        agent_user_id: uuid.UUID | None = None,
    ) -> AIResponse:
        # agy's print mode exposes neither temperature nor an output cap.
        del temperature, max_tokens
        cli = await self._cli()
        text = self._full_prompt(prompt, system)
        effective_timeout = self._resolve_timeout(timeout_seconds)
        max_attempts = 1 if timeout_seconds is not None else self.cli_retries + 1
        tool_env = None
        if self._wants_intelfeed(self.allowed_tools):
            tool_env = await asyncio.to_thread(
                self._tool_env, cli, agent_user_id, effective_timeout * max_attempts + 120
            )
        argv = self._argv(cli, text, model, "json", tools=tool_env is not None, json_schema=response_format)
        env = agy_env(tool_env)
        label = heartbeat_label or f"agy {model or 'default'} call"

        start = time.monotonic()
        stdout = stderr = b""
        for attempt in range(max_attempts):
            # An empty folder per run: nothing for the agent to find.
            with tempfile.TemporaryDirectory(prefix="agy-run-") as workdir:
                heartbeat = asyncio.create_task(self._heartbeat(label, time.monotonic()))
                proc = await asyncio.create_subprocess_exec(
                    *argv,
                    stdin=asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    env=env,
                    cwd=workdir,
                )
                try:
                    stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=effective_timeout)
                    break
                except TimeoutError:
                    try:
                        proc.kill()
                        await proc.wait()
                    except Exception:
                        pass
                    logger.warning(
                        "agy exceeded %.0fs on attempt %d/%d (%s)", effective_timeout, attempt + 1, max_attempts, label
                    )
                finally:
                    heartbeat.cancel()
        else:
            raise TimeoutError(f"agy exceeded {effective_timeout:.0f}s on {max_attempts} attempt(s) for {label}")

        payload = self._parse_payload(stdout, stderr)
        if payload.get("status") != "SUCCESS":
            self._raise_for_error(str(payload.get("error") or stderr.decode("utf-8", "replace") or payload)[:500])
        if payload.get("denied_actions"):
            logger.info("agy refused actions on %s: %s", label, payload["denied_actions"])

        if response_format is not None:
            parsed = payload.get("structured_output")
            if not isinstance(parsed, (dict, list)):
                content = str(payload.get("response") or "").strip()
                if content.startswith("```"):
                    content = content.split("\n", 1)[-1].rsplit("```", 1)[0]
                try:
                    parsed = json.loads(content)
                except json.JSONDecodeError as e:
                    raise ValueError(f"agy returned non-JSON content despite a JSON schema: {content[:500]}") from e
            try:
                Draft202012Validator(response_format).validate(parsed)
            except JsonSchemaError as e:
                raise ValueError(f"agy JSON failed schema validation: {e.message} (path={list(e.path)})") from e
            content = json.dumps(parsed, separators=(",", ":"))
        else:
            content = str(payload.get("response") or "")

        usage = self._usage(payload)
        return AIResponse(
            content=content,
            raw_response={"stdout": stdout.decode("utf-8", errors="replace")[-20000:]},
            tokens_input=usage["tokens_input"],
            tokens_output=usage["tokens_output"],
            model=model or "default",
            latency_ms=int((time.monotonic() - start) * 1000),
            cost_usd=None,
        )

    # ----------------------------------------------------------- agent streaming

    async def stream_agent(
        self,
        prompt: str,
        system: str | None = None,
        model: str | None = None,
        allowed_tools: list[str] | None = None,
        timeout_seconds: float | None = None,
        heartbeat_label: str | None = None,
        env: dict[str, str] | None = None,
        agent_user_id: uuid.UUID | None = None,
        agent_conversation_id: uuid.UUID | None = None,
        agent_turn_id: uuid.UUID | None = None,
    ) -> AsyncGenerator[dict, None]:
        """One agent turn as typed events, the same shapes as ClaudeCodeProvider.stream_agent:
        ``text``, ``tool_call``, ``tool_result`` and a final ``done`` with usage."""
        cli = await self._cli()
        text = self._full_prompt(prompt, system)
        effective_timeout = self._resolve_timeout(timeout_seconds)
        tools = allowed_tools if allowed_tools is not None else self.allowed_tools
        tool_env = None
        if self._wants_intelfeed(tools):
            tool_env = await asyncio.to_thread(
                self._tool_env,
                cli,
                agent_user_id,
                effective_timeout + 120,
                conversation_id=agent_conversation_id,
                turn_id=agent_turn_id,
            )
        argv = self._argv(cli, text, model, "stream-json", tools=tool_env is not None)
        subprocess_env = agy_env({**(env or {}), **(tool_env or {})})
        label = heartbeat_label or f"agy {model or 'default'} stream"

        workdir = tempfile.TemporaryDirectory(prefix="agy-run-")
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=subprocess_env,
            cwd=workdir.name,
        )
        assert proc.stdout is not None
        seen: set[str] = set()
        emitted_done = False
        try:
            while True:
                try:
                    raw_line = await asyncio.wait_for(proc.stdout.readline(), timeout=effective_timeout)
                except TimeoutError:
                    logger.warning("agy stream: %s exceeded %.0fs; stopping it", label, effective_timeout)
                    # The finally block below kills the CLI.
                    raise TimeoutError(f"agy sent nothing for {effective_timeout:.0f}s") from None
                if not raw_line:
                    break
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line.startswith("{"):
                    continue
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if event.get("event") == "result":
                    result = event.get("result") or {}
                    if result.get("status") not in (None, "SUCCESS"):
                        self._raise_for_error(str(result.get("error") or result)[:500])
                for out in self._map_stream_event(event, seen):
                    emitted_done = emitted_done or out.get("kind") == "done"
                    yield out
            await proc.wait()
            if proc.returncode not in (0, None) and not emitted_done:
                err = b""
                if proc.stderr is not None:
                    try:
                        err = await proc.stderr.read()
                    except Exception:
                        pass
                self._raise_for_error(err.decode("utf-8", "replace") or f"exit {proc.returncode}")
        finally:
            if proc.returncode is None:
                try:
                    proc.kill()
                    await proc.wait()
                except Exception:
                    pass
            workdir.cleanup()
        if not emitted_done:
            yield {"kind": "done"}

    @staticmethod
    def _map_stream_event(event: dict, seen: set[str]) -> list[dict]:
        """One agy stream-json line as zero or more typed events.

        A tool step arrives as ``ACTIVE`` (call) then ``DONE`` (result); an
        MCP call names the real tool in its parameters. Agent text arrives as
        ``text_delta`` pieces on ``agent_response`` steps.
        """
        kind = event.get("event")
        if kind == "result":
            return [{"kind": "done", "usage": AgyProvider._usage(event.get("result") or {})}]
        if kind != "step_update":
            return []
        step = event.get("step_update") or {}
        step_type = step.get("step_type")
        if step_type == "agent_response":
            delta = step.get("text_delta") or ""
            return [{"kind": "text", "text": delta}] if delta else []
        if step_type != "tool":
            return []
        step_id = f"step-{step.get('step_index')}"
        info = step.get("tool_info") or {}
        params = info.get("parameters") or {}
        name = step.get("tool_name") or info.get("name") or ""
        args = params
        if name == "call_mcp_tool":
            name = str(params.get("ToolName") or name)
            args = params.get("Arguments") or {}
        out: list[dict] = []
        if step_id not in seen:
            seen.add(step_id)
            out.append({"kind": "tool_call", "id": step_id, "name": name, "args": args})
        state = step.get("state")
        if state and state != "ACTIVE":
            summary = " ".join(str(info.get("output") or "").split())[:200]
            status = "success" if state == "DONE" else "error"
            out.append({"kind": "tool_result", "id": step_id, "status": status, "summary": summary})
        return out

    # ------------------------------------------------------------------ status

    async def check_health(self) -> bool:
        try:
            response = await self.complete(prompt="Reply with the single word OK", timeout_seconds=90)
            return bool(response.content.strip())
        except Exception as e:
            logger.warning("agy health: %s", e)
            return False

    async def list_models(self) -> list[str]:
        """Model ids from ``agy models`` (Gemini and Claude variants, by effort)."""
        cli = await self._cli()
        proc = await asyncio.create_subprocess_exec(
            cli, "models", stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, env=agy_env()
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=60)
        models = []
        for line in out.decode("utf-8", "replace").splitlines():
            model_id = line.split("\t", 1)[0].strip()
            if model_id and "\t" in line:
                models.append(model_id)
        return models
