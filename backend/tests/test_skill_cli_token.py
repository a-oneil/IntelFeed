"""The skill CLIs sign in with INTELFEED_TOKEN when it is set.

A personal access token is the whole credential: no login, no refresh, no
token cache file, and a refused token never falls back to the password.
"""

import importlib.util
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

# Same locations test_tool_registry_sync.py checks: mounted in the api container
# (docker-compose.dev.yml), or at the repo root on a host checkout.
_REPO = Path(__file__).resolve().parents[2]
_SKILLS = _REPO / "claude" / "skills"
_CLI_PATHS = {
    "full": (Path("/app/skill-clis/full_cli.py"), _SKILLS / "intelfeed" / "scripts" / "intelfeed_cli.py"),
    "lite": (Path("/app/skill-clis/lite_cli.py"), _SKILLS / "intelfeed-lite" / "scripts" / "intelfeed_cli.py"),
}

FLAVORS = pytest.mark.parametrize("flavor", ["full", "lite"])


def _load_cli(flavor: str):
    """Import the CLI fresh: it reads its environment at import time."""
    path = next((p for p in _CLI_PATHS[flavor] if p.is_file()), None)
    if path is None:
        pytest.skip(f"{flavor} skill CLI not available")
    spec = importlib.util.spec_from_file_location(f"skill_cli_token_{flavor}", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def api():
    """A stand-in API: records every request, answers from `api.answers[path]`."""
    seen: list[tuple[str, str | None]] = []
    answers: dict[str, tuple[int, dict]] = {}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            seen.append((self.path, self.headers.get("Authorization")))
            status, body = answers.get(self.path, (404, {"detail": "Not Found"}))
            raw = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    server.seen, server.answers = seen, answers
    server.url = f"http://127.0.0.1:{server.server_port}"
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture
def env(monkeypatch, tmp_path):
    """A clean credential environment and a throwaway home for the token cache."""
    for name in ("INTELFEED_TOKEN", "INTELFEED_USERNAME", "INTELFEED_PASSWORD", "INTELFEED_NO_TOKEN_CACHE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    return monkeypatch


@FLAVORS
def test_token_is_sent_as_the_bearer_without_login_or_cache(flavor, api, env, tmp_path):
    env.setenv("INTELFEED_TOKEN", "ift_test")
    # Set as well, to show they are not used.
    env.setenv("INTELFEED_USERNAME", "ana")
    env.setenv("INTELFEED_PASSWORD", "pw")
    api.answers["/api/tools/execute"] = (200, {"result": '{"ok": true}'})
    cli = _load_cli(flavor)

    client = cli.IntelFeedClient(api.url)
    client.authenticate()
    assert client.execute_tool("get_dashboard_stats", {}) == '{"ok": true}'

    assert api.seen == [("/api/tools/execute", "Bearer ift_test")]
    assert not (tmp_path / ".cache").exists()


@FLAVORS
def test_refused_token_stops_without_trying_the_password(flavor, api, env, capsys):
    env.setenv("INTELFEED_TOKEN", "ift_test")
    env.setenv("INTELFEED_USERNAME", "ana")
    env.setenv("INTELFEED_PASSWORD", "pw")
    api.answers["/api/tools/execute"] = (401, {"detail": "Token has expired"})
    api.answers["/api/auth/login"] = (200, {"access_token": "a", "refresh_token": "r"})
    cli = _load_cli(flavor)

    client = cli.IntelFeedClient(api.url)
    client.authenticate()
    with pytest.raises(SystemExit) as exit_info:
        client.execute_tool("get_dashboard_stats", {})

    assert exit_info.value.code == 1
    assert [path for path, _ in api.seen] == ["/api/tools/execute"]
    err = capsys.readouterr().err
    assert "INTELFEED_TOKEN" in err and "Token has expired" in err
    assert "ift_test" not in err


@FLAVORS
def test_missing_scope_is_reported_with_the_scopes_to_add(flavor, api, env):
    env.setenv("INTELFEED_TOKEN", "ift_test")
    api.answers["/api/tools/execute"] = (403, {"detail": "Token is missing the tools:execute scope"})
    cli = _load_cli(flavor)

    client = cli.IntelFeedClient(api.url)
    client.authenticate()
    result = json.loads(client.execute_tool("get_dashboard_stats", {}))

    assert result["detail"] == "Token is missing the tools:execute scope"
    assert "tools:execute" in result["hint"] and "api:write" in result["hint"]
    assert [path for path, _ in api.seen] == ["/api/tools/execute"]


@FLAVORS
def test_no_credentials_names_both_options(flavor, api, env, capsys):
    cli = _load_cli(flavor)
    with pytest.raises(SystemExit):
        cli.IntelFeedClient(api.url).authenticate()
    err = capsys.readouterr().err
    assert "INTELFEED_TOKEN" in err and "INTELFEED_USERNAME" in err and "INTELFEED_PASSWORD" in err
    assert api.seen == []


@FLAVORS
def test_password_login_still_works_without_a_token(flavor, api, env):
    env.setenv("INTELFEED_USERNAME", "ana")
    env.setenv("INTELFEED_PASSWORD", "pw")
    api.answers["/api/auth/login"] = (200, {"access_token": "a", "refresh_token": "r"})
    api.answers["/api/tools/execute"] = (200, {"result": "{}"})
    cli = _load_cli(flavor)

    client = cli.IntelFeedClient(api.url)
    client.authenticate()
    client.execute_tool("get_dashboard_stats", {})

    assert api.seen == [("/api/auth/login", None), ("/api/tools/execute", "Bearer a")]
