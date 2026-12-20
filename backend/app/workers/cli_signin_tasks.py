"""Sign-in for the CLI providers, run on the AI worker.

Each CLI keeps its login in a volume only celery-worker-ai mounts, so its
sign-in has to run there. The api (app/api/cli_signin.py) starts these tasks
and talks to them through Redis. What differs between CLIs comes from the
CLI's provider class (app/ai/providers/cli_base.py); these tasks are the same
for all of them.

``run_sign_in`` runs the CLI's login command in a terminal. It publishes the
sign-in link the CLI prints, waits for the code the user pastes, types it into
the CLI and waits for the CLI to report the sign-in. The whole login happens
inside this one task, because the CLI process holds the login's state between
those steps.

``refresh_sign_in_status`` reads whether each turned-on CLI is signed in and
when the sign-in lapses, and stores that for the settings page. It runs every
30 minutes and after each sign-in.

The AI worker runs one task at a time, so a sign-in occupies it while it
waits; every wait has a limit, so an abandoned sign-in frees it.
"""

from __future__ import annotations

import fcntl
import json
import logging
import os
import pty
import re
import select
import signal
import struct
import subprocess
import termios
import time
from datetime import UTC, datetime

import redis
from celery.exceptions import SoftTimeLimitExceeded

from app.ai import cli_registry
from app.ai.cli_providers import (
    SIGN_IN_CANCEL,
    SIGN_IN_CODE_PREFIX,
    SIGN_IN_LOCK_KEY,
    SIGN_IN_SESSION_PREFIX,
    SIGN_IN_SESSION_TTL,
    sign_in_status_key,
)
from app.config import settings
from app.services.outbox import emit_event_standalone
from app.workers.celery_app import celery_app

logger = logging.getLogger(__name__)

# Timeouts (seconds). The sum bounds how long a sign-in can hold the worker.
_URL_WAIT = 90  # for the authorize URL to appear on the pty
_CODE_WAIT = 300  # for the user to authorize in a browser and paste the code
_EXCHANGE_WAIT = 90  # for the CLI to exchange the code and write credentials

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
# OSC-8 hyperlink: ESC ] 8 ; params ; URI  ST(ESC \ or BEL). The URI here is the
# clean, un-line-wrapped authorize URL — the plain-text copy is wrapped by the
# terminal and unreliable, so prefer this.
_OSC8_RE = re.compile(r"\x1b\]8;[^;]*;([^\x1b\x07]+)(?:\x1b\\|\x07)")


def _redis() -> redis.Redis:
    # run_sign_in BLPOPs for up to _CODE_WAIT; redis-py >= 8 would cut any
    # read off after its default 5 s socket timeout.
    return redis.from_url(settings.redis_url, decode_responses=True, socket_timeout=_CODE_WAIT + 30)


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _set_session(r: redis.Redis, session_id: str, **fields) -> None:
    fields["updated_at"] = _now_iso()
    r.set(f"{SIGN_IN_SESSION_PREFIX}{session_id}", json.dumps(fields), ex=SIGN_IN_SESSION_TTL)


def _clean(text: str) -> str:
    """Strip ANSI + OSC-8 escapes so a transcript tail is human-readable."""
    text = _OSC8_RE.sub("", text)
    text = re.sub(r"\x1b\][^\x07\x1b]*(?:\x1b\\|\x07)", "", text)
    text = _ANSI_RE.sub("", text)
    # Charset-select (ESC ( B / ESC ( 0), other 2-byte escapes, and shift-in/out.
    text = re.sub(r"\x1b[()][0-9A-Za-z]", "", text)
    text = re.sub(r"\x1b[=>]", "", text)
    return text.replace("\r", "").replace("\x0f", "").replace("\x0e", "")


def _is_complete_url(url: str | None) -> bool:
    """A usable authorize URL has all PKCE params — a pty-truncated one won't."""
    return bool(url) and "redirect_uri" in url and "state=" in url and "code_challenge=" in url


def _extract_url(buf: str, pattern: re.Pattern[str]) -> str | None:
    """The CLI's sign-in link in its output so far, once it is whole."""
    for m in _OSC8_RE.finditer(buf):
        cand = m.group(1)
        if pattern.match(cand) and _is_complete_url(cand):
            return cand
    m = pattern.search(_ANSI_RE.sub("", buf))
    return m.group(0) if m and _is_complete_url(m.group(0)) else None


def read_credential_status(cli: str) -> dict:
    """One CLI's sign-in status, from its provider (``CliProvider.sign_in_status``). Never raises."""
    snap: dict = {"state": "known", "checked_at": _now_iso()}
    try:
        snap.update(cli_registry.CLIS[cli].provider_class().sign_in_status())
    except Exception as e:
        logger.warning("%s sign-in status failed: %s", cli, e)
        snap.update(logged_in=False, valid=False, exists=False)
    return snap


def _wait_for_url(
    master_fd: int, proc: subprocess.Popen, transcript: list[str], deadline: float, pattern: re.Pattern[str]
) -> str | None:
    buf = ""
    while time.monotonic() < deadline:
        rlist, _, _ = select.select([master_fd], [], [], 0.5)
        if rlist:
            try:
                chunk = os.read(master_fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            text = chunk.decode("utf-8", "replace")
            transcript.append(text)
            buf += text
            url = _extract_url(buf, pattern)
            if url:
                return url
        elif proc.poll() is not None:
            break  # CLI exited before emitting a URL
    return _extract_url(buf, pattern)


def _diagnose_failure(cleaned: str, returncode: int | None) -> str:
    """Turn the CLI's post-code output into a human-actionable error message."""
    low = cleaned.lower()
    if "too many requests" in low or "rate limit" in low or "429" in low:
        return "The sign-in service is rate-limiting right now. Wait about a minute, then try again."
    if "invalid" in low or "expired" in low or "did not match" in low:
        return "That authorization code was invalid or expired. Start over and paste a fresh code promptly."
    # Fall back to the last meaningful line (skip spinner frames / masked input).
    spinner = set("·✢*✶✻✽ ")
    lines = [
        ln.strip()
        for ln in cleaned.splitlines()
        if ln.strip() and not set(ln.strip()) <= {"*"} and not set(ln.strip()) <= spinner
    ]
    last = lines[-1][:200] if lines else ""
    return f"Sign-in did not complete (CLI exit {returncode}). {last}".strip()


# The longest first-sign-in setup any CLI needs, such as installing the program.
_SETUP_WAIT = max(spec.sign_in_setup_seconds for spec in cli_registry.CLIS.values())


@celery_app.task(
    name="app.workers.cli_signin_tasks.run_sign_in",
    bind=True,
    soft_time_limit=_SETUP_WAIT + _URL_WAIT + _CODE_WAIT + _EXCHANGE_WAIT + 30,
    time_limit=_SETUP_WAIT + _URL_WAIT + _CODE_WAIT + _EXCHANGE_WAIT + 90,
)
def run_sign_in(self, session_id: str, cli: str) -> dict:
    """Run one CLI's login in a terminal, passing its link and the pasted code through Redis."""
    spec = cli_registry.get(cli)
    if spec is None:
        raise ValueError(f"Unknown CLI {cli!r}")
    provider = spec.provider_class()
    r = _redis()
    master_fd: int | None = None
    proc: subprocess.Popen | None = None
    transcript: list[str] = []
    started_at = time.time()

    def fail(message: str, state: str = "error") -> dict:
        tail = _clean("".join(transcript))[-600:].strip()
        _set_session(r, session_id, state=state, message=message, transcript_tail=tail)
        logger.warning("%s sign-in %s %s: %s", cli, session_id[:8], state, message)
        return {"status": state, "session_id": session_id}

    try:
        _set_session(r, session_id, state="starting")
        argv, env = provider.sign_in_command()

        master_fd, slave_fd = pty.openpty()
        # Force a very wide window. At the default 80 columns the CLI wraps the
        # long OAuth authorize URL, truncating the OSC-8 hyperlink target we
        # parse (dropping redirect_uri and everything after) → "Invalid OAuth
        # Request". A 1000-column pty keeps the URL on one line.
        try:
            fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, struct.pack("HHHH", 50, 1000, 0, 0))
        except Exception:
            pass
        proc = subprocess.Popen(
            argv,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            env=env,
            close_fds=True,
            start_new_session=True,
        )
        os.close(slave_fd)

        url = _wait_for_url(master_fd, proc, transcript, time.monotonic() + _URL_WAIT, provider.sign_in_url)
        if not url:
            return fail("Timed out waiting for the authorization URL from the CLI.")
        _set_session(r, session_id, state="awaiting_code", url=url)

        popped = r.blpop([f"{SIGN_IN_CODE_PREFIX}{session_id}"], timeout=_CODE_WAIT)
        if popped is None:
            return fail("Timed out waiting for the authorization code. Please retry.", state="timeout")
        code = popped[1].strip()
        if code == SIGN_IN_CANCEL:
            _set_session(r, session_id, state="cancelled", message="Sign-in canceled.")
            return {"status": "cancelled", "session_id": session_id}

        _set_session(r, session_id, state="exchanging", url=url)
        os.write(master_fd, (code + "\r").encode("utf-8"))

        # Wait for the CLI to report the sign-in (CliProvider.signed_in_since),
        # reading its output meanwhile so a failure has a readable transcript.
        fresh: dict | None = None
        deadline = time.monotonic() + _EXCHANGE_WAIT
        while time.monotonic() < deadline:
            rlist, _, _ = select.select([master_fd], [], [], 1.0)
            if rlist:
                try:
                    chunk = os.read(master_fd, 4096)
                    if chunk:
                        transcript.append(chunk.decode("utf-8", "replace"))
                except OSError:
                    pass
            exited = proc.poll() is not None
            fresh = provider.signed_in_since(started_at, exited)
            if fresh is not None or exited:
                break

        logger.info("%s sign-in %s post-code output: %s", cli, session_id[:8], _clean("".join(transcript))[-800:])

        if fresh is not None:
            snap = read_credential_status(cli)
            r.set(sign_in_status_key(cli), json.dumps(snap))
            _set_session(
                r,
                session_id,
                state="success",
                message=f"{spec.label} signed in.",
                expires_at=fresh.get("expires_at"),
                expires_at_iso=fresh.get("expires_at_iso"),
                subscription_type=fresh.get("subscription_type"),
            )
            logger.info("%s sign-in %s succeeded (expires %s)", cli, session_id[:8], fresh.get("expires_at_iso"))
            return {"status": "ok", "session_id": session_id}

        return fail(_diagnose_failure(_clean("".join(transcript)), proc.poll()))
    except SoftTimeLimitExceeded:
        return fail("Sign-in timed out.", state="timeout")
    except Exception as e:
        logger.exception("%s sign-in %s crashed", cli, session_id[:8])
        return fail(f"Unexpected error: {e}")
    finally:
        if proc is not None and proc.poll() is None:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except Exception:
                pass
        if master_fd is not None:
            try:
                os.close(master_fd)
            except Exception:
                pass
        # Release the single-active-run lock the api acquired for this session.
        try:
            if r.get(SIGN_IN_LOCK_KEY) == session_id:
                r.delete(SIGN_IN_LOCK_KEY)
        except Exception:
            pass
        try:
            r.close()
        except Exception:
            pass


@celery_app.task(name="app.workers.cli_signin_tasks.refresh_sign_in_status")
def refresh_sign_in_status(cli: str | None = None) -> dict:
    """Publish fresh sign-in snapshots to Redis: one CLI's, or every enabled CLI's (the scheduled run).

    Returns the snapshot for ``cli``, or ``{cli: snapshot}`` for the scheduled run.
    """
    from app.ai.cli_providers import enabled

    clis = [cli] if cli else sorted(enabled())
    statuses = {name: read_credential_status(name) for name in clis}
    r = _redis()
    try:
        for name, status in statuses.items():
            # Emit cli_signin.expired once, on the check where a sign-in goes
            # from valid to invalid. The stored status of the last check is
            # what it is compared with.
            try:
                prior_raw = r.get(sign_in_status_key(name))
                prior = json.loads(prior_raw) if prior_raw else None
            except Exception:
                prior = None
            r.set(sign_in_status_key(name), json.dumps(status))
            was_valid = bool(prior and prior.get("logged_in") and prior.get("valid", True))
            now_valid = bool(status.get("logged_in") and status.get("valid", True))
            if was_valid and not now_valid:
                from app.workers.db import run_async

                run_async(
                    emit_event_standalone(
                        "cli_signin.expired",
                        subject_type="cli",
                        subject_id=name,
                        audience="admin",
                    )
                )
    finally:
        try:
            r.close()
        except Exception:
            pass
    return statuses[cli] if cli else statuses
