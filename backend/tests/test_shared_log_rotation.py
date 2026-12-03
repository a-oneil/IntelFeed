"""Several processes share each log file; rotation must not strand any of them."""

import logging
import subprocess
import sys
from pathlib import Path

from app.core.logging import SharedRotatingFileHandler

BACKEND = Path(__file__).resolve().parents[1]

WRITER = """
import logging, os, sys
from app.core.logging import SharedRotatingFileHandler
h = SharedRotatingFileHandler(sys.argv[1], maxBytes=4000, backupCount=200)
fork = sys.argv[3] == "fork"
pid = os.fork() if fork else None
name = sys.argv[2] + ("child" if pid == 0 else "")
for i in range(300):
    h.handle(logging.LogRecord("t", logging.INFO, "", 0, f"{name}-{i}", None, None))
if pid:
    sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
"""


def _record(msg: str) -> logging.LogRecord:
    return logging.LogRecord("t", logging.INFO, "", 0, msg, None, None)


def test_writer_follows_a_rotation_done_by_another(tmp_path):
    path = tmp_path / "jobs.log"
    a = SharedRotatingFileHandler(path, maxBytes=1000, backupCount=1)
    b = SharedRotatingFileHandler(path, maxBytes=1000, backupCount=1)
    try:
        b.handle(_record("before"))
        for i in range(400):
            a.handle(_record(f"filler {i}"))
        b.handle(_record("after"))
        assert "after" in path.read_text()
    finally:
        a.close()
        b.close()


def test_concurrent_and_forked_writers_lose_nothing(tmp_path):
    path = tmp_path / "jobs.log"
    procs = [
        subprocess.Popen(
            [sys.executable, "-c", WRITER, str(path), f"w{n}", "fork" if n % 2 else "plain"],
            cwd=BACKEND,
            stderr=subprocess.PIPE,
            text=True,
        )
        for n in range(4)
    ]
    for proc in procs:
        _, err = proc.communicate(timeout=50)
        assert proc.returncode == 0, err
        assert "Logging error" not in err, err

    names = ["w0", "w1", "w1child", "w2", "w3", "w3child"]
    written = [line for f in tmp_path.glob("jobs.log*") for line in f.read_text().splitlines()]
    assert sorted(written) == sorted(f"{n}-{i}" for n in names for i in range(300))
    assert path.with_name("jobs.log.1").exists()
