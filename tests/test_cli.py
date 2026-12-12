"""
CLI tests: run fileguardian_cli.py as a real subprocess with piped output, the way
it is used in scripts, CI and `| tee`. Piped output used to break on Windows
(cp1252 cannot encode the box-drawing characters), and the error was swallowed.
"""
import logging
import os
import subprocess
import sys
import tempfile
import threading
import time

from core import monitor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLI = os.path.join(ROOT, "fileguardian_cli.py")
ANSI_ESCAPE = "\x1b["


def _env(tmp: str) -> dict:
    env = dict(os.environ,
               FILEGUARDIAN_DATA_DIR=os.path.join(tmp, "data"),
               FILEGUARDIAN_LOG_DIR=os.path.join(tmp, "logs"))
    env.pop("NO_COLOR", None)
    env.pop("PYTHONIOENCODING", None)     # reproduce the default (cp1252 on Windows) pipe encoding
    env.pop("PYTHONUTF8", None)
    return env


def _run_cli_and_touch(files: dict, duration: float = 8.0, extra_args=()) -> tuple:
    """Start the CLI, wait until it is watching, create `files`, return (exit code, output)."""
    tmp = tempfile.mkdtemp(prefix="fg_cli_test_")
    watch = os.path.join(tmp, "watch")
    os.makedirs(watch)
    proc = subprocess.Popen(
        [sys.executable, CLI, watch, "--duration", str(duration), *extra_args],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=_env(tmp), cwd=ROOT,
    )
    lines, ready = [], threading.Event()

    def reader():
        for raw in proc.stdout:
            line = raw.decode("utf-8", "replace")
            lines.append(line)
            if "Press Ctrl+C to stop" in line:
                ready.set()

    t = threading.Thread(target=reader, daemon=True)
    t.start()
    assert ready.wait(30), "CLI never reported it was ready:\n" + "".join(lines)
    time.sleep(0.5)                       # let the watcher settle
    for name, content in files.items():
        with open(os.path.join(watch, name), "w", encoding="utf-8") as fh:
            fh.write(content)
    code = proc.wait(timeout=duration + 30)
    t.join(timeout=5)
    return code, "".join(lines)


def test_cli_shows_events_when_output_is_piped():
    code, out = _run_cli_and_touch({"notes.txt": "hello", "deploy.key": "secret"})
    assert code == 0, out
    assert "notes.txt" in out and "deploy.key" in out
    assert "SUSPICIOUS" in out and "Sensitive file type created, changed or deleted" in out
    assert "Total events:" in out                      # clean shutdown summary after --duration
    assert "UnicodeEncodeError" not in out and "Traceback" not in out


def test_cli_disables_colour_when_not_a_terminal():
    _, out = _run_cli_and_touch({"plain.txt": "x"}, duration=5)
    assert ANSI_ESCAPE not in out


def test_cli_help():
    out = subprocess.run([sys.executable, CLI, "--help"], capture_output=True, text=True, cwd=ROOT, timeout=60)
    assert out.returncode == 0
    assert "--duration" in out.stdout and "--no-color" in out.stdout


# ─── Listener failures must be visible ────────────────────────────────────────

def test_failing_listener_is_reported_once_then_quiet(caplog):
    from database import db
    db.init_db()

    def broken_listener(ev):
        raise RuntimeError("boom")

    monitor._failed_callbacks.discard(broken_listener.__qualname__)
    monitor.add_event_callback(broken_listener)
    try:
        with caplog.at_level(logging.DEBUG, logger="core.monitor"):
            for i in range(3):
                monitor._on_correlated_event({"timestamp": time.time(), "file_path": f"/tmp/listener_{i}",
                                              "operation": "MODIFY", "source": "test"})
    finally:
        monitor.remove_event_callback(broken_listener)

    warnings = [r for r in caplog.records if r.levelno == logging.WARNING and "broken_listener" in r.getMessage()]
    assert len(warnings) == 1
    assert warnings[0].exc_info and "boom" in str(warnings[0].exc_info[1])
