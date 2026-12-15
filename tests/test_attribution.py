"""
Who made a change. The kernel tests need root on Linux 5.9 (CI runs them with sudo); the
Windows ones need no rights. Every test uses real processes on a real watched folder.
"""
import os
import subprocess
import sys
import tempfile
import time

import pytest

import config
from core import incident_manager, monitor, policy_engine
from database import db

ROOT_ON_LINUX = config.IS_LINUX and os.geteuid() == 0
kernel = pytest.mark.skipif(not ROOT_ON_LINUX, reason="needs root on Linux")
windows = pytest.mark.skipif(not config.IS_WINDOWS, reason="Windows only")


@pytest.fixture
def folder(monkeypatch):
    db.init_db()
    monkeypatch.setattr(policy_engine, "refresh_rules_from_db", lambda: None)
    monkeypatch.setattr(config, "REPEATED_ACCESS_THRESHOLD", 100_000)
    root = os.path.realpath(tempfile.mkdtemp(prefix="fg_who_"))
    yield root
    monitor.stop_monitoring()


def _run(folder, script):
    subprocess.run(["bash", "-c", script], cwd=folder, check=True)


def _event(folder, name, operation, timeout=20.0):
    path = os.path.join(folder, name)
    deadline = time.time() + timeout
    while time.time() < deadline:
        for ev in db.get_events(limit=300):
            if ev["file_path"] == path and ev["operation"] == operation:
                return ev
        time.sleep(0.05)
    pytest.fail(f"no {operation} event for {name}")


# ─── Linux, kernel ────────────────────────────────────────────────────────────

@kernel
@pytest.mark.parametrize("script, name, operation, program", [
    ("touch new.txt", "new.txt", "CREATE", "touch"),
    ("rm old.txt", "old.txt", "DELETE", "rm"),
    ("mv old.txt moved.txt", "moved.txt", "RENAME", "mv"),
    ("chmod 600 old.txt", "old.txt", "CHMOD", "chmod"),
    ("cp old.txt copy.txt", "copy.txt", "CREATE", "cp"),
    ("echo changed >> old.txt", "old.txt", "MODIFY", "bash"),
])
def test_kernel_names_even_the_shortest_command(folder, script, name, operation, program):
    with open(os.path.join(folder, "old.txt"), "w") as fh:
        fh.write("original")
    assert monitor.start_monitoring(folder) and monitor._kernel_watch.running
    _run(folder, script)
    ev = _event(folder, name, operation)
    assert ev["process_name"] == program and ev["pid"] > 0
    assert ev["exe"].endswith("/" + program) and ev["attribution_confidence"].startswith("VERIFIED")


@kernel
def test_kernel_does_not_miss_under_load(folder):
    monitor.start_monitoring(folder)
    _run(folder, "for i in $(seq 100); do touch f$i; done")
    _event(folder, "f100", "CREATE", timeout=20)
    names = [e["process_name"] for e in db.get_events(limit=1000) if e["file_path"].startswith(folder) and e["operation"] == "CREATE"]
    assert len(names) == 100 and names.count("touch") >= 98, names


@kernel
def test_removing_a_folder_names_the_program_for_the_files_inside(folder):
    os.makedirs(os.path.join(folder, "a", "b"))
    open(os.path.join(folder, "a", "b", "c.txt"), "w").close()
    monitor.start_monitoring(folder)
    _run(folder, "rm -r a")
    ev = _event(folder, os.path.join("a", "b", "c.txt"), "DELETE")
    assert ev["process_name"] == "rm" and ev["attribution_confidence"].split()[0] in ("VERIFIED", "HIGH")


@kernel
def test_paths_are_reported_as_watched_through_a_link(folder):
    link = folder + "_link"
    os.symlink(folder, link)
    os.mkdir(os.path.join(folder, "sub"))
    try:
        monitor.start_monitoring(os.path.join(link, "sub"))
        _run(folder, "touch sub/through_link.txt")
        assert _event(os.path.join(link, "sub"), "through_link.txt", "CREATE")["process_name"] == "touch"
    finally:
        os.remove(link)


@kernel
def test_kernel_watch_follows_a_change_of_folder_and_stops(folder):
    other = os.path.realpath(tempfile.mkdtemp(prefix="fg_who2_"))
    monitor.start_monitoring(folder)
    monitor.start_monitoring(other)
    _run(other, "touch here.txt")
    assert _event(other, "here.txt", "CREATE")["process_name"] == "touch"
    descriptors = len(os.listdir("/proc/self/fd"))
    for _ in range(5):
        monitor._kernel_watch.start(other)
    assert len(os.listdir("/proc/self/fd")) <= descriptors + 1
    monitor.stop_monitoring()
    assert not monitor._kernel_watch.running


@pytest.mark.skipif(not config.IS_LINUX or ROOT_ON_LINUX, reason="Linux without root")
def test_without_root_it_stays_off_and_events_still_arrive(folder):
    monitor.start_monitoring(folder)
    assert not monitor._kernel_watch.running
    _run(folder, "touch new.txt")
    assert _event(folder, "new.txt", "CREATE")


# ─── Without kernel help: who has the file open for writing ───────────────────

# Windows reports a change when it reaches the disk, hence fsync
_HOLD = "import os\nf = open({path!r}, {mode!r})\nprint(1, flush=True)\ninput()\n{work}\ninput()"


def _hold(path, mode, work="pass"):
    """A process that opens the file, does its work on request, and keeps the file open."""
    proc = subprocess.Popen([sys.executable, "-c", _HOLD.format(path=path, mode=mode, work=work)],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    proc.stdout.readline()
    return proc


@pytest.mark.skipif(ROOT_ON_LINUX, reason="the kernel answers instead")
def test_the_writer_is_named_and_readers_are_not(folder, monkeypatch):
    if config.IS_WINDOWS:
        from core import win_writers
        monkeypatch.setattr(win_writers, "TIMEOUT_SECS", 5.0)         # this is about the answer, not its speed
    path = os.path.join(folder, "report.txt")
    with open(path, "w") as fh:
        fh.write("original")
    reader, writer = _hold(path, "r"), None
    try:
        monitor.start_monitoring(folder)
        with open(path, "a") as fh:
            fh.write("by the tests, closed at once")
        assert _event(folder, "report.txt", "MODIFY")["process_name"] == "unattributed", "a reader was blamed"
        time.sleep(0.3)
        since = time.time()
        # Again and again: on a busy computer a single lookup may take too long and is then skipped
        writer = _hold(path, "a", "import time\nfor _ in range(60): f.write('changed'); f.flush(); os.fsync(f.fileno()); time.sleep(.25)\n0")
        writer.stdin.write("\n")
        writer.stdin.flush()
        deadline = time.time() + 20
        found = None
        while time.time() < deadline and not found:
            found = next((e for e in db.get_events(limit=50) if e["file_path"] == path and e["timestamp"] > since and e["pid"]), None)
            time.sleep(0.05)
        assert found, "the process writing to the file was not named"
        assert found["process_name"].startswith("python") and "'a'" in found["cmdline"]
        assert found["attribution_confidence"].startswith("MEDIUM")
    finally:
        for proc in (reader, writer):
            if proc:
                proc.kill()
                proc.communicate()


@windows
def test_windows_lookup_is_bounded(monkeypatch):
    from core import win_writers
    monkeypatch.setattr(win_writers, "_timeouts", 0)
    monkeypatch.setattr(win_writers, "_thread", None)
    monkeypatch.setattr(win_writers, "_paused_until", 0.0)
    monkeypatch.setattr(win_writers, "PAUSE_SECS", 3.0)
    monkeypatch.setattr(win_writers, "_find", lambda path: time.sleep(1.2))
    started = time.monotonic()
    for _ in range(10):
        assert win_writers.writer_of("C:\\x") is None
    assert time.monotonic() - started < 1.5               # gives up after three
    monkeypatch.setattr(win_writers, "_find", lambda path: 42)
    time.sleep(3.2)
    assert win_writers.writer_of("C:\\x") == 42             # and tries again later


# ─── What attribution is used for ─────────────────────────────────────────────

def _suspicious(path, name, pid, ppid):
    ev = {"timestamp": time.time(), "file_path": path, "operation": "DELETE", "status": "SUSPICIOUS", "severity": "HIGH",
          "rule_id": "SENSITIVE_EXT", "process_name": name, "pid": pid, "ppid": ppid, "username": "x"}
    ev["id"] = db.insert_event(ev)
    return incident_manager.process_event_for_incidents(ev)


def test_incidents_group_by_process_not_by_program_name():
    db.init_db()
    n = int(time.time() * 1000) % 10**8 + 10**7
    first = _suspicious(f"/g/{n}/a.key", "rm", n, n + 1)
    assert _suspicious(f"/g/{n}/b.key", "rm", n, n + 1) == first                # same process
    assert _suspicious(f"/g/{n}/c.key", "mv", n + 5, n + 1) == first            # another command in the same shell
    assert _suspicious(f"/g/{n}/d.key", "rm", n + 6, n + 7) != first            # somebody else's rm
    assert _suspicious(f"/g/{n}/e.key", "rm", n + 8, 1) != _suspicious(f"/g/{n}/f.key", "rm", n + 9, 1)


def test_ransomware_gets_its_own_incident_whatever_the_process_did_before():
    db.init_db()
    n = int(time.time() * 1000) % 10**8 + 2 * 10**8
    before = _suspicious(f"/h/{n}/a.key", "python3", n, n + 1)
    with db.get_write_db() as conn:
        conn.execute("UPDATE incidents SET status='CLOSED' WHERE grouping_criteria='looks_encrypted'")
    ev = {"timestamp": time.time(), "file_path": f"/h/{n}/b.csv", "operation": "MODIFY", "status": "SUSPICIOUS", "severity": "CRITICAL",
          "rule_id": "MASS_ENCRYPTION", "process_name": "python3", "pid": n, "ppid": n + 1}
    ev["id"] = db.insert_event(ev)
    own = incident_manager.process_event_for_incidents(ev)
    assert own != before and db.get_incident_detail(own)["title"].startswith("Files Look Encrypted")


def test_approved_programs_by_path_cannot_be_imitated(monkeypatch):
    real, fake = (os.path.abspath(p) for p in ("/usr/bin/backup", "/tmp/backup"))
    monkeypatch.setattr(config, "PROTECTED_FILES", [os.path.abspath("/srv/payroll.csv")])
    ev = {"operation": "MODIFY", "file_path": os.path.abspath("/srv/payroll.csv"), "process_name": "backup"}
    monkeypatch.setattr(config, "APPROVED_PROCESSES", [real])
    assert policy_engine.rule_protected_modify({**ev, "exe": real}) is None
    assert policy_engine.rule_protected_modify({**ev, "exe": fake})
    assert policy_engine.rule_protected_modify(ev)
    monkeypatch.setattr(config, "APPROVED_PROCESSES", ["backup"])
    assert policy_engine.rule_protected_modify({**ev, "exe": fake}) is None
