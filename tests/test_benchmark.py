"""
The benchmark must leave no trace. It used to write its made-up events into the real
history, where a large run also raised hundreds of fake alerts.
"""
import os
import threading

import pytest

import config
from core import benchmarking
from database import db


def _snapshot():
    with db.get_read_db() as conn:
        return {t: conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
                for t in ("events", "incidents", "perf_samples", "policy_audit_trail")}


def _event(path):
    return {"timestamp": 1.0, "file_path": path, "operation": "CREATE"}


def _recorded(path):
    with db.get_read_db() as conn:
        return conn.execute("SELECT COUNT(*) FROM events WHERE file_path=?", (path,)).fetchone()[0] == 1


def test_benchmark_leaves_history_and_disk_untouched(monkeypatch):
    db.init_db()
    sample = db.insert_perf_sample           # the app's own sampler may be running in the background
    monkeypatch.setattr(db, "insert_perf_sample",
                        lambda *a, **k: threading.current_thread() is threading.main_thread() and sample(*a, **k))
    before, files = _snapshot(), set(os.listdir(config.DATA_DIR))
    results = benchmarking.run_benchmark(num_events=300)["results"]     # enough to trip the repeated-change rule
    assert results["success_count"] == 300 and results["fail_count"] == 0
    assert results["db_write_latency_ms"]["p50"] > 0                    # still measures real database writes
    assert _snapshot() == before
    assert set(os.listdir(config.DATA_DIR)) - files <= {"fileguardian.db-wal", "fileguardian.db-shm"}


def test_real_events_during_a_benchmark_are_still_recorded():
    """Only the benchmark's own thread may be redirected, never the monitor's."""
    db.init_db()
    with db.temporary_database():
        worker = threading.Thread(target=lambda: db.insert_event(_event("/real/during_benchmark")))
        worker.start()
        worker.join()
        db.insert_event(_event("/fake/benchmark"))
        assert _recorded("/fake/benchmark") and not _recorded("/real/during_benchmark")
    assert _recorded("/real/during_benchmark") and not _recorded("/fake/benchmark")


def test_the_real_database_is_back_in_use_after_a_failed_benchmark():
    db.init_db()
    with pytest.raises(RuntimeError), db.temporary_database():
        raise RuntimeError("benchmark crashed")
    db.insert_event(_event("/real/after_crash"))
    assert _recorded("/real/after_crash")
