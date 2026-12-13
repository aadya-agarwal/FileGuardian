"""
FileGuardian – Database Concurrency & Lock Stress Test
Spawns 10 concurrent worker threads inserting 500 total events while 5 reader threads
simultaneously query stats and event logs. Verifies ZERO database lock errors.
"""
import os
os.environ.setdefault("FILEGUARDIAN_AUTH", "off")   # feature checks run without signing in
import sys
import time
import threading
import logging

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import conftest  # noqa: F401  (first: a temporary data folder, never the real database in ./data)
from database import db

logging.basicConfig(level=logging.INFO, format="[STRESS] %(message)s")

TOTAL_EVENTS = 500
NUM_WRITER_THREADS = 10
NUM_READER_THREADS = 5

errors = []
inserted_count = 0
count_lock = threading.Lock()


def writer_worker(thread_id: int, events_per_thread: int):
    global inserted_count
    for i in range(events_per_thread):
        ev = {
            "timestamp": time.time(),
            "file_path": f"/tmp/stress_file_{thread_id}_{i}.txt",
            "operation": "MODIFY" if i % 2 == 0 else "CREATE",
            "pid": 1000 + thread_id,
            "process_name": f"worker-{thread_id}",
            "cmdline": f"stress_test --thread {thread_id}",
            "username": "stress_user",
            "uid": 1000,
            "owner": "stress_user",
            "grp": "stress_grp",
            "permissions": "rw-r--r--",
            "perm_octal": "644",
            "file_size": 512,
            "file_type": "-",
            "status": "NORMAL" if i % 5 != 0 else "SUSPICIOUS",
            "severity": "LOW" if i % 5 != 0 else "HIGH",
            "reason": None if i % 5 != 0 else "Stress test high frequency",
            "rule_id": None if i % 5 != 0 else "REPEATED_ACCESS",
            "source": "stress_test",
            "latency_ms": 0.5,
        }
        try:
            row_id = db.insert_event(ev)
            if row_id > 0:
                with count_lock:
                    inserted_count += 1
            else:
                errors.append(f"Thread {thread_id} got row_id {row_id}")
        except Exception as exc:
            errors.append(f"Thread {thread_id} exception: {exc}")
        time.sleep(0.001)


def reader_worker(thread_id: int, stop_event: threading.Event):
    while not stop_event.is_set():
        try:
            stats = db.get_event_stats()
            events = db.get_events(limit=20)
            perf = db.get_recent_perf(10)
        except Exception as exc:
            errors.append(f"Reader thread {thread_id} exception: {exc}")
        time.sleep(0.01)


def run_stress_test():
    print("=" * 60)
    print("  FileGuardian SQLite Concurrency & Lock Stress Test")
    print("=" * 60)

    db.init_db()

    events_per_thread = TOTAL_EVENTS // NUM_WRITER_THREADS
    stop_readers = threading.Event()

    # Start reader threads
    readers = [
        threading.Thread(target=reader_worker, args=(i, stop_readers), name=f"reader-{i}")
        for i in range(NUM_READER_THREADS)
    ]
    for r in readers:
        r.start()

    # Start writer threads
    t0 = time.time()
    writers = [
        threading.Thread(target=writer_worker, args=(i, events_per_thread), name=f"writer-{i}")
        for i in range(NUM_WRITER_THREADS)
    ]
    for w in writers:
        w.start()

    for w in writers:
        w.join()

    dt = time.time() - t0
    stop_readers.set()
    for r in readers:
        r.join()

    eps = inserted_count / max(dt, 0.001)

    print("\n[RESULTS]")
    print(f"  Total events inserted : {inserted_count} / {TOTAL_EVENTS}")
    print(f"  Elapsed time          : {dt:.2f} seconds")
    print(f"  Throughput            : {eps:.1f} events/sec")
    print(f"  Database Lock Errors  : {len(errors)}")

    if errors:
        print("\n[ERRORS ENCOUNTERED]")
        for err in errors[:10]:
            print(f"  - {err}")
        sys.exit(1)
    else:
        print("\n[SUCCESS] Zero database lock errors under high concurrency!")
        sys.exit(0)


if __name__ == "__main__":
    run_stress_test()
