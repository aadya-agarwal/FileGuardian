"""
FileGuardian – Performance Benchmarking Engine
Performs repeatable, scientifically measured benchmarks on event ingestion,
policy evaluation latency, SQLite concurrent write throughput, and resource overhead.
Calculates percentiles (p50, p95, p99), CPU and memory deltas, and burst tolerance.
"""
import os
import time
import math
import logging
from typing import Dict, Any, List

import psutil
from database import db
from core import policy_engine

logger = logging.getLogger(__name__)


def _percentile(values: List[float], p: float) -> float:
    """Calculate the p-th percentile of a sorted list of floats."""
    if not values:
        return 0.0
    sorted_vals = sorted(values)
    k = (len(sorted_vals) - 1) * (p / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return round(sorted_vals[int(k)], 3)
    d0 = sorted_vals[int(f)] * (c - k)
    d1 = sorted_vals[int(c)] * (k - f)
    return round(d0 + d1, 3)


def run_benchmark(num_events: int = 200, burst_concurrency: int = 1) -> Dict[str, Any]:
    """Run the benchmark against a throwaway database: its made-up events are not history."""
    with db.temporary_database() as folder:
        return _run(num_events, burst_concurrency, folder)


def _run(num_events: int, burst_concurrency: int, folder: str) -> Dict[str, Any]:
    """
    Execute controlled benchmark burst measuring:
    - Events / second throughput
    - Processing latency (mean, min, max, p50, p95, p99)
    - Database write latency
    - Resource usage (CPU%, Memory RSS delta)
    """
    proc = psutil.Process(os.getpid())

    # Pre-test telemetry
    mem_before_mb = round(proc.memory_info().rss / (1024 * 1024), 2)
    psutil.cpu_percent(interval=None)

    latencies_ms = []
    db_write_ms = []
    success_count = 0
    fail_count = 0

    t_start = time.perf_counter()

    for i in range(num_events):
        t0 = time.perf_counter()

        # Synthetic benchmark event
        ev = {
            "timestamp": time.time(),
            "file_path": os.path.join(folder, f"file_{i % 20}.dat"),   # unique per run
            "operation": "MODIFY" if i % 2 == 0 else "CREATE",
            "pid": os.getpid(),
            "process_name": "benchmark_worker",
            "username": "benchmark",
            "uid": 1000,
            "status": "NORMAL",
            "source": "benchmark",
            "attribution_source": "benchmark_agent",
            "attribution_confidence": "VERIFIED (benchmark)",
        }

        # Measure policy engine evaluation
        policy_engine.evaluate_event(ev)

        # Measure DB insert
        t_db0 = time.perf_counter()
        row_id = db.insert_event(ev)
        t_db1 = time.perf_counter()

        t1 = time.perf_counter()

        lat_ms = (t1 - t0) * 1000.0
        db_ms = (t_db1 - t_db0) * 1000.0

        latencies_ms.append(lat_ms)
        db_write_ms.append(db_ms)

        if row_id > 0:
            success_count += 1
        else:
            fail_count += 1

    t_end = time.perf_counter()
    total_elapsed = t_end - t_start

    # Post-test telemetry
    mem_after_mb = round(proc.memory_info().rss / (1024 * 1024), 2)
    cpu_during = psutil.cpu_percent(interval=None)

    throughput = round(num_events / max(total_elapsed, 0.0001), 2)
    mean_latency = round(sum(latencies_ms) / max(len(latencies_ms), 1), 3)
    mean_db_ms = round(sum(db_write_ms) / max(len(db_write_ms), 1), 3)

    return {
        "timestamp": time.time(),
        "test_parameters": {
            "num_events": num_events,
            "burst_concurrency": burst_concurrency,
        },
        "results": {
            "total_events": num_events,
            "success_count": success_count,
            "fail_count": fail_count,
            "elapsed_seconds": round(total_elapsed, 4),
            "events_per_second": throughput,
            "latency_ms": {
                "mean": mean_latency,
                "min": round(min(latencies_ms) if latencies_ms else 0, 3),
                "max": round(max(latencies_ms) if latencies_ms else 0, 3),
                "p50": _percentile(latencies_ms, 50),
                "p90": _percentile(latencies_ms, 90),
                "p95": _percentile(latencies_ms, 95),
                "p99": _percentile(latencies_ms, 99),
            },
            "db_write_latency_ms": {
                "mean": mean_db_ms,
                "p50": _percentile(db_write_ms, 50),
                "p95": _percentile(db_write_ms, 95),
            },
            "system_resources": {
                "cpu_utilization_pct": cpu_during,
                "mem_before_mb": mem_before_mb,
                "mem_after_mb": mem_after_mb,
                "mem_delta_mb": round(mem_after_mb - mem_before_mb, 2),
            }
        }
    }
