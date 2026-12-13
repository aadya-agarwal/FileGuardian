"""
FileGuardian – Event Correlation / Deduplication

inotify (watchdog) may fire multiple raw events for a single logical operation
(e.g., a write is reported as MODIFY + CLOSE_WRITE, or a move as two events).
This module:
  1. Groups events within a short time window (150ms) by (file_path, operation).
  2. Merges duplicates, combining access counts and keeping the richest process/user attribution.
  3. Emits each merged event once, from a single background flusher thread.

Earlier versions started one threading.Timer per event key, so a burst of N
distinct files created N threads. A single flusher keeps thread count constant.
"""
import time
import threading
import logging
from typing import Callable, Dict, Tuple

logger = logging.getLogger(__name__)

_DEDUP_WINDOW = 0.15          # seconds (150ms deduplication window)
_TICK         = 0.025         # flusher wake-up interval
_CORRELATION_LOCK = threading.Lock()
_wakeup = threading.Event()

# pending buffer: key -> (event_dict, emit_at, callback)
_pending: Dict[str, Tuple[dict, float, Callable[[dict], None]]] = {}
_flusher: threading.Thread = None


def _make_key(ev: dict) -> str:
    path = ev.get("file_path", "")
    op   = ev.get("operation", "")
    op_bucket = {
        "CLOSE_WRITE": "MODIFY",
        "ATTRIB":      "CHMOD",
    }.get(op, op)
    if ev.get("moved_to"):
        op_bucket += "::AWAY"     # a file renamed away, then replaced by another rename: two facts
    return f"{path}::{op_bucket}"


def _merge(existing: dict, incoming: dict) -> dict:
    """
    Merge two events, preferring non-None / non-unknown values from incoming.
    Accumulates access counts so raw event bursts preserve exact access volumes.
    """
    merged = dict(existing)
    for k, v in incoming.items():
        if v is not None and v != "unknown" and v != -1:
            merged[k] = v
    if incoming.get("timestamp", float("inf")) < existing.get("timestamp", float("inf")):
        merged["timestamp"] = incoming["timestamp"]
    merged["access_count"] = existing.get("access_count", 1) + incoming.get("access_count", 1)
    src_existing = existing.get("source", "")
    src_incoming = incoming.get("source", "")
    if src_existing and src_incoming and src_incoming not in src_existing:
        merged["source"] = f"{src_existing}+{src_incoming}"
    # Never let an unattributed duplicate overwrite an event that was attributed to a process
    if existing.get("pid") and not incoming.get("pid"):
        for k in ("pid", "process_name", "exe", "cmdline", "ppid", "parent_name",
                  "attribution_source", "attribution_confidence"):
            merged[k] = existing.get(k)
    return merged


def _ensure_flusher() -> None:
    global _flusher
    if _flusher is not None and _flusher.is_alive():
        return
    _flusher = threading.Thread(target=_flush_loop, daemon=True, name="event-correlator")
    _flusher.start()


def _flush_loop() -> None:
    while True:
        _wakeup.wait(_TICK)
        _wakeup.clear()
        now = time.monotonic()
        with _CORRELATION_LOCK:
            due = [k for k, (_, emit_at, _) in _pending.items() if emit_at <= now]
            batch = [_pending.pop(k) for k in due]
        for ev, _, cb in batch:
            try:
                cb(ev)
            except Exception as exc:
                logger.error("Correlation callback failed: %s", exc)


def submit(event: dict, callback: Callable[[dict], None]) -> None:
    """
    Submit an event for correlation. callback(merged_event) is called once,
    _DEDUP_WINDOW after the first event for this (path, operation) key arrived.
    """
    if "access_count" not in event:
        event["access_count"] = 1

    key = _make_key(event)
    with _CORRELATION_LOCK:
        if key in _pending:
            existing_ev, emit_at, cb = _pending[key]
            _pending[key] = (_merge(existing_ev, event), emit_at, cb)
            logger.debug("Correlated duplicate event key=%s", key)
        else:
            _pending[key] = (event, time.monotonic() + _DEDUP_WINDOW, callback)
    _ensure_flusher()


def pending_count() -> int:
    with _CORRELATION_LOCK:
        return len(_pending)


def flush_all(callback: Callable[[dict], None] = None) -> None:
    """Immediately emit all pending events (call on shutdown)."""
    with _CORRELATION_LOCK:
        items = list(_pending.values())
        _pending.clear()
    for ev, _, cb in items:
        try:
            (callback or cb)(ev)
        except Exception as exc:
            logger.error("flush_all callback failed: %s", exc)
