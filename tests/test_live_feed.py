"""
Live feed tests: the Server-Sent Events stream that every dashboard tab shares.
"""
import json
import os

import pytest

import config
from routes import api as api_routes
from app import app as flask_app

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture
def client():
    flask_app.config["TESTING"] = True
    return flask_app.test_client()


def _open_stream(client):
    resp = client.get("/api/stream", buffered=False)
    assert resp.status_code == 200
    assert resp.mimetype == "text/event-stream"
    return resp, iter(resp.response)


def _text(chunk) -> str:
    return chunk.decode() if isinstance(chunk, bytes) else chunk


def test_stream_delivers_broadcast_events(client):
    resp, chunks = _open_stream(client)
    try:
        assert _text(next(chunks)).startswith("retry:")      # reconnect hint for EventSource
        api_routes._sse_broadcast({"id": 4242, "file_path": "/tmp/x.txt", "status": "NORMAL"})
        frame = _text(next(chunks))
        assert frame.startswith("data: ") and frame.endswith("\n\n")
        assert json.loads(frame[len("data: "):])["id"] == 4242   # id lets the browser de-duplicate
    finally:
        resp.close()


def test_closed_stream_unsubscribes(client):
    before = len(api_routes._sse_queues)
    resp, chunks = _open_stream(client)
    next(chunks)
    assert len(api_routes._sse_queues) == before + 1
    resp.close()
    assert len(api_routes._sse_queues) == before


def test_demo_viewer_cap_refuses_extra_streams(client, monkeypatch):
    """At the cap the server answers 503; the browser feed then falls back to polling."""
    monkeypatch.setattr(config, "DEMO_MODE", True)
    monkeypatch.setattr(config, "DEMO_MAX_STREAMS", 1)
    first, chunks = _open_stream(client)
    try:
        next(chunks)
        assert client.get("/api/stream").status_code == 503
    finally:
        first.close()


def test_live_page_uses_shared_feed_instead_of_polling():
    live = open(os.path.join(ROOT, "templates", "live.html"), encoding="utf-8").read()
    main = open(os.path.join(ROOT, "static", "js", "main.js"), encoding="utf-8").read()
    assert "fgFeed.subscribe(addRow)" in live
    assert "setInterval(pollEvents" not in live          # no per-page 1 s polling any more
    assert main.count("new EventSource(") == 1            # one stream per tab, shared


def test_pages_let_go_of_their_stream():
    """Browsers allow 6 connections per site: pages kept for the Back button held theirs, and the dashboard hung."""
    main = open(os.path.join(ROOT, "static", "js", "main.js"), encoding="utf-8").read()
    assert "addEventListener('pagehide', disconnect)" in main and "source.close()" in main
    assert "addEventListener('visibilitychange', resume)" in main


def test_feed_does_not_drop_events_saved_out_of_order():
    """An alert saved during a burst has a lower id than older changes; the feed used to skip it."""
    main = open(os.path.join(ROOT, "static", "js", "main.js"), encoding="utf-8").read()
    deliver = main.split("function deliver(ev)")[1].split("handlers.forEach")[0]
    assert "seen.has(ev.id)" in deliver and "<=" not in deliver


def test_demo_streams_send_heartbeats_quickly(client, monkeypatch):
    """Dead streams are only detected on write, so demo heartbeats must be frequent."""
    monkeypatch.setattr(config, "DEMO_MODE", True)
    monkeypatch.setattr(api_routes, "SSE_HEARTBEAT_DEMO_SECS", 0.2)
    resp, chunks = _open_stream(client)
    try:
        next(chunks)                                   # retry hint
        # Events left over from other tests may be broadcast first; skip them, but a
        # heartbeat must still arrive well within a few seconds.
        import time
        deadline = time.monotonic() + 3
        got_heartbeat = False
        while time.monotonic() < deadline and not got_heartbeat:
            got_heartbeat = _text(next(chunks)).startswith(": heartbeat")
        assert got_heartbeat
    finally:
        resp.close()
