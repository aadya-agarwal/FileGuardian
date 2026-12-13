"""
One event, one time. Pages used to mix the server's clock (no timezone, no date) with the
visitor's, so on the hosted demo the same event showed two different times.
The server now sends UTC, labelled as such, and the browser shows it in the visitor's timezone.
"""
import csv
import glob
import io
import os
import re
import time

import pytest

import config
from app import app as flask_app
from core import exporter, incident_manager
from core.timefmt import iso_utc
from database import db

MOMENT = 1767225600.0                                    # 2026-01-01 00:00:00 UTC
UTC = "2026-01-01T00:00:00Z"


@pytest.fixture
def client():
    db.init_db()
    flask_app.config["TESTING"] = True
    return flask_app.test_client()


@pytest.fixture
def old_event(client):
    name = f"times_{time.time_ns()}.pem"
    ev = {"timestamp": MOMENT, "file_path": os.path.join(config.DEFAULT_WATCH_DIR, name), "operation": "MODIFY",
          "status": "SUSPICIOUS", "severity": "HIGH", "rule_id": "SENSITIVE_EXT", "reason": "test"}
    ev["id"] = db.insert_event(ev)
    yield ev, incident_manager.process_event_for_incidents(ev)
    with db.get_write_db() as conn:
        conn.execute("DELETE FROM events WHERE id=?", (ev["id"],))


def test_times_are_utc_whatever_the_servers_timezone():
    assert iso_utc(MOMENT) == UTC
    assert iso_utc(None) is None and iso_utc("not a time") is None


def test_page_times_are_machine_readable_and_labelled(client, old_event):
    _, inc_id = old_event
    html = client.get(f"/incident/{inc_id}").get_data(as_text=True)
    assert f'<time datetime="{UTC}">2026-01-01 00:00:00 UTC</time>' in html
    timeline = html.split("<tbody>")[1]
    assert f'datetime="{UTC}"' in timeline                # the event table, not only the summary


def test_a_missing_or_broken_time_is_harmless():
    show = flask_app.jinja_env.filters["datetimeformat"]
    assert show(None) == "—"
    assert "<b>" not in str(flask_app.jinja_env.from_string("{{ v|datetimeformat }}").render(v="<b>x</b>"))


def test_exports_say_which_timezone(client, old_event):
    ev, inc_id = old_event
    rows = list(csv.DictReader(io.StringIO(exporter.export_events_csv(limit=5000))))
    assert next(r for r in rows if r["File Path"] == ev["file_path"])["Timestamp ISO"] == UTC
    rows = list(csv.DictReader(io.StringIO(exporter.export_incidents_csv())))
    assert all(r["Created At ISO"].endswith("Z") for r in rows)


def test_no_page_formats_times_its_own_way():
    """Templates use |datetimeformat and scripts use fgTime(); only main.js formats dates."""
    offenders = []
    for path in glob.glob(os.path.join(config.BASE_DIR, "templates", "*.html")):
        with open(path, encoding="utf-8") as fh:
            src = fh.read()
        offenders += [(os.path.basename(path), m) for m in
                      re.findall(r"toLocale\w*String|timestamp\|int|formatted_time|_iso\b", src)]
    assert offenders == []
