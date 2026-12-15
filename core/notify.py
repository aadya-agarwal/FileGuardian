"""
FileGuardian – alerts by email.

The mail server is set with environment variables, so its password is never in the database,
in a backup of it, or on a web page. The first alert is sent at once; further ones are
collected and sent together, because an attack can raise hundreds within a minute.
"""
import logging
import queue
import smtplib
import ssl
import threading
import time
from datetime import datetime, timezone
from email.message import EmailMessage
from typing import List, Optional

import config
from core import monitor
from database import db

logger = logging.getLogger(__name__)

SETTING = "email_min_severity"
LEVELS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
COLLECT_SECS = 300.0             # at most one email in this time
RETRY_SECS = 120.0
MAX_IN_EMAIL = 50
_LOCAL = ("localhost", "127.0.0.1", "::1")

_alerts: "queue.Queue" = queue.Queue(maxsize=10_000)
_thread: Optional[threading.Thread] = None
_stop = threading.Event()
last_sent: Optional[float] = None
last_error: Optional[str] = None


def configured() -> bool:
    return bool(config.SMTP_HOST and config.ALERT_EMAIL_TO) and not config.DEMO_MODE


def min_severity() -> str:
    level = str(db.get_policy_config().get(SETTING) or "").upper()
    return level if level in LEVELS else "HIGH"


def _send(subject: str, body: str) -> None:
    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = config.ALERT_EMAIL_FROM or config.SMTP_USER or "fileguardian@localhost"
    message["To"] = ", ".join(config.ALERT_EMAIL_TO)
    message.set_content(body)
    context = ssl.create_default_context()                   # checks the server's certificate
    if config.SMTP_PORT == 465:
        server = smtplib.SMTP_SSL(config.SMTP_HOST, config.SMTP_PORT, timeout=20, context=context)
    else:
        server = smtplib.SMTP(config.SMTP_HOST, config.SMTP_PORT, timeout=20)
    with server:
        if config.SMTP_PORT != 465:
            server.ehlo()
            if server.has_extn("starttls"):
                server.starttls(context=context)
            elif config.SMTP_HOST not in _LOCAL:
                raise smtplib.SMTPException("the mail server offers no encryption, so nothing was sent")
        if config.SMTP_USER:
            server.login(config.SMTP_USER, config.SMTP_PASSWORD)
        server.send_message(message)


def _in_words(exc: Exception) -> str:
    """Short and without the server's answer, which may repeat the account name."""
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return "the mail server refused the user name or password"
    if isinstance(exc, ssl.SSLError):
        return "the mail server's certificate could not be verified"
    if isinstance(exc, (OSError, smtplib.SMTPServerDisconnected)) and not isinstance(exc, smtplib.SMTPResponseException):
        return str(exc) if type(exc) is smtplib.SMTPException else "the mail server could not be reached"
    return f"the mail server refused the message ({type(exc).__name__})"


def _deliver(subject: str, body: str) -> None:
    global last_sent, last_error
    try:
        _send(subject, body)
    except Exception as exc:
        last_error = _in_words(exc)
        logger.error("Could not send the alert email: %s", last_error)
        raise
    last_sent, last_error = time.time(), None


def _one_line(text) -> str:
    """File names may contain line breaks, which must not be able to forge lines of the email."""
    return "".join(c if c.isprintable() else "?" for c in str(text or ""))


def _compose(alerts: List[dict]) -> tuple:
    worst = max((a["severity"] for a in alerts), key=LEVELS.index)
    count = "1 alert" if len(alerts) == 1 else f"{len(alerts)} alerts"
    lines = []
    for alert in alerts[:MAX_IN_EMAIL]:
        when = datetime.fromtimestamp(alert["timestamp"], timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        lines.append(f"{when}  {alert['severity']}  {_one_line(alert['rule_id'])}\n    {_one_line(alert['reason'])}")
        if alert.get("process"):
            lines[-1] += f"\n    by {_one_line(alert['process'])}"
    if len(alerts) > MAX_IN_EMAIL:
        lines.append(f"... and {len(alerts) - MAX_IN_EMAIL} more")
    return f"FileGuardian: {count}, worst: {worst}", "\n\n".join(lines) + "\n\nOpen the FileGuardian dashboard for details.\n"


def send_test() -> None:
    _deliver("FileGuardian: test email", "Alert emails work.\n")


def on_event(ev: dict) -> None:
    """Called for every event; must not wait for the mail server."""
    severity = ev.get("severity")
    if ev.get("status") != "SUSPICIOUS" or severity not in LEVELS or LEVELS.index(severity) < LEVELS.index(min_severity()):
        return
    process = f"{ev['process_name']} (PID {ev['pid']}, user {ev.get('username')})" if ev.get("pid") else None
    try:
        _alerts.put_nowait({"timestamp": ev.get("timestamp", time.time()), "severity": severity, "rule_id": ev.get("rule_id"),
                            "reason": ev.get("reason"), "process": process})
    except queue.Full:
        pass                                 # the dashboard still has all of them


def _run() -> None:
    waiting: List[dict] = []
    not_before = 0.0
    while not _stop.is_set():
        try:
            waiting.append(_alerts.get(timeout=0.5))
            if not_before == 0.0:            # the first one: give the others of the same moment a chance
                not_before = time.monotonic() + 2
            continue
        except queue.Empty:
            pass
        if waiting and time.monotonic() >= not_before:
            try:
                _deliver(*_compose(waiting))
                waiting, not_before = [], time.monotonic() + COLLECT_SECS
            except Exception:
                waiting, not_before = waiting[-1000:], time.monotonic() + RETRY_SECS


def start() -> None:
    global _thread
    if not configured() or (_thread is not None and _thread.is_alive()):
        return
    _stop.clear()
    monitor.add_event_callback(on_event)
    _thread = threading.Thread(target=_run, daemon=True, name="alert-email")
    _thread.start()
    logger.info("Alert emails are on (server %s)", config.SMTP_HOST)


def stop() -> None:
    global _thread
    monitor.remove_event_callback(on_event)
    _stop.set()
    if _thread is not None:
        _thread.join(timeout=3)
        _thread = None
