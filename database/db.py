"""
FileGuardian – High-Concurrency SQLite Database Layer
Implements WAL mode, busy timeout, connection lifecycle management,
autocommit write transactions, thread-safe write serialization with retries,
and automatic schema migration.

Architecture:
- Reads: Unblocked, fully concurrent reads directly from SQLite WAL mode.
- Writes: Serialized in-memory via re-entrant mutex (_write_lock) and retry backoff
  to eliminate SQLite file lock contention between threads.
- Lifecycle: Fresh connection per operation with automatic cleanup in finally block.
- Schema: Seamless forward-compatible migrations preserving all historical events.
"""
import os
import sqlite3
import tempfile
import threading
import time
import json
import logging
from contextlib import contextmanager
from typing import Optional, Any

import config
from database import seal

logger = logging.getLogger(__name__)

# Re-entrant thread lock serializes write transactions across threads
_write_lock = threading.RLock()

# Set only inside temporary_database(), and only for the thread that entered it
_thread_db = threading.local()


def _db_path() -> str:
    return getattr(_thread_db, "path", None) or config.DB_PATH


def _connect_db() -> sqlite3.Connection:
    """
    Open a fresh SQLite connection configured for high-concurrency WAL operations.
    NOTE: PRAGMA journal_mode = WAL is executed once in init_db().
    """
    conn = sqlite3.connect(
        _db_path(),
        timeout=60.0,
        isolation_level=None,  # Autocommit mode
        check_same_thread=False
    )
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 60000")
    conn.execute("PRAGMA synchronous = NORMAL")
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


@contextmanager
def get_read_db():
    """Context manager for concurrent read operations."""
    conn = _connect_db()
    try:
        yield conn
    finally:
        conn.close()


# Alias for backward compatibility across modules
get_db = get_read_db


@contextmanager
def get_write_db():
    """Context manager for thread-safe write operations with busy retries."""
    with _write_lock:
        conn = None
        for attempt in range(5):
            try:
                conn = _connect_db()
                break
            except sqlite3.OperationalError:
                if attempt == 4:
                    raise
                time.sleep(0.05 * (attempt + 1))
        try:
            yield conn
        finally:
            if conn:
                conn.close()


@contextmanager
def _sealed_write():
    """
    One transaction for a record and its entry in the tamper-evident log (database/seal.py):
    either both are stored or neither. Yields (connection, sealer).
    """
    with get_write_db() as conn:
        conn.execute("BEGIN IMMEDIATE")        # also keeps out other processes, such as the terminal monitor
        try:
            sealer = seal.Sealer(conn, _db_path())
            yield conn, sealer
            conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:            # some errors have already rolled it back
                conn.execute("ROLLBACK")
            raise
        sealer.finish()


def _apply_migrations(conn: sqlite3.Connection):
    """Safely apply non-destructive schema migrations to existing database."""
    # Check existing columns in events table
    cursor = conn.execute("PRAGMA table_info(events)")
    existing_cols = {row["name"] for row in cursor.fetchall()}

    columns_to_add = [
        ("exe", "TEXT"),
        ("ppid", "INTEGER"),
        ("parent_name", "TEXT"),
        ("attribution_source", "TEXT"),
        ("attribution_confidence", "TEXT"),
        ("ack_status", "TEXT DEFAULT 'UNACKNOWLEDGED'"),
        ("ack_by", "TEXT"),
        ("ack_at", "REAL"),
        ("ack_notes", "TEXT"),
        ("sha256", "TEXT"),
        ("prev_sha256", "TEXT"),
    ]

    for col_name, col_type in columns_to_add:
        if col_name not in existing_cols:
            try:
                conn.execute(f"ALTER TABLE events ADD COLUMN {col_name} {col_type}")
                logger.info("Migrated events table: added column %s", col_name)
            except sqlite3.OperationalError as exc:
                logger.debug("Column %s migration notice: %s", col_name, exc)


def init_db():
    """Create all tables, indexes, set WAL mode, apply migrations, and seed initial data safely."""
    for attempt in range(10):
        try:
            # Set WAL journal mode once at database initialization
            conn_init = _connect_db()
            try:
                conn_init.execute("PRAGMA journal_mode = WAL")
            finally:
                conn_init.close()

            with get_write_db() as conn:
                conn.executescript("""
                    CREATE TABLE IF NOT EXISTS events (
                        id           INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp    REAL    NOT NULL,
                        file_path    TEXT    NOT NULL,
                        operation    TEXT    NOT NULL,
                        pid          INTEGER,
                        process_name TEXT,
                        cmdline      TEXT,
                        username     TEXT,
                        uid          INTEGER,
                        owner        TEXT,
                        grp          TEXT,
                        permissions  TEXT,
                        perm_octal   TEXT,
                        file_size    INTEGER,
                        file_type    TEXT,
                        status       TEXT    DEFAULT 'NORMAL',
                        severity     TEXT    DEFAULT 'LOW',
                        reason       TEXT,
                        rule_id      TEXT,
                        source       TEXT    DEFAULT 'watchdog',
                        latency_ms   REAL,
                        created_at   REAL    DEFAULT (unixepoch('now'))
                    );

                    CREATE INDEX IF NOT EXISTS idx_events_timestamp  ON events(timestamp);
                    CREATE INDEX IF NOT EXISTS idx_events_file_path  ON events(file_path);
                    CREATE INDEX IF NOT EXISTS idx_events_status     ON events(status);
                    CREATE INDEX IF NOT EXISTS idx_events_operation  ON events(operation);
                    CREATE INDEX IF NOT EXISTS idx_events_pid        ON events(pid);

                    CREATE TABLE IF NOT EXISTS monitored_paths (
                        id          INTEGER PRIMARY KEY AUTOINCREMENT,
                        path        TEXT    UNIQUE NOT NULL,
                        active      INTEGER DEFAULT 1,
                        added_at    REAL    DEFAULT (unixepoch('now'))
                    );

                    CREATE TABLE IF NOT EXISTS policy_rules (
                        id          INTEGER PRIMARY KEY AUTOINCREMENT,
                        rule_id     TEXT    UNIQUE NOT NULL,
                        description TEXT,
                        enabled     INTEGER DEFAULT 1,
                        threshold   INTEGER,
                        created_at  REAL    DEFAULT (unixepoch('now'))
                    );

                    CREATE TABLE IF NOT EXISTS perf_samples (
                        id           INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp    REAL    NOT NULL,
                        cpu_pct      REAL,
                        mem_mb       REAL,
                        events_sec   REAL,
                        db_insert_ms REAL
                    );

                    -- FIM Baseline Table
                    CREATE TABLE IF NOT EXISTS fim_baseline (
                        id           INTEGER PRIMARY KEY AUTOINCREMENT,
                        file_path    TEXT    UNIQUE NOT NULL,
                        sha256       TEXT    NOT NULL,
                        file_size    INTEGER,
                        perm_octal   TEXT,
                        owner        TEXT,
                        grp          TEXT,
                        is_directory INTEGER DEFAULT 0,
                        created_at   REAL    DEFAULT (unixepoch('now')),
                        updated_at   REAL    DEFAULT (unixepoch('now')),
                        updated_by   TEXT    DEFAULT 'admin'
                    );
                    CREATE INDEX IF NOT EXISTS idx_fim_path ON fim_baseline(file_path);

                    -- FIM Scan History Table
                    CREATE TABLE IF NOT EXISTS fim_scans (
                        id              INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp       REAL    NOT NULL,
                        total_files     INTEGER DEFAULT 0,
                        mismatches      INTEGER DEFAULT 0,
                        missing_files   INTEGER DEFAULT 0,
                        metadata_drifts INTEGER DEFAULT 0,
                        status          TEXT    DEFAULT 'CLEAN',
                        summary         TEXT
                    );

                    -- Incident Management Tables
                    CREATE TABLE IF NOT EXISTS incidents (
                        id                INTEGER PRIMARY KEY AUTOINCREMENT,
                        incident_id       TEXT    UNIQUE NOT NULL,
                        title             TEXT    NOT NULL,
                        severity          TEXT    NOT NULL,
                        status            TEXT    DEFAULT 'OPEN',
                        created_at        REAL    NOT NULL,
                        updated_at        REAL    NOT NULL,
                        primary_entity    TEXT,
                        grouping_criteria TEXT,
                        event_count       INTEGER DEFAULT 1,
                        summary           TEXT
                    );
                    CREATE INDEX IF NOT EXISTS idx_inc_status ON incidents(status);
                    CREATE INDEX IF NOT EXISTS idx_inc_created ON incidents(created_at);

                    CREATE TABLE IF NOT EXISTS incident_events (
                        id          INTEGER PRIMARY KEY AUTOINCREMENT,
                        incident_id TEXT    NOT NULL,
                        event_id    INTEGER NOT NULL,
                        added_at    REAL    NOT NULL,
                        UNIQUE(incident_id, event_id)
                    );
                    CREATE INDEX IF NOT EXISTS idx_incev_inc ON incident_events(incident_id);
                    CREATE INDEX IF NOT EXISTS idx_incev_ev  ON incident_events(event_id);

                    -- Policy Configuration & Audit Trail
                    CREATE TABLE IF NOT EXISTS policy_config (
                        id          INTEGER PRIMARY KEY AUTOINCREMENT,
                        key         TEXT    UNIQUE NOT NULL,
                        value       TEXT    NOT NULL,
                        description TEXT,
                        updated_at  REAL    DEFAULT (unixepoch('now')),
                        updated_by  TEXT    DEFAULT 'admin'
                    );

                    CREATE TABLE IF NOT EXISTS policy_audit_trail (
                        id          INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp   REAL    NOT NULL,
                        action      TEXT    NOT NULL,
                        user        TEXT    DEFAULT 'admin',
                        target      TEXT    NOT NULL,
                        old_value   TEXT,
                        new_value   TEXT,
                        reason      TEXT
                    );

                    -- Alert Acknowledgement History
                    CREATE TABLE IF NOT EXISTS alert_acknowledgements (
                        id          INTEGER PRIMARY KEY AUTOINCREMENT,
                        event_id    INTEGER NOT NULL,
                        timestamp   REAL    NOT NULL,
                        user        TEXT    NOT NULL,
                        old_status  TEXT,
                        new_status  TEXT,
                        notes       TEXT
                    );
                """)

                # Run migrations on existing events table
                _apply_migrations(conn)

                # Dashboard accounts (passwords are stored only as salted scrypt hashes).
                # session_version is bumped on password/role change to log out old sessions.
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS users (
                        id              INTEGER PRIMARY KEY AUTOINCREMENT,
                        username        TEXT    NOT NULL UNIQUE COLLATE NOCASE,
                        password_hash   TEXT    NOT NULL,
                        role            TEXT    NOT NULL CHECK (role IN ('viewer', 'analyst', 'admin')),
                        created_at      REAL    NOT NULL,
                        last_login_at   REAL,
                        session_version INTEGER NOT NULL DEFAULT 1
                    )
                """)

                # Folders that become read-only when too much changes in them (core/folder_lock.py).
                # restore is what is needed to undo the lock; it is written before the lock is applied.
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS folder_locks (
                        id                  INTEGER PRIMARY KEY AUTOINCREMENT,
                        folder              TEXT    NOT NULL UNIQUE,
                        mode                TEXT    NOT NULL CHECK (mode IN ('dry_run', 'on')),
                        threshold           INTEGER NOT NULL,
                        auto_unlock_minutes INTEGER NOT NULL DEFAULT 0,
                        locked_at           REAL,
                        unlock_at           REAL,
                        lock_reason         TEXT,
                        restore             TEXT,
                        dry_run_hits        INTEGER NOT NULL DEFAULT 0,
                        last_hit_at         REAL,
                        created_at          REAL    NOT NULL
                    )
                """)

                # Seed policy rules including new FIM rules
                rules = [
                    ("PROTECTED_DELETE",    "Protected file deleted, renamed or moved away",         1, None),
                    ("PROTECTED_MODIFY",    "Protected file changed (unless by an approved process)", 1, None),
                    ("REPEATED_ACCESS",     "One file changed more often than the threshold allows",  1, 10),
                    ("PERM_CHANGE",         "File permissions changed unexpectedly",                  1, None),
                    ("SENSITIVE_EXT",       "File with a sensitive extension created, changed, renamed or deleted", 1, None),
                    ("UNAUTHORIZED_USER",   "Blocklisted user changed a protected file",             1, None),
                    ("FIM_HASH_MISMATCH",   "File integrity violation: Content SHA-256 altered",     1, None),
                    ("FIM_FILE_DELETED",    "File integrity violation: Baseline file deleted or renamed", 1, None),
                    ("FIM_METADATA_DRIFT",  "File integrity violation: Permission/owner drift",       1, None),
                    ("PERMISSION_DRIFT",    "Overly permissive or world-writable mode detected",      1, None),
                    ("MASS_ENCRYPTION",     "Possible ransomware: several files look encrypted within a minute", 1, config.MASS_ENCRYPTION_THRESHOLD),
                    ("LOOKS_ENCRYPTED",     "A file's content no longer fits its name and looks encrypted", 1, None),
                ]
                conn.executemany(
                    "INSERT OR IGNORE INTO policy_rules(rule_id, description, enabled, threshold) VALUES(?,?,?,?)",
                    rules,
                )

                # Seed default policy config if not exists
                default_configs = [
                    ("repeated_access_threshold", str(config.REPEATED_ACCESS_THRESHOLD), "Burst threshold in events/minute"),
                    ("protected_files", json.dumps(config.PROTECTED_FILES), "List of sensitive file paths"),
                    ("protected_extensions", json.dumps(config.PROTECTED_EXTENSIONS), "Sensitive file extensions"),
                    ("approved_processes", json.dumps(config.APPROVED_PROCESSES), "Allowlist of processes"),
                    ("unauthorized_users", json.dumps(config.UNAUTHORIZED_USERS), "Blocklist of unauthorized users"),
                    ("auto_incident_grouping", "1", "Automatically group correlated security alerts into incidents"),
                ]
                conn.executemany(
                    "INSERT OR IGNORE INTO policy_config(key, value, description) VALUES(?,?,?)",
                    default_configs,
                )
                # Rule descriptions are ours, not user data: refresh them on upgrade
                conn.executemany("UPDATE policy_rules SET description=? WHERE rule_id=?",
                                 [(desc, rule_id) for rule_id, desc, _, _ in rules])
                # Older versions could store two different repeated-change thresholds; the
                # policy_config value was the one in force, so it wins.
                conn.execute("""
                    UPDATE policy_rules SET threshold =
                        (SELECT CAST(value AS INTEGER) FROM policy_config WHERE key='repeated_access_threshold')
                    WHERE rule_id='REPEATED_ACCESS'
                """)

                conn.execute(seal.SCHEMA)
                if config.IS_WINDOWS:
                    conn.execute("CREATE INDEX IF NOT EXISTS idx_fim_path_nocase ON fim_baseline(file_path COLLATE NOCASE)")
                sealed = conn.execute("SELECT 1 FROM seal_log LIMIT 1").fetchone()
            if not sealed:
                with _sealed_write() as (conn, sealer):
                    if not conn.execute("SELECT 1 FROM seal_log LIMIT 1").fetchone():
                        sealer.start()

            logger.info("Database initialized and verified at %s", _db_path())
            return
        except sqlite3.OperationalError as exc:
            if attempt == 9:
                logger.error("init_db failed after retries: %s", exc)
                raise
            time.sleep(0.2)


# ─── Event CRUD ───────────────────────────────────────────────────────────────

DEFAULT_EVENT_FIELDS = {
    "timestamp": None,
    "file_path": "",
    "operation": "UNKNOWN",
    "pid": None,
    "process_name": "unknown",
    "cmdline": None,
    "username": "unknown",
    "uid": -1,
    "owner": None,
    "grp": None,
    "permissions": None,
    "perm_octal": None,
    "file_size": None,
    "file_type": None,
    "status": "NORMAL",
    "severity": "LOW",
    "reason": None,
    "rule_id": None,
    "source": "watchdog",
    "latency_ms": None,
    "exe": None,
    "ppid": None,
    "parent_name": None,
    "attribution_source": "watchdog",
    "attribution_confidence": "UNVERIFIED",
    "ack_status": "UNACKNOWLEDGED",
    "ack_by": None,
    "ack_at": None,
    "ack_notes": None,
    "sha256": None,
    "prev_sha256": None,
}


def _normalize_event_dict(ev: dict) -> dict:
    full = dict(DEFAULT_EVENT_FIELDS)
    full.update(ev)
    if full["timestamp"] is None:
        full["timestamp"] = time.time()
    return full


def insert_event(ev: dict) -> int:
    """Insert one event dict and return its rowid. Returns -1 on failure."""
    sql = """INSERT INTO events
        (timestamp, file_path, operation, pid, process_name, cmdline,
         username, uid, owner, grp, permissions, perm_octal,
         file_size, file_type, status, severity, reason, rule_id,
         source, latency_ms, exe, ppid, parent_name,
         attribution_source, attribution_confidence,
         ack_status, ack_by, ack_at, ack_notes,
         sha256, prev_sha256)
        VALUES
        (:timestamp, :file_path, :operation, :pid, :process_name, :cmdline,
         :username, :uid, :owner, :grp, :permissions, :perm_octal,
         :file_size, :file_type, :status, :severity, :reason, :rule_id,
         :source, :latency_ms, :exe, :ppid, :parent_name,
         :attribution_source, :attribution_confidence,
         :ack_status, :ack_by, :ack_at, :ack_notes,
         :sha256, :prev_sha256)"""
    norm_ev = _normalize_event_dict(ev)
    try:
        with _sealed_write() as (conn, sealer):
            row_id = conn.execute(sql, norm_ev).lastrowid
            sealer.record("event", row_id)
        return row_id
    except Exception as exc:
        logger.error("DB insert_event failed: %s", exc)
        return -1


def insert_events_batch(events_list: list) -> bool:
    """Insert multiple events in a single transaction."""
    sql = """INSERT INTO events
        (timestamp, file_path, operation, pid, process_name, cmdline,
         username, uid, owner, grp, permissions, perm_octal,
         file_size, file_type, status, severity, reason, rule_id,
         source, latency_ms, exe, ppid, parent_name,
         attribution_source, attribution_confidence,
         ack_status, ack_by, ack_at, ack_notes,
         sha256, prev_sha256)
        VALUES
        (:timestamp, :file_path, :operation, :pid, :process_name, :cmdline,
         :username, :uid, :owner, :grp, :permissions, :perm_octal,
         :file_size, :file_type, :status, :severity, :reason, :rule_id,
         :source, :latency_ms, :exe, :ppid, :parent_name,
         :attribution_source, :attribution_confidence,
         :ack_status, :ack_by, :ack_at, :ack_notes,
         :sha256, :prev_sha256)"""
    norm_list = [_normalize_event_dict(e) for e in events_list]
    try:
        with _sealed_write() as (conn, sealer):
            for norm_ev in norm_list:
                sealer.record("event", conn.execute(sql, norm_ev).lastrowid)
        return True
    except Exception as exc:
        logger.error("DB insert_events_batch failed: %s", exc)
        return False


def get_events(limit: int = 200, offset: int = 0,
               status: str = None, operation: str = None,
               file_path: str = None, username: str = None,
               severity: str = None, rule_id: str = None,
               start_time: float = None, end_time: float = None,
               ack_status: str = None) -> list:
    sql  = "SELECT * FROM events WHERE 1=1"
    args: list = []
    if status:
        sql += " AND UPPER(status)=UPPER(?)"; args.append(status)
    if operation:
        sql += " AND UPPER(operation)=UPPER(?)"; args.append(operation)
    if file_path:
        sql += " AND file_path LIKE ?"; args.append(f"%{file_path}%")
    if username:
        sql += " AND username=?"; args.append(username)
    if severity:
        sql += " AND UPPER(severity)=UPPER(?)"; args.append(severity)
    if rule_id:
        sql += " AND rule_id=?"; args.append(rule_id)
    if start_time is not None:
        sql += " AND timestamp >= ?"; args.append(start_time)
    if end_time is not None:
        sql += " AND timestamp <= ?"; args.append(end_time)
    if ack_status:
        sql += " AND UPPER(ack_status)=UPPER(?)"; args.append(ack_status)

    sql += " ORDER BY timestamp DESC LIMIT ? OFFSET ?"
    args += [limit, offset]
    try:
        with get_read_db() as conn:
            return [dict(r) for r in conn.execute(sql, args).fetchall()]
    except Exception as exc:
        logger.error("DB query get_events failed: %s", exc)
        return []


def get_event_by_id(event_id: int) -> Optional[dict]:
    try:
        with get_read_db() as conn:
            row = conn.execute("SELECT * FROM events WHERE id=?", (event_id,)).fetchone()
            return dict(row) if row else None
    except Exception as exc:
        logger.error("get_event_by_id failed: %s", exc)
        return None


def get_event_stats() -> dict:
    try:
        with get_read_db() as conn:
            total     = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            normal    = conn.execute("SELECT COUNT(*) FROM events WHERE UPPER(status)='NORMAL'").fetchone()[0]
            suspicious= conn.execute("SELECT COUNT(*) FROM events WHERE UPPER(status)='SUSPICIOUS'").fetchone()[0]
            unacked   = conn.execute("SELECT COUNT(*) FROM events WHERE UPPER(status)='SUSPICIOUS' AND UPPER(COALESCE(ack_status,'UNACKNOWLEDGED'))='UNACKNOWLEDGED'").fetchone()[0]
            monitored = conn.execute("SELECT COUNT(*) FROM monitored_paths WHERE active=1").fetchone()[0]
            return {
                "total": total,
                "normal": normal,
                "suspicious": suspicious,
                "unacknowledged_alerts": unacked,
                "monitored": monitored
            }
    except Exception:
        return {"total": 0, "normal": 0, "suspicious": 0, "unacknowledged_alerts": 0, "monitored": 0}


def get_events_per_minute() -> float:
    try:
        cutoff = time.time() - 60
        with get_read_db() as conn:
            n = conn.execute(
                "SELECT COUNT(*) FROM events WHERE timestamp > ?", (cutoff,)
            ).fetchone()[0]
        return round(n / 1.0, 2)
    except Exception:
        return 0.0


def get_unique_files() -> list:
    try:
        with get_read_db() as conn:
            rows = conn.execute(
                "SELECT DISTINCT file_path, permissions, perm_octal, owner, grp, file_size, file_type "
                "FROM events ORDER BY file_path"
            ).fetchall()
        return [dict(r) for r in rows]
    except Exception:
        return []


def add_monitored_path(path: str):
    try:
        with get_write_db() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO monitored_paths(path, active) VALUES(?,1)", (path,)
            )
    except Exception as exc:
        logger.error("add_monitored_path: %s", exc)


def get_monitored_paths() -> list:
    try:
        with get_read_db() as conn:
            return [dict(r) for r in conn.execute("SELECT * FROM monitored_paths WHERE active=1").fetchall()]
    except Exception:
        return []


def get_policy_rules() -> list:
    try:
        with get_read_db() as conn:
            return [dict(r) for r in conn.execute("SELECT * FROM policy_rules").fetchall()]
    except Exception:
        return []


def update_rule(rule_id: str, enabled: int = None, threshold: int = None):
    """Change a rule's on/off state and/or threshold; None leaves that part unchanged."""
    try:
        with get_write_db() as conn:
            if enabled is not None:
                conn.execute("UPDATE policy_rules SET enabled=? WHERE rule_id=?", (enabled, rule_id))
            if threshold is not None:
                conn.execute("UPDATE policy_rules SET threshold=? WHERE rule_id=?", (threshold, rule_id))
                if rule_id == "REPEATED_ACCESS":
                    # Stored in two places: keep both equal (see also set_policy_config)
                    conn.execute("UPDATE policy_config SET value=?, updated_at=? WHERE key='repeated_access_threshold'",
                                 (str(threshold), time.time()))
    except Exception as exc:
        logger.error("update_rule: %s", exc)


@contextmanager
def temporary_database():
    """
    Send this thread's database calls to an empty throwaway database, so a benchmark can
    measure real writes without touching real data. Other threads (the live monitor) keep
    using the real one. Yields the temporary folder: it sits in the data folder, so it is on
    the same disk and the monitor ignores it.
    """
    with tempfile.TemporaryDirectory(prefix="benchmark-", dir=config.DATA_DIR, ignore_cleanup_errors=True) as folder:
        _thread_db.path = os.path.join(folder, "benchmark.db")
        try:
            init_db()
            yield folder
        finally:
            _thread_db.path = None


def insert_perf_sample(cpu: float, mem: float, eps: float, db_ms: float):
    try:
        with get_write_db() as conn:
            conn.execute(
                "INSERT INTO perf_samples(timestamp,cpu_pct,mem_mb,events_sec,db_insert_ms) VALUES(?,?,?,?,?)",
                (time.time(), cpu, mem, eps, db_ms)
            )
    except Exception as exc:
        logger.error("insert_perf_sample: %s", exc)


def get_recent_perf(limit: int = 30) -> list:
    try:
        with get_read_db() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT * FROM perf_samples ORDER BY timestamp DESC LIMIT ?", (limit,)
            ).fetchall()]
    except Exception:
        return []


# ─── Alert Acknowledgement CRUD ──────────────────────────────────────────────

def acknowledge_event(event_id: int, ack_by: str, status: str = "ACKNOWLEDGED", notes: str = "") -> bool:
    try:
        with _sealed_write() as (conn, sealer):
            row = conn.execute("SELECT ack_status FROM events WHERE id=?", (event_id,)).fetchone()
            old_status = row["ack_status"] if row else "UNACKNOWLEDGED"
            now = time.time()

            conn.execute("""
                UPDATE events
                SET ack_status=?, ack_by=?, ack_at=?, ack_notes=?
                WHERE id=?
            """, (status, ack_by, now, notes, event_id))

            cur = conn.execute("""
                INSERT INTO alert_acknowledgements (event_id, timestamp, user, old_status, new_status, notes)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (event_id, now, ack_by, old_status, status, notes))
            sealer.record("triage", cur.lastrowid)
        return True
    except Exception as exc:
        logger.error("acknowledge_event failed: %s", exc)
        return False


def get_acknowledgement_history(event_id: int = None, limit: int = 50) -> list:
    try:
        sql = "SELECT * FROM alert_acknowledgements WHERE 1=1"
        args = []
        if event_id:
            sql += " AND event_id=?"; args.append(event_id)
        sql += " ORDER BY timestamp DESC LIMIT ?"
        args.append(limit)
        with get_read_db() as conn:
            return [dict(r) for r in conn.execute(sql, args).fetchall()]
    except Exception as exc:
        logger.error("get_acknowledgement_history failed: %s", exc)
        return []


# ─── FIM Baseline CRUD ────────────────────────────────────────────────────────

def upsert_fim_baseline(entry: dict) -> bool:
    sql = """
        INSERT INTO fim_baseline
        (file_path, sha256, file_size, perm_octal, owner, grp, is_directory, updated_at, updated_by)
        VALUES (:file_path, :sha256, :file_size, :perm_octal, :owner, :grp, :is_directory, :updated_at, :updated_by)
        ON CONFLICT(file_path) DO UPDATE SET
            sha256=excluded.sha256,
            file_size=excluded.file_size,
            perm_octal=excluded.perm_octal,
            owner=excluded.owner,
            grp=excluded.grp,
            is_directory=excluded.is_directory,
            updated_at=excluded.updated_at,
            updated_by=excluded.updated_by
    """
    params = {
        "file_path": entry["file_path"],
        "sha256": entry["sha256"],
        "file_size": entry.get("file_size", 0),
        "perm_octal": entry.get("perm_octal", ""),
        "owner": entry.get("owner", ""),
        "grp": entry.get("grp", ""),
        "is_directory": 1 if entry.get("is_directory") else 0,
        "updated_at": entry.get("updated_at", time.time()),
        "updated_by": entry.get("updated_by", "admin"),
    }
    try:
        with _sealed_write() as (conn, sealer):
            # Baselined again after its name changed from app.conf to APP.CONF: one file, one entry
            for old in _same_file_in_other_case(conn, params["file_path"]):
                conn.execute("DELETE FROM fim_baseline WHERE file_path=?", (old["file_path"],))
                sealer.baseline(old["file_path"])
            conn.execute(sql, params)
            sealer.baseline(params["file_path"])
        return True
    except Exception as exc:
        logger.error("upsert_fim_baseline failed: %s", exc)
        return False


# Windows file names ignore case, so a baselined app.conf is still the same file as APP.CONF
_PATH_CASE = "COLLATE NOCASE" if config.IS_WINDOWS else ""


def _same_file_in_other_case(conn, file_path: str) -> list:
    """Baseline rows for the same Windows file under a differently written name."""
    if not config.IS_WINDOWS:
        return []
    if file_path.isascii():
        rows = conn.execute("SELECT * FROM fim_baseline WHERE file_path=? COLLATE NOCASE", (file_path,)).fetchall()
    else:                                        # SQLite's NOCASE only knows A to Z
        wanted = os.path.normcase(file_path)
        rows = [r for r in conn.execute("SELECT * FROM fim_baseline") if os.path.normcase(r["file_path"]) == wanted]
    return [r for r in rows if r["file_path"] != file_path]


def get_fim_baseline(file_path: str = None) -> list:
    try:
        with get_read_db() as conn:
            if file_path:
                rows = conn.execute("SELECT * FROM fim_baseline WHERE file_path=?", (file_path,)).fetchall() \
                    or _same_file_in_other_case(conn, file_path)
            else:
                rows = conn.execute("SELECT * FROM fim_baseline ORDER BY file_path ASC").fetchall()
            return [dict(r) for r in rows]
    except Exception as exc:
        logger.error("get_fim_baseline failed: %s", exc)
        return []


def get_fim_paths_at_or_under(path: str) -> list:
    """Baselined paths equal to path or below it (one index lookup, cheap enough to run per event)."""
    prefix = path.rstrip(os.sep) + os.sep
    try:
        with get_read_db() as conn:
            rows = conn.execute(f"""SELECT file_path FROM fim_baseline WHERE file_path = ? {_PATH_CASE}
                                    OR (file_path > ? {_PATH_CASE} AND file_path < ? {_PATH_CASE})""",
                                (path, prefix, prefix[:-1] + chr(ord(os.sep) + 1))).fetchall()
            return [r["file_path"] for r in rows]
    except Exception as exc:
        logger.error("get_fim_paths_at_or_under failed: %s", exc)
        return []


def delete_fim_baseline(file_path: str) -> bool:
    try:
        with _sealed_write() as (conn, sealer):
            if conn.execute("DELETE FROM fim_baseline WHERE file_path=?", (file_path,)).rowcount:
                sealer.baseline(file_path)
        return True
    except Exception as exc:
        logger.error("delete_fim_baseline failed: %s", exc)
        return False


def record_fim_scan(scan_data: dict) -> int:
    sql = """
        INSERT INTO fim_scans (timestamp, total_files, mismatches, missing_files, metadata_drifts, status, summary)
        VALUES (:timestamp, :total_files, :mismatches, :missing_files, :metadata_drifts, :status, :summary)
    """
    try:
        with get_write_db() as conn:
            cur = conn.execute(sql, scan_data)
            return cur.lastrowid
    except Exception as exc:
        logger.error("record_fim_scan failed: %s", exc)
        return -1


def get_fim_scans(limit: int = 20) -> list:
    try:
        with get_read_db() as conn:
            rows = conn.execute("SELECT * FROM fim_scans ORDER BY timestamp DESC LIMIT ?", (limit,)).fetchall()
            return [dict(r) for r in rows]
    except Exception as exc:
        logger.error("get_fim_scans failed: %s", exc)
        return []


# ─── Incident Management CRUD ─────────────────────────────────────────────────

def create_incident(inc: dict) -> str:
    incident_id = inc.get("incident_id") or f"INC-{int(time.time()*1000)}"
    sql = """
        INSERT INTO incidents
        (incident_id, title, severity, status, created_at, updated_at, primary_entity, grouping_criteria, event_count, summary)
        VALUES (:incident_id, :title, :severity, :status, :created_at, :updated_at, :primary_entity, :grouping_criteria, :event_count, :summary)
    """
    params = {
        "incident_id": incident_id,
        "title": inc["title"],
        "severity": inc.get("severity", "MEDIUM"),
        "status": inc.get("status", "OPEN"),
        "created_at": inc.get("created_at", time.time()),
        "updated_at": inc.get("updated_at", time.time()),
        "primary_entity": inc.get("primary_entity", "unknown"),
        "grouping_criteria": inc.get("grouping_criteria", "correlated_burst"),
        "event_count": inc.get("event_count", 1),
        "summary": inc.get("summary", ""),
    }
    try:
        with get_write_db() as conn:
            conn.execute(sql, params)
        return incident_id
    except Exception as exc:
        logger.error("create_incident failed: %s", exc)
        return ""


def link_event_to_incident(incident_id: str, event_id: int) -> bool:
    try:
        with get_write_db() as conn:
            conn.execute("""
                INSERT OR IGNORE INTO incident_events (incident_id, event_id, added_at)
                VALUES (?, ?, ?)
            """, (incident_id, event_id, time.time()))

            # Update incident event count and timestamp
            count = conn.execute("SELECT COUNT(*) FROM incident_events WHERE incident_id=?", (incident_id,)).fetchone()[0]
            conn.execute("""
                UPDATE incidents SET event_count=?, updated_at=? WHERE incident_id=?
            """, (count, time.time(), incident_id))
        return True
    except Exception as exc:
        logger.error("link_event_to_incident failed: %s", exc)
        return False


def get_incidents(status: str = None, severity: str = None, limit: int = 50) -> list:
    try:
        sql = "SELECT * FROM incidents WHERE 1=1"
        args = []
        if status:
            sql += " AND UPPER(status)=UPPER(?)"; args.append(status)
        if severity:
            sql += " AND UPPER(severity)=UPPER(?)"; args.append(severity)
        sql += " ORDER BY updated_at DESC LIMIT ?"
        args.append(limit)
        with get_read_db() as conn:
            return [dict(r) for r in conn.execute(sql, args).fetchall()]
    except Exception as exc:
        logger.error("get_incidents failed: %s", exc)
        return []


def find_open_incident_for_process(pid: int, ppid: Optional[int], since: float) -> Optional[str]:
    """
    Most recently updated OPEN incident with an event from the same process, or from one started
    by the same parent (commands typed into one shell). The program's name is not enough: two
    people using `rm` have nothing to do with each other.
    """
    try:
        with get_read_db() as conn:
            row = conn.execute("""
                SELECT i.incident_id FROM incidents i
                JOIN incident_events ie ON ie.incident_id = i.incident_id
                JOIN events e ON e.id = ie.event_id
                WHERE UPPER(i.status) = 'OPEN' AND i.updated_at >= ? AND e.timestamp >= ?
                  AND (e.pid = ? OR (e.ppid = ? AND e.ppid > 1))
                ORDER BY i.updated_at DESC LIMIT 1
            """, (since, since, pid, ppid)).fetchone()
            return row[0] if row else None
    except Exception as exc:
        logger.error("find_open_incident_for_process failed: %s", exc)
        return None


def get_incident_detail(incident_id: str) -> Optional[dict]:
    try:
        with get_read_db() as conn:
            inc_row = conn.execute("SELECT * FROM incidents WHERE incident_id=?", (incident_id,)).fetchone()
            if not inc_row:
                return None
            inc = dict(inc_row)

            # Fetch linked events
            ev_rows = conn.execute("""
                SELECT e.* FROM events e
                JOIN incident_events ie ON e.id = ie.event_id
                WHERE ie.incident_id = ?
                ORDER BY e.timestamp ASC
            """, (incident_id,)).fetchall()
            inc["events"] = [dict(r) for r in ev_rows]
            return inc
    except Exception as exc:
        logger.error("get_incident_detail failed: %s", exc)
        return None


def update_incident_status(incident_id: str, status: str) -> bool:
    try:
        with get_write_db() as conn:
            conn.execute("UPDATE incidents SET status=?, updated_at=? WHERE incident_id=?", (status, time.time(), incident_id))
        return True
    except Exception as exc:
        logger.error("update_incident_status failed: %s", exc)
        return False


# ─── Policy Configuration & Audit Trail CRUD ─────────────────────────────────

def get_policy_config() -> dict:
    try:
        with get_read_db() as conn:
            rows = conn.execute("SELECT key, value FROM policy_config").fetchall()
            cfg = {}
            for r in rows:
                k, v = r["key"], r["value"]
                try:
                    cfg[k] = json.loads(v)
                except Exception:
                    cfg[k] = v
            return cfg
    except Exception as exc:
        logger.error("get_policy_config failed: %s", exc)
        return {}


def set_policy_config(key: str, value: Any, user: str = "admin", reason: str = "") -> bool:
    try:
        val_str = json.dumps(value) if isinstance(value, (list, dict)) else str(value)
        with _sealed_write() as (conn, sealer):
            old_row = conn.execute("SELECT value FROM policy_config WHERE key=?", (key,)).fetchone()
            old_val = old_row["value"] if old_row else ""

            conn.execute("""
                INSERT INTO policy_config (key, value, updated_at, updated_by)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at, updated_by=excluded.updated_by
            """, (key, val_str, time.time(), user))
            if key == "repeated_access_threshold":
                # The same number is shown on the rule itself: keep both equal
                conn.execute("UPDATE policy_rules SET threshold=? WHERE rule_id='REPEATED_ACCESS'", (int(value),))

            cur = conn.execute("""
                INSERT INTO policy_audit_trail (timestamp, action, user, target, old_value, new_value, reason)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (time.time(), "CONFIG_UPDATE", user, key, old_val, val_str, reason))
            sealer.record("audit", cur.lastrowid)
        return True
    except Exception as exc:
        logger.error("set_policy_config failed: %s", exc)
        return False


def add_policy_audit_log(action: str, target: str, old_val: str, new_val: str, user: str = "admin", reason: str = "") -> int:
    try:
        with _sealed_write() as (conn, sealer):
            cur = conn.execute("""
                INSERT INTO policy_audit_trail (timestamp, action, user, target, old_value, new_value, reason)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (time.time(), action, user, target, str(old_val), str(new_val), reason))
            sealer.record("audit", cur.lastrowid)
        return cur.lastrowid
    except Exception as exc:
        logger.error("add_policy_audit_log failed: %s", exc)
        return -1


def get_policy_audit_logs(limit: int = 50) -> list:
    try:
        with get_read_db() as conn:
            rows = conn.execute("SELECT * FROM policy_audit_trail ORDER BY timestamp DESC LIMIT ?", (limit,)).fetchall()
            return [dict(r) for r in rows]
    except Exception as exc:
        logger.error("get_policy_audit_logs failed: %s", exc)
        return []


# ─── Tamper-evident log ───────────────────────────────────────────────────────

def check_seals(verification_key: bytes = None) -> dict:
    """Compare every sealed record with the log, see seal.verify()."""
    key_state = seal.KeyFile(_db_path()).read()           # before the snapshot, so it cannot be newer
    with get_read_db() as conn:
        conn.execute("BEGIN")                             # one consistent view while events keep arriving
        try:
            return seal.verify(conn, key_state, verification_key)
        finally:
            conn.execute("ROLLBACK")


def create_verification_key() -> str:
    """Start a new line of signing keys. The returned key is shown once and stored nowhere."""
    with _sealed_write() as (_, sealer):
        key = sealer.new_key()
    return key


def review_seal_problems(user: str, note: str, problem_ids: list) -> None:
    with _sealed_write() as (_, sealer):
        sealer.review(user, note, problem_ids)


# ─── Folder locks ─────────────────────────────────────────────────────────────
# These raise on failure, unlike most functions here: carrying on without a saved restore
# record could leave a folder read-only with no way to undo it.

_FOLDER_LOCK_FIELDS = {"mode", "threshold", "auto_unlock_minutes", "locked_at", "unlock_at",
                       "lock_reason", "restore", "dry_run_hits", "last_hit_at"}


def get_folder_locks() -> list:
    with get_read_db() as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM folder_locks ORDER BY folder")]


def get_folder_lock(lock_id: int) -> Optional[dict]:
    with get_read_db() as conn:
        row = conn.execute("SELECT * FROM folder_locks WHERE id=?", (lock_id,)).fetchone()
        return dict(row) if row else None


def create_folder_lock(folder: str, mode: str, threshold: int, auto_unlock_minutes: int) -> int:
    with get_write_db() as conn:
        return conn.execute("""
            INSERT INTO folder_locks (folder, mode, threshold, auto_unlock_minutes, created_at)
            VALUES (?, ?, ?, ?, ?)
        """, (folder, mode, threshold, auto_unlock_minutes, time.time())).lastrowid


def update_folder_lock(lock_id: int, **fields) -> None:
    unknown = set(fields) - _FOLDER_LOCK_FIELDS
    if unknown or not fields:
        raise ValueError(f"cannot update folder_locks fields: {sorted(unknown)}")
    with get_write_db() as conn:
        conn.execute(f"UPDATE folder_locks SET {', '.join(f'{k}=?' for k in fields)} WHERE id=?",
                     (*fields.values(), lock_id))


def delete_folder_lock(lock_id: int) -> None:
    with get_write_db() as conn:
        conn.execute("DELETE FROM folder_locks WHERE id=?", (lock_id,))


def prune_old_data(keep_events: int = 2000, keep_perf: int = 2000) -> int:
    """
    Keep only the newest `keep_events` events (and newest perf samples), removing
    incident links, acknowledgements and now-empty incidents that pointed at them.
    Used by the long-running demo so the database stays small. Returns rows deleted.
    """
    with _sealed_write() as (conn, sealer):
        row = conn.execute(
            "SELECT id FROM events ORDER BY id DESC LIMIT 1 OFFSET ?", (keep_events,)
        ).fetchone()
        deleted = 0
        if row:
            cutoff = row[0]
            conn.execute("DELETE FROM incident_events WHERE event_id <= ?", (cutoff,))
            triage = [r[0] for r in conn.execute("SELECT id FROM alert_acknowledgements WHERE event_id <= ?", (cutoff,))]
            conn.execute("DELETE FROM alert_acknowledgements WHERE event_id <= ?", (cutoff,))
            deleted = conn.execute("DELETE FROM events WHERE id <= ?", (cutoff,)).rowcount
            sealer.cleanup(cutoff, triage)
            conn.execute("""
                DELETE FROM incidents WHERE incident_id NOT IN
                    (SELECT DISTINCT incident_id FROM incident_events)
            """)
            conn.execute("""
                UPDATE incidents SET event_count =
                    (SELECT COUNT(*) FROM incident_events ie WHERE ie.incident_id = incidents.incident_id)
            """)
        prow = conn.execute(
            "SELECT id FROM perf_samples ORDER BY id DESC LIMIT 1 OFFSET ?", (keep_perf,)
        ).fetchone()
        if prow:
            deleted += conn.execute("DELETE FROM perf_samples WHERE id <= ?", (prow[0],)).rowcount
        return deleted



# ─── Users ────────────────────────────────────────────────────────────────────

_USER_PUBLIC_COLS = "id, username, role, created_at, last_login_at"


def count_users() -> int:
    with get_read_db() as conn:
        return conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]


def count_admins() -> int:
    with get_read_db() as conn:
        return conn.execute("SELECT COUNT(*) FROM users WHERE role='admin'").fetchone()[0]


def get_user(username: str) -> Optional[dict]:
    """Full row including password_hash; for authentication only."""
    with get_read_db() as conn:
        row = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        return dict(row) if row else None


def get_user_by_id(user_id: int) -> Optional[dict]:
    with get_read_db() as conn:
        row = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
        return dict(row) if row else None


def list_users() -> list:
    """Public fields only: never returns password hashes."""
    with get_read_db() as conn:
        return [dict(r) for r in conn.execute(f"SELECT {_USER_PUBLIC_COLS} FROM users ORDER BY username")]


def create_user(username: str, password_hash: str, role: str) -> int:
    with get_write_db() as conn:
        cur = conn.execute(
            "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
            (username, password_hash, role, time.time()),
        )
        return cur.lastrowid


def update_user(username: str, password_hash: str = None, role: str = None) -> bool:
    """Change password and/or role; bumps session_version so existing sessions end."""
    sets, args = [], []
    if password_hash is not None:
        sets.append("password_hash=?"); args.append(password_hash)
    if role is not None:
        sets.append("role=?"); args.append(role)
    if not sets:
        return False
    sets.append("session_version=session_version+1")
    with get_write_db() as conn:
        cur = conn.execute(f"UPDATE users SET {', '.join(sets)} WHERE username=?", (*args, username))
        return cur.rowcount > 0


def delete_user(username: str) -> bool:
    with get_write_db() as conn:
        return conn.execute("DELETE FROM users WHERE username=?", (username,)).rowcount > 0


def record_login(user_id: int) -> None:
    with get_write_db() as conn:
        conn.execute("UPDATE users SET last_login_at=? WHERE id=?", (time.time(), user_id))
