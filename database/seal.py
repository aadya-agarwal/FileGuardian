"""
FileGuardian – tamper-evident history.

Every record that matters later (events, the audit trail, alert triage, the approved file
baseline) is sealed in the same transaction that writes it. The seal log is a hash chain:
each entry holds a fingerprint of its record and the hash of the entry before it, so a
record cannot be changed, removed or slipped in without the chain or the record disagreeing.

A hash chain alone can simply be recalculated by whoever controls the database. So every
entry is also signed (HMAC) with a key that is used once and then replaced by its own hash:

    key 1 --SHA-256--> key 2 --SHA-256--> key 3 ...        (cannot be walked backwards)

Only the current key is kept on this computer. Somebody who breaks in now can forge what is
written from now on, but has no key that fits the entries written before. The first key of
the line, kept somewhere else by an administrator, recreates all of them and checks every
signature. This is "forward security", as in Schneier & Kelsey's secure audit logs and
systemd's sealed journal.

This module uses nothing but the standard library and takes a plain SQLite connection, so a
copy of the database can be checked on another computer (scripts/verify_log.py).
"""
import hashlib
import hmac
import json
import logging
import os
import secrets
import sqlite3
import time
from typing import Dict, Iterable, List, Optional, Tuple

logger = logging.getLogger(__name__)

SCHEMA = """
    CREATE TABLE IF NOT EXISTS seal_log (
        seq       INTEGER PRIMARY KEY,
        timestamp REAL NOT NULL,
        kind      TEXT NOT NULL,
        ref       TEXT NOT NULL,
        digest    TEXT NOT NULL,
        key_id    TEXT NOT NULL,
        prev_hash TEXT NOT NULL,
        hash      TEXT NOT NULL,
        mac       TEXT NOT NULL
    )
"""

# Records that are only ever added. The columns are listed so that a column added later does
# not change old fingerprints. The triage columns of events (ack_*) change legitimately; their
# history is in alert_acknowledgements.
RECORDS: Dict[str, Tuple[str, str]] = {
    "event": ("events",
              "id, timestamp, file_path, operation, pid, process_name, cmdline, username, uid, owner, grp, "
              "permissions, perm_octal, file_size, file_type, status, severity, reason, rule_id, source, "
              "latency_ms, exe, ppid, parent_name, attribution_source, attribution_confidence, sha256, prev_sha256"),
    "audit": ("policy_audit_trail", "id, timestamp, action, user, target, old_value, new_value, reason"),
    "triage": ("alert_acknowledgements", "id, event_id, timestamp, user, old_status, new_status, notes"),
}
# The approved baseline may change, so each change is sealed and the last one must match the table
BASELINE_COLUMNS = "file_path, sha256, file_size, perm_octal, owner, grp, is_directory, updated_at, updated_by"
LABELS = {"event": "event", "audit": "audit record", "triage": "triage record"}

KEY_PREFIX = "FGV1-"
FIRST_HASH = "0" * 64


# ─── Fingerprints and keys ────────────────────────────────────────────────────

def _digest(row: Iterable) -> str:
    return hashlib.sha256(json.dumps(list(row), separators=(",", ":")).encode()).hexdigest()


def _entry_hash(seq: int, timestamp: float, kind: str, ref: str, digest: str, key_id: str, prev_hash: str) -> str:
    return _digest((seq, timestamp, kind, ref, digest, key_id, prev_hash))


def _sign(key: bytes, entry_hash: str) -> str:
    return hmac.new(key, entry_hash.encode(), hashlib.sha256).hexdigest()


def _next_key(key: bytes) -> bytes:
    return hashlib.sha256(b"fileguardian-next-key" + key).digest()


def _key_for(first_key: bytes, first_seq: int, seq: int) -> Optional[bytes]:
    """The key of entry `seq`. None for numbers no real log reaches, which would take forever."""
    if not 0 <= seq - first_seq <= 50_000_000:
        return None
    for _ in range(seq - first_seq):
        first_key = _next_key(first_key)
    return first_key


def _key_id(first_key: bytes) -> str:
    """Public name of a line of keys; reveals nothing about the key."""
    return hashlib.sha256(b"fileguardian-key-id" + first_key).hexdigest()[:16]


def parse_key(text: str) -> bytes:
    """The verification key as typed by a person; ValueError if it cannot be one."""
    text = "".join(str(text).split())
    if text.upper().startswith(KEY_PREFIX):
        text = text[len(KEY_PREFIX):]
    try:
        key = bytes.fromhex(text)
    except ValueError:
        key = b""
    if len(key) != 32:
        raise ValueError("That is not a verification key. It starts with FGV1- and has 64 letters and digits after it.")
    return key


class KeyFile:
    """
    The current key, next to the database. Overwritten in place after each use, because a new
    file would leave the old key behind on the disk. (Backups, SSDs and file-sync history may
    still keep old copies; the verification key protects only as far as those are out of reach.)
    """

    def __init__(self, db_path: str):
        self.path = os.path.join(os.path.dirname(os.path.abspath(db_path)), ".seal_key")

    def read(self) -> Optional[Tuple[str, int, bytes]]:
        """(key id, number of the entry this key is for, key), or None if missing or damaged."""
        for _ in range(10):                # another process may be writing it at this very moment
            try:
                with open(self.path, encoding="ascii") as fh:
                    data, check = fh.read().split()
                key_id, seq, key = data.split(":")
                if hashlib.sha256(data.encode()).hexdigest()[:16] == check:
                    return key_id, int(seq), bytes.fromhex(key)
            except FileNotFoundError:
                return None
            except (OSError, ValueError):
                pass
            time.sleep(0.02)
        logger.error("The seal key file is damaged: %s", self.path)
        return None

    def write(self, key_id: str, seq: int, key: bytes) -> None:
        data = f"{key_id}:{seq:015d}:{key.hex()}"             # always the same length
        text = f"{data} {hashlib.sha256(data.encode()).hexdigest()[:16]}"
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT, 0o600)
        try:
            os.write(fd, text.encode("ascii"))
            os.ftruncate(fd, len(text))
        finally:
            os.close(fd)


# ─── Writing ──────────────────────────────────────────────────────────────────

class Sealer:
    """Adds entries within one write transaction; call finish() once it is committed."""

    def __init__(self, conn: sqlite3.Connection, db_path: str):
        self.conn, self.file = conn, KeyFile(db_path)
        last = conn.execute("SELECT seq, hash FROM seal_log ORDER BY seq DESC LIMIT 1").fetchone()
        last_seq, self.prev_hash = (last[0], last[1]) if last else (0, FIRST_HASH)
        state = self.file.read()
        if state is None:
            key = secrets.token_bytes(32)
            self.key_id, self.seq, self.key = _key_id(key), last_seq + 1, key
            if last:
                # Never stop recording, but say so: from here on nothing ties in with the old signatures
                self._add("key_missing", self.key_id, "")
        else:
            self.key_id, self.seq, self.key = state
            while self.seq <= last_seq:                        # a crash between commit and finish()
                self.seq, self.key = self.seq + 1, _next_key(self.key)
            # If the key is ahead instead, entries were cut off the end. The numbering goes on
            # from the key, so the hole stays visible for good.

    def _add(self, kind: str, ref: str, digest: str) -> None:
        now = time.time()
        entry_hash = _entry_hash(self.seq, now, kind, ref, digest, self.key_id, self.prev_hash)
        self.conn.execute("INSERT INTO seal_log VALUES (?,?,?,?,?,?,?,?,?)",
                          (self.seq, now, kind, ref, digest, self.key_id, self.prev_hash, entry_hash,
                           _sign(self.key, entry_hash)))
        self.prev_hash, self.seq, self.key = entry_hash, self.seq + 1, _next_key(self.key)

    def finish(self) -> None:
        try:
            self.file.write(self.key_id, self.seq, self.key)
        except OSError as exc:            # the next entry catches up from the older key
            logger.error("Could not save the seal key: %s", exc)

    # What can be sealed

    def record(self, kind: str, row_id: int) -> None:
        """Seal a row just inserted, read back so that it is fingerprinted as SQLite stored it."""
        table, columns = RECORDS[kind]
        row = self.conn.execute(f"SELECT {columns} FROM {table} WHERE id=?", (row_id,)).fetchone()
        self._add(kind, str(row_id), _digest(row))

    def baseline(self, file_path: str) -> None:
        row = self.conn.execute(f"SELECT {BASELINE_COLUMNS} FROM fim_baseline WHERE file_path=?", (file_path,)).fetchone()
        self._add("baseline", file_path, _digest(row) if row else "")

    def start(self) -> None:
        """First entry of a new log. Records from before it are sealed as they are now."""
        self._add("start", "", "")
        for kind, (table, columns) in RECORDS.items():
            last_id, digest = _range_digest(self.conn, table, columns, None)
            if last_id:
                self._add("existing", f"{kind}:{last_id}", digest)
        for (path,) in self.conn.execute("SELECT file_path FROM fim_baseline").fetchall():
            self.baseline(path)

    def new_key(self) -> str:
        """Begin a new line of keys. Returns its verification key, which is stored nowhere."""
        first = secrets.token_bytes(32)
        self._add("key", _key_id(first), "")
        self.key_id, self.key = _key_id(first), first
        # Signed with the new key at once: an announcement alone proves nothing, anyone could write it
        self._add("key_start", self.key_id, "")
        return KEY_PREFIX + first.hex()

    def review(self, user: str, note: str, problems: List[str]) -> None:
        self._add("review", json.dumps({"user": user, "note": note, "problems": problems}), "")

    def cleanup(self, last_event_id: int, triage_ids: List[int]) -> None:
        """
        Old events were deleted on purpose (the public demo does this to stay small). Their
        entries go too, unless somebody holds a verification key, which needs the whole log.
        """
        first = self.conn.execute("SELECT MIN(seq) FROM seal_log WHERE kind='event' AND CAST(ref AS INTEGER) > ?",
                                  (last_event_id,)).fetchone()[0]
        has_key = self.conn.execute("SELECT 1 FROM seal_log WHERE kind='key' LIMIT 1").fetchone()
        if first is None or has_key:
            first = self.conn.execute("SELECT MIN(seq) FROM seal_log").fetchone()[0]
        kept: Dict[tuple, tuple] = {}
        for kind, ref, digest in self.conn.execute("SELECT kind, ref, digest FROM seal_log WHERE seq < ? ORDER BY seq",
                                                   (first,)):
            if kind not in ("event", "triage", "cleanup"):
                kept[(kind, ref)] = (kind, ref, digest)        # still needed: repeated at the end
        self.conn.execute("DELETE FROM seal_log WHERE seq < ?", (first,))          # the key only moves on
        self._add("cleanup", json.dumps({"events_to": last_event_id, "triage": triage_ids, "log_from": first}), "")
        for kind, ref, digest in kept.values():
            newer = kind == "baseline" and self.conn.execute(
                "SELECT 1 FROM seal_log WHERE kind='baseline' AND ref=? LIMIT 1", (ref,)).fetchone()
            if not newer:
                self._add(kind, ref, digest)


def _range_digest(conn: sqlite3.Connection, table: str, columns: str, last_id: Optional[int]) -> Tuple[int, str]:
    """One fingerprint for all rows up to last_id (None: every row)."""
    total, seen = hashlib.sha256(), 0
    where, args = ("WHERE id <= ?", (last_id,)) if last_id else ("", ())
    for row in conn.execute(f"SELECT {columns} FROM {table} {where} ORDER BY id", args):
        total.update(_digest(row).encode())
        seen = row[0]
    return seen, total.hexdigest()


# ─── Checking ─────────────────────────────────────────────────────────────────

def _ranges(numbers: Iterable[int]) -> List[Tuple[int, int]]:
    out: List[Tuple[int, int]] = []
    for n in sorted(numbers):
        if out and n == out[-1][1] + 1:
            out[-1] = (out[-1][0], n)
        else:
            out.append((n, n))
    return out


def _numbered(first: int, last: int, name: str) -> str:
    plural = name[:-1] + "ies" if name.endswith("y") else name + "s"
    return f"{name} {first}" if first == last else f"{last - first + 1:,} {plural} ({first} to {last})"


def verify(conn: sqlite3.Connection, key_state: Optional[Tuple[str, int, bytes]] = None,
           verification_key: Optional[bytes] = None) -> dict:
    """
    Check the whole log against the records. `conn` should be one read transaction, with
    `key_state` (KeyFile.read()) read before it began. Problems an administrator has reviewed
    are marked and do not count. What the current key could have forged, such as a review, is
    listed under `notices` so that a person can tell whether it was really them.
    """
    problems: List[dict] = []

    def problem(text: str, identity: str) -> None:
        problems.append({"text": text, "id": identity, "reviewed": False})

    expected: Dict[str, Dict[int, str]] = {kind: {} for kind in RECORDS}
    existing: Dict[str, Tuple[int, str]] = {}
    baseline: Dict[str, str] = {}
    keys, notices = [], []
    reviewed: set = set()
    cleaned_events, cleaned_triage, cleaned_at, log_from = 0, set(), None, 1
    altered, bad_signatures, signed_seqs = [], [], []
    key, key_seq, key_starts = None, 0, {}
    target = _key_id(verification_key) if verification_key else None
    count, last_seq, last_hash, started_at, last_at = 0, None, FIRST_HASH, None, None
    first_gap = None

    for seq, ts, kind, ref, digest, key_id, prev_hash, entry_hash, mac in conn.execute(
            "SELECT seq, timestamp, kind, ref, digest, key_id, prev_hash, hash, mac FROM seal_log ORDER BY seq"):
        count += 1
        started_at, last_at = started_at or ts, ts
        if last_seq is None:
            if seq != 1:
                first_gap = seq
        elif seq != last_seq + 1:
            problem(f"Missing from the log: {_numbered(last_seq + 1, seq - 1, 'entry')}. "
                    "Records may have been deleted with them.", f"gap:{last_seq + 1}-{seq - 1}")
        elif prev_hash != last_hash:
            problem(f"Log entry {seq} does not follow from the one before it.", f"link:{seq}:{entry_hash}")
        last_seq, last_hash = seq, entry_hash
        genuine = _entry_hash(seq, ts, kind, ref, digest, key_id, prev_hash) == entry_hash

        if target and key_id == target:
            if key is None:
                key, key_seq = verification_key, key_starts.setdefault(target, seq)
            this_key = _key_for(key, key_seq, seq)
            if this_key is not None:
                key, key_seq = this_key, seq
            if this_key is not None and hmac.compare_digest(_sign(this_key, entry_hash), str(mac)):
                signed_seqs.append(seq)
            else:
                bad_signatures.append(seq)
                genuine = genuine and kind not in ("review", "cleanup")

        try:
            if not genuine and kind in ("review", "cleanup"):
                pass                                # a forged entry must not excuse anything
            elif kind in expected:
                # A record is sealed once. Whoever changes it may seal it again with the current key
                if int(ref) in expected[kind]:
                    problem(f"{LABELS[kind].capitalize()} {int(ref)} was sealed a second time, in log entry {seq}.",
                            f"again:{kind}:{seq}")
                else:
                    expected[kind][int(ref)] = digest
            elif kind == "existing":
                name, last_id = ref.split(":")
                if name in existing:
                    problem(f"The older {LABELS[name]}s were sealed a second time, in log entry {seq}.", f"again:{name}:{seq}")
                else:
                    existing[name] = (int(last_id), digest)
            elif kind == "baseline":
                baseline[ref] = digest
            elif kind == "key":
                keys.append({"key_id": ref, "created_at": ts})
                key_starts.setdefault(ref, seq + 1)
            elif kind == "key_missing":
                problem("The sealing key was missing or damaged, so a new one was started. "
                        f"Entries from {seq} on cannot be tied to the earlier ones.", f"key:{seq}")
            elif kind == "review":
                info = json.loads(ref)
                reviewed.update(info["problems"])
                notices.append({"at": ts, "text": f"{info['user']} reviewed {len(info['problems'])} problems: {info['note']}"})
            elif kind == "cleanup":
                info = json.loads(ref)
                cleaned_events, log_from = max(cleaned_events, int(info["events_to"])), int(info["log_from"])
                cleaned_triage.update(info["triage"])
                cleaned_at = ts
        except (ValueError, KeyError, TypeError):
            genuine = False
        if not genuine:
            altered.append(seq)

    for first, last in _ranges(altered):
        problem(f"The log itself was edited: {_numbered(first, last, 'entry')}.", f"altered:{first}-{last}")
    if first_gap is not None and first_gap != log_from:
        problem(f"The beginning of the log is missing: it starts at entry {first_gap}.", f"gap:1-{first_gap - 1}")
    if key_state and key_state[1] - 1 > (last_seq or 0):
        problem(f"Missing from the end of the log: {_numbered((last_seq or 0) + 1, key_state[1] - 1, 'entry')}. The end was "
                "cut off or an older copy of the database was put back. A power failure can also cost the last few.", f"gap:{(last_seq or 0) + 1}-{key_state[1] - 1}")
    if key is not None and key_state and key_state[0] == target \
            and _key_for(verification_key, key_starts[target], key_state[1]) != key_state[2]:
        problem("The signing key on this computer does not fit the log. The newest entries may have been cut off "
                "and the key file changed to hide it.", f"key-state:{key_state[1]}")
    if target and key is None:
        problem("This verification key was never used in this log. It belongs to another installation, "
                "or the log was replaced.", f"unknown-key:{target}")
    if bad_signatures:
        problem(f"Wrong signature on {len(bad_signatures):,} log entries, the first is entry {bad_signatures[0]}: "
                "they were written by someone who did not have the key for them.", f"signature:{target}:{bad_signatures[0]}-{bad_signatures[-1]}")

    checked = 0
    for kind, (table, columns) in RECORDS.items():
        name, sealed = LABELS[kind], expected[kind]
        before, before_digest = existing.get(kind, (0, ""))
        changed, unsealed, found = [], [], set()
        for row in conn.execute(f"SELECT {columns} FROM {table} ORDER BY id"):
            checked += 1
            if row[0] <= before:
                continue
            found.add(row[0])
            if row[0] not in sealed:
                unsealed.append(row[0])
            elif _digest(row) != sealed[row[0]]:
                changed.append((row[0], _digest(row)))
        for row_id, digest in changed:
            problem(f"{name.capitalize()} {row_id} was changed after it was recorded.", f"changed:{kind}:{row_id}:{digest}")
        for first, last in _ranges(unsealed):
            problem(f"Added without FileGuardian: {_numbered(first, last, name)}.", f"added:{kind}:{first}-{last}")
        gone = {i for i in sealed if i not in found and not (kind == "event" and i <= cleaned_events)
                and not (kind == "triage" and i in cleaned_triage)}
        for first, last in _ranges(gone):
            problem(f"Deleted: {_numbered(first, last, name)}.", f"deleted:{kind}:{first}-{last}")
        if before and (kind == "audit" or not cleaned_events):
            now_digest = _range_digest(conn, table, columns, before)[1]
            if now_digest != before_digest:
                problem(f"The {name}s from before the log began (up to number {before}) were changed, added or deleted.",
                        f"existing:{kind}:{now_digest}")

    current = {row[0]: _digest(row) for row in conn.execute(f"SELECT {BASELINE_COLUMNS} FROM fim_baseline")}
    checked += len(current)
    for path in sorted(set(baseline) | set(current)):
        was, now = baseline.get(path, ""), current.get(path, "")
        if was != now:
            what = "added" if not was else "removed" if not now else "changed"
            problem(f"The approved baseline of {path} was {what} without FileGuardian.", f"baseline:{path}:{now}")

    if cleaned_events:
        notices.append({"at": cleaned_at, "text": f"Events up to number {cleaned_events:,} were removed by FileGuardian's cleanup."})
    if key is not None and signed_seqs and signed_seqs[-1] != last_seq and not bad_signatures:
        notices.append({"at": last_at, "text": f"This key covers log entries {signed_seqs[0]:,} to {signed_seqs[-1]:,}. "
                                               "Newer ones are signed with a key created later."})
    for p in problems:
        p["reviewed"] = p["id"] in reviewed
    return {
        "ok": all(p["reviewed"] for p in problems),
        "problems": problems,
        "notices": notices,
        "entries": count,
        "records_checked": checked,
        "started_at": started_at,
        "last_entry_at": last_at,
        "last_hash": last_hash if count else None,
        "keys": keys,
        "signatures_checked": len(signed_seqs) + len(bad_signatures),
    }
