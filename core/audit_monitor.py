"""
FileGuardian – Linux auditd Log Monitor & Parser
Reads /var/log/audit/audit.log or runs ausearch to capture real-time
kernel audit events for filesystem access, extracting exact PID, PPID, UID,
EUID, process name (comm), binary path (exe), and filename.
"""
import os
import time
import re
import threading
import logging
import platform
from typing import Optional, Callable

logger = logging.getLogger(__name__)
IS_LINUX = platform.system() == "Linux"


class AuditMonitor:
    """Tails /var/log/audit/audit.log on Linux and parses SYSCALL / PATH records."""

    def __init__(self, log_path: str = "/var/log/audit/audit.log"):
        self.log_path = log_path
        self.running = False
        self.thread: Optional[threading.Thread] = None
        self.callback: Optional[Callable[[dict], None]] = None

    def start(self, callback: Callable[[dict], None]):
        if not IS_LINUX:
            logger.info("AuditMonitor: Not on Linux, auditd log tailing skipped.")
            return

        if not os.path.exists(self.log_path):
            logger.warning("Audit log %s not found. Run setup_audit.sh to configure auditd.", self.log_path)
            return

        if not os.access(self.log_path, os.R_OK):
            logger.warning("Audit log %s not readable by current user (requires root/audit permissions).", self.log_path)
            return

        self.callback = callback
        self.running = True
        self.thread = threading.Thread(target=self._tail_loop, daemon=True, name="auditd-monitor")
        self.thread.start()
        logger.info("AuditMonitor started tailing %s", self.log_path)

    def stop(self):
        self.running = False
        if self.thread and self.thread.is_alive():
            self.thread.join(timeout=2)
        logger.info("AuditMonitor stopped.")

    def _tail_loop(self):
        """Tail /var/log/audit/audit.log looking for FileGuardian rule matches."""
        try:
            with open(self.log_path, "r", encoding="utf-8", errors="replace") as f:
                f.seek(0, os.SEEK_END)
                pending_records: dict = {}

                while self.running:
                    line = f.readline()
                    if not line:
                        time.sleep(0.1)
                        self._flush_ready_records(pending_records, force=False)
                        continue

                    if "FileGuardian" in line or pending_records:
                        self._parse_line(line, pending_records)
                        self._flush_ready_records(pending_records, force=False)
        except Exception as exc:
            logger.error("AuditMonitor tail loop error: %s", exc)

    def _parse_line(self, line: str, pending_records: dict):
        match = re.search(r'type=(\w+)\s+msg=audit\((\d+\.\d+):(\d+)\):\s+(.*)', line)
        if not match:
            return

        rec_type, ts_str, msg_id, data = match.groups()
        timestamp = float(ts_str)

        if msg_id not in pending_records:
            pending_records[msg_id] = {
                "timestamp": timestamp,
                "msg_id": msg_id,
                "paths": [],
                "expected_items": 1,
            }

        rec = pending_records[msg_id]

        if rec_type == "SYSCALL":
            rec["pid"] = self._extract_int(data, r'\bpid=(\d+)')
            rec["ppid"] = self._extract_int(data, r'\bppid=(\d+)')
            rec["uid"] = self._extract_int(data, r'\buid=(\d+)')
            rec["euid"] = self._extract_int(data, r'\beuid=(\d+)')
            rec["auid"] = self._extract_int(data, r'\bauid=(\d+)')
            rec["comm"] = self._extract_str(data, r'\bcomm="([^"]+)"') or self._extract_str(data, r'\bcomm=(\S+)')
            rec["exe"] = self._extract_str(data, r'\bexe="([^"]+)"') or self._extract_str(data, r'\bexe=(\S+)')
            rec["syscall"] = self._extract_int(data, r'\bsyscall=(\d+)')
            items = self._extract_int(data, r'\bitems=(\d+)')
            if items is not None:
                rec["expected_items"] = items

        elif rec_type == "PATH":
            name = self._extract_str(data, r'\bname="([^"]+)"') or self._extract_str(data, r'\bname=(\S+)')
            nametype = self._extract_str(data, r'\bnametype=(\S+)')
            if name:
                rec["paths"].append({
                    "name": os.path.abspath(name.strip('"')),
                    "nametype": nametype or "NORMAL"
                })

    def _flush_ready_records(self, pending_records: dict, force: bool = False):
        now = time.time()
        to_delete = []

        for msg_id, rec in pending_records.items():
            has_syscall = "pid" in rec or "comm" in rec
            has_paths = len(rec["paths"]) > 0
            items_met = len(rec["paths"]) >= rec.get("expected_items", 1)
            timed_out = (now - rec["timestamp"]) > 0.3

            if (has_syscall and has_paths and (items_met or timed_out)) or (force and has_syscall and has_paths):
                ev = self._build_event(rec)
                if ev and self.callback:
                    try:
                        self.callback(ev)
                    except Exception as exc:
                        logger.debug("Audit callback error: %s", exc)
                to_delete.append(msg_id)
            elif now - rec["timestamp"] > 5.0:
                to_delete.append(msg_id)

        for mid in to_delete:
            del pending_records[mid]

    def _extract_int(self, text: str, pattern: str) -> Optional[int]:
        m = re.search(pattern, text)
        return int(m.group(1)) if m else None

    def _extract_str(self, text: str, pattern: str) -> Optional[str]:
        m = re.search(pattern, text)
        return m.group(1) if m else None

    def _build_event(self, rec: dict) -> Optional[dict]:
        uid = rec.get("uid", -1)
        username = "unknown"
        if uid is not None and uid >= 0 and IS_LINUX:
            try:
                import pwd
                username = pwd.getpwuid(uid).pw_name
            except Exception:
                username = str(uid)

        # Pick target path: prefer CREATE/DELETE/NORMAL over PARENT
        target_path = None
        op = "MODIFY"

        paths = rec.get("paths", [])
        for p in paths:
            nt = p.get("nametype", "")
            if nt in ("CREATE", "DELETE", "NORMAL"):
                target_path = p["name"]
                if nt == "CREATE":
                    op = "CREATE"
                elif nt == "DELETE":
                    op = "DELETE"
                break

        if not target_path and paths:
            target_path = paths[0]["name"]

        if not target_path:
            return None

        return {
            "timestamp": rec["timestamp"],
            "file_path": target_path,
            "operation": op,
            "pid": rec.get("pid"),
            "process_name": rec.get("comm") or "unknown",
            "cmdline": rec.get("exe"),
            "username": username,
            "uid": uid if uid is not None else -1,
            "source": "auditd",
        }
