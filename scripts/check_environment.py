"""
FileGuardian – Environment Checker
Verifies that all required components are available before startup.
Produces clear, actionable error messages for anything missing.
"""
import os
import sys
import subprocess
import platform
import sqlite3
import logging

# Ensure project root is on sys.path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

logger = logging.getLogger(__name__)



def check_python() -> dict:
    v = sys.version_info
    ok = v >= (3, 8)
    return {
        "name":    "Python",
        "version": f"{v.major}.{v.minor}.{v.micro}",
        "ok":      ok,
        "fix":     "Upgrade to Python 3.8+." if not ok else None,
    }


def check_os() -> dict:
    system  = platform.system()
    release = platform.release()
    machine = platform.machine()
    return {
        "name":    "Operating System",
        "version": f"{system} {release} ({machine})",
        "ok":      True,
        "is_linux": system == "Linux",
        "fix":     None,
    }


def check_sqlite() -> dict:
    ver = sqlite3.sqlite_version
    ok  = True
    return {"name": "SQLite", "version": ver, "ok": ok, "fix": None}


def check_package(pkg_name: str, import_name: str = None) -> dict:
    import_name = import_name or pkg_name
    try:
        import importlib.metadata
        ver = importlib.metadata.version(pkg_name)
        return {"name": pkg_name, "version": ver, "ok": True, "fix": None}
    except Exception:
        try:
            mod = importlib.import_module(import_name)
            ver = getattr(mod, "__version__", "installed")
            return {"name": pkg_name, "version": ver, "ok": True, "fix": None}
        except ImportError:
            return {
                "name":    pkg_name,
                "version": "NOT INSTALLED",
                "ok":      False,
                "fix":     f"Run: pip install {pkg_name}",
            }



def check_inotify() -> dict:
    """Check inotify availability (Linux only)."""
    system = platform.system()
    if system == "Linux":
        # Check /proc/sys/fs/inotify
        try:
            with open("/proc/sys/fs/inotify/max_user_watches") as fh:
                max_watches = fh.read().strip()
            return {
                "name":    "inotify",
                "version": f"max_user_watches={max_watches}",
                "ok":      True,
                "fix":     None,
            }
        except FileNotFoundError:
            return {
                "name":    "inotify",
                "version": "not detected",
                "ok":      False,
                "fix":     "Ensure kernel inotify support: modprobe inotify",
            }
    else:
        # watchdog uses ReadDirectoryChangesW on Windows, kqueue on macOS
        alt = "ReadDirectoryChangesW" if system == "Windows" else "kqueue"
        return {
            "name":    f"inotify (using {alt} on {system})",
            "version": "platform native",
            "ok":      True,
            "fix":     None,
        }


def check_auditd() -> dict:
    """Check whether auditd is installed and running (Linux only)."""
    if platform.system() != "Linux":
        return {
            "name":    "auditd",
            "version": "N/A (Linux only)",
            "ok":      None,   # None = not applicable
            "fix":     "auditd is a Linux-only subsystem. On this platform, watchdog + /proc attribution is used.",
        }
    # Check if auditd binary exists
    result = subprocess.run(
        ["which", "auditctl"], capture_output=True, text=True
    )
    if result.returncode != 0:
        return {
            "name":    "auditd (Optional Kernel Audit)",
            "version": "NOT INSTALLED (Graceful fallback to inotify + /proc active)",
            "ok":      True,
            "optional": True,
            "fix":     "Optional: sudo apt-get install auditd (if supported by your kernel). /proc attribution is active.",
        }
    # Check if running
    status = subprocess.run(
        ["systemctl", "is-active", "auditd"], capture_output=True, text=True
    )
    running = status.stdout.strip() == "active"
    return {
        "name":    "auditd",
        "version": "installed" + (" (active)" if running else " (inactive)"),
        "ok":      True,
        "optional": True,
        "fix":     "Optional: sudo systemctl start auditd" if not running else None,
    }


def check_process_attribution() -> dict:
    """Can the operating system tell which program made a change?"""
    name = "Who made a change (process)"
    if platform.system() == "Linux":
        version = tuple(int(n) for n in platform.release().split("-")[0].split(".")[:2])
        if os.geteuid() == 0 and version >= (5, 9):
            return {"name": name, "version": "reported by the kernel (fanotify)", "ok": True, "fix": None}
        return {"name": name, "version": "best effort: only programs that still have the file open", "ok": False, "optional": True,
                "fix": "Optional: run FileGuardian as root on Linux 5.9 or newer, and the kernel reports it."}
    return {"name": name, "version": "best effort: only programs that still have the file open", "ok": True, "fix": None}


def check_writable_dirs() -> dict:
    import config
    dirs = [config.DATA_DIR, config.LOG_DIR]
    ok   = all(os.access(d, os.W_OK) for d in dirs if os.path.exists(d))
    return {
        "name":    "Write permissions (data/, logs/)",
        "version": "writable" if ok else "NOT WRITABLE",
        "ok":      ok,
        "fix":     f"Run: chmod -R 755 {config.DATA_DIR} {config.LOG_DIR}" if not ok else None,
    }


def run_all_checks() -> list:
    checks = [
        check_os(),
        check_python(),
        check_sqlite(),
        check_package("flask"),
        check_package("watchdog"),
        check_package("psutil"),
        check_inotify(),
        check_auditd(),
        check_process_attribution(),
        check_writable_dirs(),
    ]
    return checks


def print_report(checks: list):
    print("\n" + "=" * 60)
    print("  FileGuardian - Environment Check")
    print("=" * 60)
    all_ok = True
    for c in checks:
        ok_str = "OK" if c["ok"] else ("?" if c["ok"] is None else "X")
        print(f"  [{ok_str:^4}] {c['name']:<35} {c['version']}")
        if c.get("fix"):
            print(f"         -> {c['fix']}")
        if c["ok"] is False and not c.get("optional"):
            all_ok = False
    print("=" * 60)
    if all_ok:
        print("  All checks passed. Ready to start FileGuardian.\n")
    else:
        print("  Some checks FAILED. See above for remediation steps.\n")
    return all_ok



if __name__ == "__main__":
    checks = run_all_checks()
    ok = print_report(checks)
    sys.exit(0 if ok else 1)
