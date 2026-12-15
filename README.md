# 🛡️ FileGuardian

**Real-time file monitoring and integrity checking for Linux and Windows.** FileGuardian watches a folder, records every change, checks files against an approved SHA-256 baseline, flags suspicious changes with a rule engine, and groups related alerts into incidents, all shown live in a web dashboard. It names the process behind a change only when the operating system gives evidence for it, and says `UNVERIFIED` when it doesn't (see [Known limitations](#known-limitations)).

[![CI](https://github.com/aadya-agarwal/FileGuardian/actions/workflows/ci.yml/badge.svg)](https://github.com/aadya-agarwal/FileGuardian/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.14-blue)
![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20Windows-informational)
![Docker](https://img.shields.io/badge/docker-ready-2496ED)

### **[▶ Live demo: fileguardian-demo.onrender.com](https://fileguardian-demo.onrender.com)**
<sub>Read-only public instance running the self-playing scenario below. Free hosting: if nobody has visited recently, the first load can take up to a minute while the server wakes up.</sub>

![FileGuardian demo: live events with the responsible program, alerts, ransomware stopped by a folder lock, one incident, and deleted evidence detected](docs/demo.gif)

<sub>Everything in this recording is real: FileGuardian runs on Ubuntu as root while an ordinary user tampers with a config file, drops a key, deletes a protected file and starts a (harmless) ransomware script. The folder locked itself after the first few of 40 files.</sub>

---

## 🚀 Quick start

```bash
git clone https://github.com/aadya-agarwal/FileGuardian.git && cd FileGuardian
pip install -e .
python app.py          # first run prints a one-time setup link for creating the admin account
```

Open the setup link printed in the console, create the administrator account, then change files in `~/FileGuardianDemo` and watch them appear.

### Accounts and roles

Sign-in is on by default; there is no default password. Roles: **viewer** (read everything), **analyst** (also triage alerts and incidents, run FIM scans), **admin** (also rules, settings, monitoring, baselines and accounts). Admins manage accounts under **Policy & Settings**, or from a terminal:

```bash
python scripts/manage_users.py add alice --role analyst
```

Set `FILEGUARDIAN_SECURE_COOKIES=1` when serving over HTTPS. `FILEGUARDIAN_AUTH=off` disables sign-in (only for a private, single-user machine).

### Name the program behind every change (Linux)

Run FileGuardian as root and the kernel itself reports who made each change:

```bash
sudo "$(which python)" app.py
```

Without root everything else works the same; attribution is then best-effort. Root also means that a hole in the dashboard would matter more, so keep it on `127.0.0.1` (the default).

### Alert emails

Set these before starting; the password is read from the environment only and never stored. Use an app password, not your normal one.

```bash
export FILEGUARDIAN_SMTP_HOST=smtp.gmail.com FILEGUARDIAN_SMTP_USER=you@gmail.com
export FILEGUARDIAN_SMTP_PASSWORD=your-app-password FILEGUARDIAN_ALERT_EMAIL_TO=you@gmail.com
```

`FILEGUARDIAN_SMTP_PORT` defaults to 587. Nothing is sent to a mail server without encryption, except one on the same computer. Choose the severity and send a test email under **Policy & Settings**.

### Run the self-playing demo

The demo mode makes the dashboard read-only and runs the scripted scenario from the recording above, so there is something to see straight away:

```bash
docker build -t fileguardian . && docker run --rm -p 127.0.0.1:5000:5000 -e FILEGUARDIAN_DEMO_MODE=1 fileguardian
```

Without Docker: `FILEGUARDIAN_DEMO_MODE=1 python app.py`. The [live demo](https://fileguardian-demo.onrender.com) is this same mode, deployed on [Render](https://render.com) from the blueprint in [`render.yaml`](render.yaml) and redeployed automatically on every push to `main`.

In demo mode the dashboard is **read-only**: it is one shared public instance with no login, so visitors can see every page, alert, incident and export, but cannot stop monitoring, change rules or point the app at other paths. Running FileGuardian locally gives full control.

The one exception is the **"Try it: attack the sandbox"** panel on the Live Activity page. Visitors can launch real attacks on the sandbox folder (tamper with an integrity-baselined config file, drop a private key, delete a protected file, hammer a file, make a script world-writable, act like ransomware) and see how long FileGuardian takes to flag each one. Attacks come from a fixed catalogue, so visitors never supply a path or parameter. Each one is undone automatically after a few seconds, and requests are rate-limited per visitor and globally.

---

## 🏗️ How it works

```mermaid
flowchart TB
    subgraph CAP [Capture]
        direction LR
        FS[("Watched folder")] -->|"inotify / ReadDirectoryChangesW"| W["Watchdog thread<br/>filter + enqueue only"]
        W -->|"bounded queue,<br/>drops counted"| K["Event worker<br/>metadata + process attribution"]
        K --> C["Correlator<br/>150 ms de-duplication"]
        A[("auditd log<br/>Linux, optional")] --> C
    end
    subgraph DET [Detection]
        direction LR
        F["FIM check<br/>SHA-256 vs baseline"] --> R["Policy engine<br/>12 rules"]
        R --> I["Incident grouping<br/>same file / same process"]
        R --> D[("SQLite (WAL)")]
    end
    subgraph OUT [Outputs]
        direction LR
        UI["Web dashboard<br/>live via Server-Sent Events"]
        CLI["Terminal CLI"]
        X["CSV / JSON<br/>evidence export"]
    end
    CAP -->|"merged events"| DET
    DET --> OUT
```

* **Non-blocking capture:** the OS-event thread only enqueues. Metadata, attribution, hashing, rule evaluation and database writes run on worker threads, so slow work never stalls event delivery. If the queue ever overflows, dropped events are counted and reported rather than silently lost.
* **Honest attribution:** each event records *how* the process was identified (`auditd`, `/proc/<pid>/fd` match, or `UNVERIFIED`). FileGuardian never guesses a PID.
* **Evidence vs. inference:** incident timelines keep observed facts (hashes, permissions, users) separate from the grouping hypothesis.

---

## ✨ Features

### 1. 🔍 Real-Time Filesystem Monitoring
* **Native OS events**: uses `inotify` on Linux and `ReadDirectoryChangesW` on Windows, through `watchdog`.
* **Full Event Lifecycles**: Captures `CREATE`, `MODIFY`, `DELETE`, `RENAME` and `CHMOD` (permission changes) for files and folders. Folder "modified" notifications are ignored because the child file's own event already reports the change.
* **Only its own files are ignored**: FileGuardian skips its own data and log folders (recording an event writes there, which would loop). Other databases and logs are watched, but because they change constantly they don't count towards `REPEATED_ACCESS` and are only hashed if you baseline them.
* **Smart Deduplication**: A 150 ms window merges the several raw OS notifications one logical write produces, keeping a count of them.

### 2. 🔐 Cryptographic File Integrity Monitoring (FIM)
* **Chunked Streaming SHA-256**: Hashes files in 64 KB streaming blocks (`hashlib.sha256()`) without loading entire large binaries into memory.
* **Baseline Manager**: Establishes cryptographic ground-truth for monitored folders including file size, octal permissions, ownership (`owner:grp`), and cryptographic digest.
* **Drift & Tamper Detection**:
  - `FIM_HASH_MISMATCH` (**CRITICAL**): Content alteration post-baseline.
  - `FIM_FILE_DELETED` (**CRITICAL**): Monitored file deleted, or renamed or moved away (also when a folder above it is).
  - `FIM_METADATA_DRIFT` (**HIGH**): Permissions or owner changed compared with the baseline.
* **Live checks and full scans**: every change to a baselined file is compared as it happens; a full scan of the baseline runs on demand or on a schedule (every 15 minutes to every week, under **Policy & Settings**). A scheduled scan also finds what changed while FileGuardian was not running, and raises an alert.

### 3. 🎯 Multi-Tier Process Attribution & Lineage
* **Attribution Pipeline**:
  - **Tier 1 (fanotify, Linux as root)**: the kernel reports the process with every change (Linux 5.9 or newer). The start of every program is watched too, so even `touch` or `rm`, gone within a millisecond, is named. No extra software or kernel module.
  - **Tier 1b (auditd, Linux)**: Reads kernel audit records from `/var/log/audit/audit.log` when `auditd` is running.
  - **Tier 2 (open for writing)**: without root, and on Windows, the process that still has the file open *for writing* just after the change. Programs that only read it (virus scanners, search indexers, `tail -f`) are never blamed, and if two could have done it, neither is.
* **Process Lineage**: Resolves full executable path (`exe`), parent process ID (`ppid`), parent executable name (`parent_name`), command-line arguments (`cmdline`), UID, and username.
* **Strict Confidence Scoring**: Explicitly rates attribution certainty:
  - `VERIFIED`: Reported by the kernel (fanotify or auditd).
  - `HIGH`: The process deleted the folder the file was in.
  - `MEDIUM`: The only process with the file open for writing just after the event.
  - `UNVERIFIED`: No evidence of who made the change. Normal on Windows and on Linux without root when the program has already closed the file.
* **Zero Fabrication Principle**: FileGuardian never fabricates synthetic PIDs or processes for short-lived shell utilities (e.g., `touch`, `rm`).

### 4. ⚡ Policy Engine & Security Rules
* Evaluates events against active security policies in real time:
  - `REPEATED_ACCESS`: Flags one file changing too often (default: 10 change events in 60 seconds). Counts changes, not reads.
  - `SENSITIVE_EXT`: Flags sensitive file types being created, changed, renamed or deleted (`.pem`, `.key`, `.passwd`, `.shadow`).
  - `PROTECTED_MODIFY`: Flags every change to a protected file, unless it provably came from a process on the approved list.
  - `PROTECTED_DELETE` (**CRITICAL**): Protected file deleted, or renamed or moved away (also when a folder above it is).
  - `UNAUTHORIZED_USER`: Flags a blocklisted user changing a protected file. Needs a known user, so it depends on process attribution.
  - `PERMISSION_DRIFT`: Flags world-writable files (Linux/macOS; Windows has no POSIX mode bits).
  - `PERM_CHANGE`: Flags any permission or attribute change.
  - `LOOKS_ENCRYPTED`: A file's content no longer fits its name and is indistinguishable from random data, like a `.csv` full of random bytes or a `.docx` that does not start like one. Photos, archives and other naturally dense files are not affected.
  - `MASS_ENCRYPTION` (**CRITICAL**): Several files (default 5) look encrypted within a minute: possible ransomware. All of them become one incident, and a folder with a folder lock is locked at once.
  - `FIM_HASH_MISMATCH`, `FIM_FILE_DELETED`, `FIM_METADATA_DRIFT`: see the FIM section above.
* **Dynamic Persistence**: Toggle rules on/off or change thresholds live from the Web UI or REST API without restarting the server.
* **Administrative Audit Trail**: Every policy change is recorded with the signed-in account, time, and old and new values in `policy_audit_trail`.

### 5. 🔒 Folder Lock (optional)
* **What it does**: makes a folder read-only when too many changes happen in it within 60 seconds, or as soon as several files look encrypted, the pattern of ransomware and bulk tampering. Set up per folder under **Policy & Settings**.
* **Dry run first**: a new folder only raises an alert when it *would* have locked, so you can pick a limit your normal work never reaches (default 50 changes).
* **Unlocking**: an administrator enters their password again (rate-limited), or the folder unlocks itself after a time you set. A locked folder stays locked when FileGuardian restarts, and its settings cannot be changed to get around the password.
* **How**: Windows gets one inheritable "deny writes" permission on the folder; Linux loses the write bits. What is needed to undo it is saved before anything is changed, so even a crash half-way can be undone, and every file gets its own permissions back.
* **Fast**: changes are counted on the OS-event thread, not after the pipeline. In a test on one laptop that overwrote 5,000 files as fast as possible, 110 were lost on Windows and 623 on Ubuntu (WSL2) before the lock stopped it.
* **Refused for** home folders, whole drives, system folders and FileGuardian's own files.
* **Limits**: it reacts to changes, never to reading. Programs that already have a file open can finish writing to it, and anyone who may change the folder's permissions (its owner, an administrator, root) can undo the lock; doing so raises an alert. It limits damage and is not a replacement for backups. Docker and network drives may ignore permission changes, which is reported instead of claimed as a lock. The terminal monitor never locks.

### 6. ⏳ Security Incident Timeline & Temporal Correlation
* **Automatic Correlation**: Clusters related suspicious events within a configurable window (default 300 s) into structured incident tickets (such as `INC-7KQ2-M9XD`), grouped by the same target file, the same process, or commands started from the same shell.
* **Fact vs. Hypothesis Separation**: Strictly separates concrete filesystem facts (timestamp, path, user, operation) from heuristic correlation hypotheses in the incident timeline.
* **Incident Lifecycle**: Manage incident status (`OPEN`, `INVESTIGATING`, `RESOLVED`, `FALSE_POSITIVE`).

### 7. 🚨 Alert Triage & Response Workflow
* **Triage Lifecycle**: Track alerts through `NEW` ➔ `ACKNOWLEDGED` ➔ `INVESTIGATING` ➔ `RESOLVED` / `FALSE_POSITIVE`.
* **Accountability & Notes**: Operators can assign responses, submit investigation notes, and timestamp resolutions.
* **Live SSE Broadcast & Notifications**: Dispatches real-time Server-Sent Events to the browser at `/api/stream`, with optional desktop notifications.
* **Emails**: alerts from a chosen severity up, at most one email every 5 minutes so that an attack does not fill the inbox. See [Alert emails](#alert-emails).

### 8. 🛡️ High-Concurrency SQLite WAL Engine
* **SQLite 3 with WAL Mode**: Configured with `PRAGMA journal_mode = WAL;`, `PRAGMA busy_timeout = 60000;`, and `PRAGMA synchronous = NORMAL;`.
* **Re-Entrant Mutex (`_write_lock`)**: Serializes write operations in-memory across threads, with retries if the database is busy.
* **Concurrent Reads**: WAL mode lets pages read while events are being written.
* **Migrations**: New columns are added to existing databases on start, keeping old events.

### 9. 📊 In-Engine Benchmarking & Telemetry
* **Latency percentiles**: The built-in benchmark reports p50, p90, p95, p99, min, max and mean for rule evaluation plus the database write. It runs against a temporary database, so it never adds to your event history.
* **Throughput Profiling**: Measures events processed per second (EPS) and database insertion latency.
* **Resource Monitoring**: Live background sampler measures CPU utilization and RSS memory footprint via `psutil`.
* **Dropped events are counted**: If a burst overfills the event queue, the number lost is shown in `/api/performance` instead of being hidden.

### 10. 🔗 Tamper-Evident History
* **What is protected**: events, the audit trail, alert triage and the approved file baseline. Each record is sealed in the same transaction that writes it.
* **Hash chain**: every entry holds a fingerprint of its record and the hash of the entry before it, so editing, deleting or adding records directly in the database is found. Cutting off the end or putting back an older copy is found too.
* **Forward-secure signatures**: a chain alone can be recalculated by whoever controls the database. Each entry is therefore signed with a key that is used once and then replaced by its own SHA-256 hash. Somebody who takes over the computer gets today's key, which fits none of the earlier entries.
* **Verification key**: an administrator creates it under **Policy & Settings**. It is shown once, never stored, and checks every signature from then on. Keep it off the computer.
* **Checked** at start-up, every hour and on demand; problems raise a **CRITICAL** alert. For an answer that does not depend on the server being honest, check a copy on another computer: `python scripts/verify_log.py copy/fileguardian.db --key`
* **Limits**: it shows tampering, it does not prevent it. Somebody in control of the computer can still forge records from that moment on. Old keys may survive in backups, on SSDs or in file-sync history (OneDrive, Dropbox), so keep the data folder out of those. Rules, accounts and incident summaries are not sealed; changes made to them through FileGuardian are, in the audit trail.

### 11. 📤 Forensic Evidence & Sanitized Export
* **CWE-1236 Hardened**: Implements CSV Formula Injection protection. Fields beginning with dangerous characters (`=`, `+`, `-`, `@`, `\t`, `\r`) are automatically neutralized with a leading single quote (`'`).
* **Multi-Format Reports**: Export events, alerts, incident records, and FIM baselines in RFC 4180 CSV or structured JSON. Exported times are UTC (`2026-01-01T00:00:00Z`); the dashboard shows times in your own timezone.

---

## 📁 Repository Structure

```
FileGuardian/
├── app.py                      # Flask web application entry point & performance sampler
├── config.py                   # Central configuration & cross-platform path defaults
├── fileguardian_cli.py         # Standalone ANSI color terminal monitoring CLI
├── pyproject.toml              # Package metadata and dependencies (single source)
├── requirements.txt            # Shim: installs the project from pyproject.toml
├── setup.sh                    # Automated environment setup script
├── Dockerfile, render.yaml     # Container image and live-demo hosting
├── conftest.py                 # Points the tests at a temporary data folder
├── analysis_results.md         # Original 2.0 project report (kept for history)
├── FileGuardian_Review1.pptx   # Project presentation & architecture slides
│
├── core/                       # Core system logic & monitoring modules
│   ├── monitor.py              # Central filesystem observer & event pipeline
│   ├── fim.py                  # Cryptographic FIM (SHA-256 chunking, baseline, drift)
│   ├── kernel_watch.py         # Asks the Linux kernel who made a change (fanotify)
│   ├── win_writers.py          # Who has a file open for writing (Windows)
│   ├── encryption.py           # Does a file look encrypted?
│   ├── notify.py               # Alert emails
│   ├── scan_schedule.py        # Integrity scans on a schedule
│   ├── process_attribution.py  # Multi-tier process attribution & lineage resolver
│   ├── policy_engine.py        # Dynamic rule evaluation & configuration engine
│   ├── folder_lock.py          # Locks a folder when too much changes in it at once
│   ├── log_integrity.py        # Regular checks of the tamper-evident history, and the alert
│   ├── readonly.py             # Makes a folder read-only and undoes it exactly
│   ├── incident_manager.py     # Temporal event correlation & incident assembler
│   ├── permission_analyzer.py  # POSIX & Windows permission & metadata analyzer
│   ├── benchmarking.py         # Performance benchmark executor (latency percentiles)
│   ├── exporter.py             # CWE-1236 hardened forensic CSV/JSON exporter
│   ├── event_correlator.py     # Low-level event window correlator
│   ├── audit_monitor.py        # Reads the Linux auditd log when it is available
│   ├── auth.py, ratelimit.py   # Accounts, roles, sessions and sign-in limits
│   ├── security.py             # CSRF, Host/Origin checks and session settings
│   ├── paths.py                # Which paths the dashboard may look at
│   └── demo.py                 # Self-playing demo and the sandbox attacks
│
├── database/                   # High-concurrency persistence layer
│   ├── __init__.py             # Database package exports
│   ├── db.py                   # SQLite WAL connection manager, write mutex & schema
│   └── seal.py                 # Hash chain, one-time signing keys and verification
│
├── routes/                     # Flask Web HTTP & API routing
│   ├── __init__.py             # Routes package exports
│   ├── api.py                  # REST API endpoints, SSE stream, exports, rules
│   ├── auth.py                 # Sign-in, setup and account management
│   ├── locks.py                # Folder lock rules, locking and unlocking
│   ├── log_integrity.py        # Checking the history, verification key, review
│   └── pages.py                # HTML view controllers (Dashboard, Live, FIM, Incidents)
│
├── templates/                  # Jinja2 HTML templates (Modern Glassmorphic Dark UI)
│   ├── base.html               # Shared layout, navigation, status telemetry & fonts
│   ├── dashboard.html          # Main overview, KPI cards, incident badges, quick actions
│   ├── live.html               # Real-time scrolling event feed with SSE listener
│   ├── alerts.html             # Security alerts table & interactive triage modal
│   ├── incidents.html          # Incident overview with severity and status filters
│   ├── incident_detail.html    # Chronological incident timeline (Facts vs Hypotheses)
│   ├── fim.html                # Baseline management, on-demand scan & drift table
│   ├── files.html              # Monitored files list and unique path directory
│   ├── file_detail.html        # Single-file deep dive, permission history & audit trail
│   ├── login.html, setup.html  # Sign-in and first-run account setup
│   ├── analytics.html          # Telemetry charts, benchmark runner & latency percentiles
│   └── settings.html           # Dynamic policy toggles, threshold editor & audit trail
│
├── static/                     # Web assets
│   ├── css/style.css           # Curated dark UI theme, glassmorphism, responsive styles
│   └── js/main.js              # SSE consumer, Web Notification handler, triage UI
│
├── scripts/                    # Utilities & system verification scripts
│   ├── check_environment.py    # Pre-flight environment & platform diagnostics
│   ├── generate_demo_events.py # Safe filesystem event generator for testing
│   ├── manage_users.py         # Account management from a terminal
│   ├── verify_log.py           # Checks a database for tampering, also on another computer
│   └── setup_audit.sh          # Linux auditd rule configuration script
│
├── tests/                      # Comprehensive verification & regression test suite
│                               # (see "Testing" below for what each file covers)
│
├── data/                       # Database storage (auto-created)
│   └── fileguardian.db         # SQLite database file (WAL mode)
│
└── logs/                       # Application logs (auto-created)
    └── fileguardian.log        # Timestamped system log file
```

---

## 🗄️ Database Schema

FileGuardian uses SQLite with WAL mode (`PRAGMA journal_mode = WAL;`) and serialized writes via an in-memory re-entrant lock. The database contains the following relational tables:

| Table Name | Description | Key Columns |
|---|---|---|
| `events` | Recorded file changes | `id`, `timestamp`, `file_path`, `operation`, `pid`, `process_name`, `cmdline`, `username`, `uid`, `permissions`, `perm_octal`, `status`, `severity`, `rule_id`, `exe`, `ppid`, `parent_name`, `attribution_confidence`, `sha256` |
| `fim_baseline` | Cryptographic ground-truth records | `id`, `file_path`, `sha256`, `file_size`, `perm_octal`, `owner`, `grp`, `is_directory`, `updated_at` |
| `fim_scans` | Historical FIM scan execution logs | `id`, `timestamp`, `total_files`, `mismatches`, `missing_files`, `metadata_drifts`, `status`, `summary` |
| `incidents` | Correlated security incident groups | `id`, `incident_id`, `title`, `severity`, `status`, `created_at`, `updated_at`, `primary_entity`, `event_count`, `summary` |
| `incident_events` | Many-to-many join between incidents & events | `incident_id`, `event_id`, `added_at` |
| `policy_rules` | Security policy definitions and thresholds | `id`, `rule_id`, `description`, `enabled`, `threshold`, `created_at` |
| `policy_config` | Dynamic key-value system settings | `key`, `value`, `description`, `updated_at`, `updated_by` |
| `policy_audit_trail` | Log of policy, baseline and account changes (sealed, see `seal_log`) | `id`, `timestamp`, `action`, `user`, `target`, `old_value`, `new_value`, `reason` |
| `alert_acknowledgements` | Alert triage and operator resolution notes | `id`, `event_id`, `timestamp`, `user`, `old_status`, `new_status`, `notes` |
| `perf_samples` | System telemetry & resource metrics | `id`, `timestamp`, `cpu_pct`, `mem_mb`, `events_sec`, `db_insert_ms` |
| `monitored_paths` | Active directory watch roots | `id`, `path`, `active`, `added_at` |
| `seal_log` | Tamper-evident log: one chained, signed entry per sealed record | `seq`, `kind`, `ref`, `digest`, `key_id`, `prev_hash`, `hash`, `mac` |
| `folder_locks` | Folder lock rules, and what is needed to undo a lock | `folder`, `mode`, `threshold`, `auto_unlock_minutes`, `locked_at`, `unlock_at`, `restore` |
| `users` | Dashboard accounts (scrypt password hashes) | `username`, `role`, `created_at`, `last_login_at`, `session_version` |

---

## 🚀 Getting Started

### Prerequisites
* **Python**: 3.11 or higher (CI tests 3.11, 3.12 and 3.14)
* **Operating System**: 
  - Linux (Ubuntu 20.04/22.04/24.04 LTS native or WSL2)
  - Windows (10/11)
  - macOS may work (watchdog supports it) but is not tested
* **Permissions**: Standard user permissions for basic monitoring; `sudo` optional on Linux, to set up `auditd` and read its log.

### Installation

1. **Clone the Repository**:
   ```bash
   git clone https://github.com/aadya-agarwal/FileGuardian.git
   cd FileGuardian
   ```

2. **Create and Activate a Virtual Environment** (Optional but recommended):
   ```bash
   # Linux / macOS / WSL
   python3 -m venv venv
   source venv/bin/activate

   # Windows (PowerShell)
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   ```

3. **Install Dependencies**:
   ```bash
   pip install -r requirements.txt
   ```
   *Core packages*: `flask>=3.0.0`, `watchdog>=7.1,<8`, `psutil>=5.9.0`.

4. **Verify Environment**:
   Run the pre-flight diagnostic script to confirm platform capabilities, kernel subsystems, and module readiness:
   ```bash
   python scripts/check_environment.py
   ```

5. **Automated Setup (Linux / WSL)**:
   You can also execute the automated setup script:
   ```bash
   bash setup.sh
   ```

---

## 🖥️ Running FileGuardian

### 1. Launching the Web Dashboard
Start the main Flask application:
```bash
python app.py
```
* **Dashboard URL**: `http://127.0.0.1:5000`
* **Default Monitored Folder**: `~/FileGuardianDemo` (created automatically if missing)
* **Features Available**:
  - Live Event Feed with auto-scroll and status filtering (`/live`)
  - Incident Response & Timeline Investigation (`/incidents`)
  - Cryptographic File Integrity Baseline & Scans (`/fim`)
  - Security Alerts Triage Workflow (`/alerts`)
  - Performance Benchmarking & Latency Percentiles (`/analytics`)
  - Dynamic Policy Rule Manager & Audit Trail (`/settings`)

### 2. Launching the Terminal CLI Monitor
FileGuardian includes a rich terminal interface with real-time ANSI-colored event cards:
```bash
# Monitor the default demo directory (~/FileGuardianDemo)
python fileguardian_cli.py

# Monitor a custom directory
python fileguardian_cli.py /path/to/custom/dir

# Run in monochrome mode (no ANSI colors)
python fileguardian_cli.py --no-color
```

### 3. Generating Safe Demo Events
To test the monitoring pipeline, policy engine, and alert mechanisms safely:
```bash
python scripts/generate_demo_events.py
```
This utility safely executes a controlled sequence of real filesystem actions:
1. `CREATE` — Creates `test_document.txt`.
2. `WRITE/MODIFY` — Appends timestamped content.
3. `READ` — Reads the file (leaves no event: FileGuardian sees changes, not reads).
4. `RENAME` — Moves file to `renamed_document.txt`.
5. `PERMISSION CHANGE` — Tests `chmod 0600` and restoration to `0644`.
6. `REPEATED CHANGES` — Generates a rapid burst (12 writes) to trigger `REPEATED_ACCESS` alert.
7. `SENSITIVE EXTENSION` — Creates a `.pem` private key file to trigger sensitive extension policy.
8. `SENSITIVE FILE DELETE` — Deletes the `.pem` file, flagged by the same rule.

---

## 🌐 REST API & SSE Endpoints Reference

The backend provides a comprehensive RESTful API under the `/api` prefix:

### Live Events & Telemetry
| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/stream` | Server-Sent Events (SSE) live event push |
| `GET` | `/api/stats` | High-level KPI counters, EPS, and incident summary |
| `GET` | `/api/events` | Paginated event list (filterable by status, operation, severity, path) |
| `GET` | `/api/performance` | Current CPU/memory metrics and historical samples |
| `POST` | `/api/benchmark/run` | Execute on-demand burst benchmark (body: `{"num_events": 100}`) |

### Cryptographic FIM
| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/fim/baseline` | Retrieve current SHA-256 cryptographic baseline |
| `POST` | `/api/fim/baseline/init` | Generate or re-initialize baseline for monitored path |
| `POST` | `/api/fim/scan` | Trigger immediate baseline comparison scan |
| `GET` | `/api/fim/scans` | Retrieve historical scan results and drift anomalies |

### Incident Management & Triage
| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/incidents` | List correlated security incidents (filter by status, severity) |
| `GET` | `/api/incidents/<id>` | Full chronological incident timeline (events + metadata) |
| `PUT` | `/api/incidents/<id>/status` | Update incident status (`OPEN`, `INVESTIGATING`, `RESOLVED`, `FALSE_POSITIVE`) |
| `POST` | `/api/alerts/<id>/ack` | Triage alert (body: `{"status": "ACKNOWLEDGED", "notes": "..."}`; the operator is the signed-in account) |

### Policy Configuration & Audit
| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/rules` | List all security rules and enabled states |
| `PUT` | `/api/rules/<rule_id>` | Toggle rule enabled/disabled and update burst threshold |
| `GET` | `/api/policy/config` | Retrieve active policy config key-values |
| `POST` | `/api/policy/config` | Update policy parameters dynamically |
| `GET` | `/api/notifications` | Email and scan schedule status (administrators) |
| `POST` | `/api/notifications/test` | Send a test email |
| `GET` | `/api/policy/audit` | Retrieve administrative policy modification audit trail |

### Tamper-Evident History
| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/log-integrity` | Result of the latest check |
| `POST` | `/api/log-integrity/verify` | Check now (optional body: `{"key": "FGV1-..."}`) |
| `POST` | `/api/log-integrity/key` | Create a verification key; the answer is the only time it is shown |
| `POST` | `/api/log-integrity/review` | Mark the shown problems as reviewed, with a note that becomes part of the history |

### Folder Lock
| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/locks` | Folders with a lock rule and their state |
| `POST` | `/api/locks` | Add a folder (body: `{"folder": "finance", "mode": "dry_run", "threshold": 50, "auto_unlock_minutes": 0}`) |
| `PUT` | `/api/locks/<id>` | Change mode, limit or automatic unlock (refused while locked) |
| `DELETE` | `/api/locks/<id>` | Remove the rule (refused while locked) |
| `POST` | `/api/locks/<id>/lock` | Lock now |
| `POST` | `/api/locks/<id>/unlock` | Unlock (body: `{"password": "..."}`, the administrator's own) |

### Forensic Evidence Exports (CWE-1236 Sanitized)
| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/export/events.csv` | Export events in RFC 4180 CSV format |
| `GET` | `/api/export/events.json` | Export events in structured JSON format |
| `GET` | `/api/export/alerts.csv` | Export alerts in CSV format |
| `GET` | `/api/export/alerts.json` | Export alerts in JSON format |
| `GET` | `/api/export/incidents.csv` | Export incidents in CSV format |
| `GET` | `/api/export/incidents.json`| Export incidents in JSON format |
| `GET` | `/api/export/fim.csv` | Export FIM baseline in CSV format |
| `GET` | `/api/export/fim.json` | Export FIM baseline in JSON format |

---

## 🧪 Testing & Verification Suite

All tests run against a **temporary data directory** (see `conftest.py` and the
`FILEGUARDIAN_*` environment variables), so they never touch your real database in `./data`.

```bash
pip install -e ".[dev]"

# Unit, API and security tests (pytest)
pytest

# Lint
ruff check .

# Script-style suites
python tests/test_v2_regression.py   # 17-point requirement regression
python tests/stress_test_db.py       # 500 concurrent inserts, expects 0 lock errors
python tests/test_live_e2e.py        # real disk tampering against FILEGUARDIAN_WATCH_DIR
```

CI (`.github/workflows/ci.yml`) runs lint, pytest, the regression suite and the database stress test on Ubuntu and Windows with Python 3.11, 3.12 and 3.14,
then builds the Docker image and smoke-tests it.

| Test Module | Scope |
|---|---|
| `test_suite.py` | Baseline monitoring, file lifecycles, burst threshold, rule disabling |
| `test_v2_features.py` | FIM SHA-256 chunking, drift detection, incident clustering, CSV sanitization |
| `test_web_endpoints.py` | Dashboard routes, API endpoints, SSE generator, CSV/JSON exports |
| `test_phase0_fixes.py` | Regression tests for the hardening fixes: CSRF, Host checks, path restrictions, input validation, watch-dir switching, permission rule on Windows, bounded memory, incident grouping |
| `test_functional_fixes.py`, `test_rename_away.py`, `test_own_files.py` | Protected files: changed, renamed or moved away, databases and logs; path restrictions; rule thresholds |
| `test_auth.py`, `test_xss.py` | Sign-in, roles, sessions, rate limits, and unescaped output in the dashboard |
| `test_watch_readiness.py`, `test_attrib_events.py`, `test_live_feed.py` | No missed first changes, prompt events, permission changes, live event stream |
| `test_attribution.py` | Who made a change: the kernel's answer (CI runs these as root), writers vs readers, grouping |
| `test_encryption.py` | Files that look encrypted, and no false alarm on ordinary ones |
| `test_notify_and_schedule.py`, `test_small_fixes.py` | Emails sent to a local test server, scheduled scans, settings, readable buttons |
| `test_folder_lock.py` | Folder lock on real folders: every kind of change blocked, exact restore, crash and restart, password, refused folders |
| `test_log_integrity.py` | Tamper-evident history, attacked directly in the database file: edits, deletions, recalculated hashes, stolen or rewound keys |
| `test_demo_mode.py`, `test_cli.py` | Read-only demo and sandbox attacks, terminal monitor |
| `test_v2_regression.py` | Full specification end-to-end verification (script) |
| `stress_test_db.py` | SQLite WAL concurrency under 500 burst transactions (script) |
| `test_live_e2e.py` | Real disk tampering, sensitive deletion, incident aggregation (script) |

---

## 🐳 Docker

```bash
docker build -t fileguardian .
docker run -p 127.0.0.1:5000:5000 -v /path/to/protect:/watch fileguardian
```

Configuration is via environment variables: `FILEGUARDIAN_DATA_DIR`, `FILEGUARDIAN_LOG_DIR`,
`FILEGUARDIAN_WATCH_DIR`, `FILEGUARDIAN_HOST`, `FILEGUARDIAN_PORT`, `FILEGUARDIAN_ALLOWED_HOSTS`,
`FILEGUARDIAN_SECRET_KEY`, and the `FILEGUARDIAN_SMTP_*` and `FILEGUARDIAN_ALERT_EMAIL_*` ones above. With `pip install ".[prod]"` the app is
served by waitress instead of the Flask development server.

---

## 🔒 Security & Concurrency Considerations

1. **No fabricated attribution**: When an ephemeral command (e.g., `touch`, `rm`) exits before the process table is sampled, FileGuardian records `UNVERIFIED` rather than guessing a PID.
2. **CSRF protection**: Every state-changing API request (POST/PUT/DELETE) must carry an `X-CSRF-Token` header. The dashboard adds it automatically; a third-party web page cannot, so it cannot silently stop monitoring or disable rules.
3. **DNS-rebinding and cross-origin protection**: Requests whose `Host` is not a loopback name (or listed in `FILEGUARDIAN_ALLOWED_HOSTS`) are rejected, as are state-changing requests with a foreign `Origin`.
4. **Path restriction**: File and directory inspection endpoints only accept paths inside monitored directories.
5. **Authentication and roles**: scrypt-hashed passwords, rate-limited sign-in (per client and per account), uniform errors for unknown users, HttpOnly/SameSite session cookies that are replaced at sign-in, sessions ended on password or role change, default-deny role checks enforced centrally on every request, and audit entries that record the signed-in account rather than a name from the request.
6. **Per-install secret**: The secret key is generated randomly on first start and stored in `data/.secret_key` (never committed).
7. **CSV Formula Injection (CWE-1236)**: Exported CSV fields starting with `=`, `+`, `-`, `@`, `\t` or `\r` are prefixed with `'`.
8. **No missed first changes**: starting monitoring (or switching folders) only reports success once the OS watch is confirmed live. FileGuardian briefly writes a hidden `.fileguardian-probe-*` file into the folder, waits until it sees it, then deletes it; probes are never recorded. On a read-only folder it falls back to a short wait.
9. **Non-blocking pipeline**: The watchdog thread only enqueues events. Attribution, hashing, policy evaluation and DB writes run on worker threads; if the bounded queue overflows, dropped events are counted and reported in `/api/performance` rather than lost silently.
10. **Database Concurrency**: SQLite WAL mode, `busy_timeout`, and a re-entrant write lock prevent `database is locked` errors under bursts.
11. **Memory**: SHA-256 hashing streams 64 KB blocks; the repeated-access tracker prunes old entries so memory is bounded by recently active files.

### Known limitations

* **Reads are not detected.** FileGuardian sees files being created, changed, renamed, deleted or having their permissions changed. Someone only opening or copying a file leaves no event.
* **The user is often unknown.** The user comes from the process that made the change, so when the process cannot be identified the event says `unknown` instead of guessing.
* **Windows process attribution** only works while a program still has the file open, so quick saves and deletions stay `UNVERIFIED`, and processes of other users or with administrator rights cannot be inspected. Complete attribution needs ETW, which needs an administrator (planned).
* **Linux attribution** without root is best-effort in the same way. As root it is reported by the kernel; only the user and command line of a program that exits within a millisecond can be missing.
* **Encryption detection** looks at content, so it reports a file after it was encrypted. It limits damage and is no replacement for backups. File types it does not know are not judged.
* Tampering with the recorded history is detected, not prevented, and only a verification key kept elsewhere detects somebody who recalculates the log (see [Tamper-Evident History](#10--tamper-evident-history)).

---

## 📄 License & Academic Attribution

This project was developed for an **Operating Systems & Systems Security Project**.

All rights reserved © 2024–2026. Built with Python, Flask, Watchdog, SQLite, and modern web standards.
