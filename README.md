# 🛡️ FileGuardian 2.0 — File Access & Integrity Monitoring System

[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20WSL2%20%7C%20Windows%20%7C%20macOS-blue.svg)](https://github.com)
[![Python Version](https://img.shields.io/badge/Python-3.8%2B-brightgreen.svg)](https://python.org)
[![Database](https://img.shields.io/badge/Database-SQLite3%20WAL%20Mode-orange.svg)](https://sqlite.org)
[![Framework](https://img.shields.io/badge/Web%20Framework-Flask%203.0%2B-lightgrey.svg)](https://flask.palletsprojects.com)
[![Engine](https://img.shields.io/badge/Event%20Engine-Watchdog%20%2B%20inotify-purple.svg)](https://github.com/gorakhargosh/watchdog)
[![Integrity](https://img.shields.io/badge/Cryptographic%20FIM-SHA--256%20Streaming-red.svg)](https://en.wikipedia.org/wiki/File_integrity_monitoring)

---

## 📌 Overview

**FileGuardian 2.0** is a real-time operating system file security, process attribution, and cryptographic file integrity monitoring (FIM) platform. Designed and engineered as an advanced Systems & OS Security project, FileGuardian bridges low-level kernel filesystem notifications with high-level security intelligence, automated incident correlation, and forensic auditing.

Unlike naive file watchers, FileGuardian operates on **real OS events** without fabricating or synthesizing data:
- Captures granular filesystem lifecycle events (**CREATE**, **MODIFY**, **DELETE**, **RENAME**, **PERMISSION/CHMOD**).
- Resolves operating system process lineage (**PID**, executable path, parent process ID, parent name, user identity, octal permissions).
- Tracks cryptographic hashes (**SHA-256**) in 64 KB streams to detect unauthorized tampering and permission drift.
- Clusters security alerts into cohesive **Security Incident Timelines** across a configurable correlation window (default 5 minutes, `INCIDENT_CORRELATION_WINDOW`).
- Provides dual operational modes: a **Modern Dark Glassmorphic Web Dashboard** (with Server-Sent Events & browser-native Web Notifications) and a standalone **Terminal CLI Utility** (`fileguardian_cli.py`).

---

## 🏗️ System Architecture

```
+-----------------------------------------------------------------------------------+
|                                 USER INTERFACES                                   |
|  - Web Dashboard (Flask + SSE + Vanilla CSS / Modern Typography) [Port 5000]      |
|  - CLI Management & Investigation Utility (fileguardian_cli.py)                   |
+-----------------------------------------------------------------------------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+
|                              CORE ENGINE & LOGIC                                  |
|  +--------------------+  +--------------------+  +-----------------------------+  |
|  | Watchdog (inotify) |  |   FIM Engine       |  | Process Attribution         |  |
|  | - Event capture    |  | - SHA-256 chunked  |  | - /proc/<pid>/fd traversal  |  |
|  | - File lifecycles  |  | - Baseline manager |  | - Parent lineage (ppid/exe) |  |
|  +--------------------+  +--------------------+  +-----------------------------+  |
|            |                       |                            |                 |
|            +-----------------------+----------------------------+                 |
|                                    v                                              |
|  +-----------------------------------------------------------------------------+  |
|  | Policy Engine (core/policy_engine.py)                                       |  |
|  | - Evaluates REPEATED_ACCESS, SENSITIVE_EXT, PROTECTED_DELETE, FIM_MISMATCH   |  |
|  | - Dynamic config & in-memory rule state synchronized with DB                |  |
|  +-----------------------------------------------------------------------------+  |
|                                    v                                              |
|  +-----------------------------------------------------------------------------+  |
|  | Incident Manager & Correlator (core/incident_manager.py)                    |  |
|  | - Correlation window (300s, configurable) | Target & Process clustering     |  |
|  | - Explicitly separates observed facts from correlation hypotheses          |  |
|  +-----------------------------------------------------------------------------+  |
|                                    v                                              |
|  +--------------------+  +--------------------+  +-----------------------------+  |
|  | Exporter (CSV/JSON)|  | Benchmark Module   |  | Alert Triage Manager        |  |
|  | - Formula sanitizer|  | - Latency p50..p99 |  | - Ack/Investigate/Resolve   |  |
|  +--------------------+  +--------------------+  +-----------------------------+  |
+-----------------------------------------------------------------------------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+
|                        DATABASE LAYER (database/db.py)                            |
|  - SQLite 3 (WAL Mode, timeout=60s, autocommit isolation, re-entrant mutex)       |
|  - Non-destructive forward migrations (ALTER TABLE preserving history)            |
|  - Tables: events, fim_baseline, fim_scans, incidents, incident_events,          |
|            policy_config, policy_audit_trail, alert_acknowledgements, perf_samples |
+-----------------------------------------------------------------------------------+
```

---

## ✨ Core Features & Technical Highlights

### 1. 🔍 Real-Time Filesystem Monitoring
* **Kernel Event Ingestion**: Direct integration with platform-native event subsystems via `watchdog` (`inotify` on Linux, `ReadDirectoryChangesW` on Windows, `kqueue` on macOS).
* **Full Event Lifecycles**: Captures `CREATE`, `MODIFY`, `DELETE`, `RENAME`, and attribute/permission updates with microsecond-precision timestamps.
* **Smart Deduplication**: Sub-second deduplication buffer (0.5s window) filters OS noise and duplicate descriptor flushes.

### 2. 🔐 Cryptographic File Integrity Monitoring (FIM)
* **Chunked Streaming SHA-256**: Hashes files in 64 KB streaming blocks (`hashlib.sha256()`) without loading entire large binaries into memory.
* **Baseline Manager**: Establishes cryptographic ground-truth for monitored folders including file size, octal permissions, ownership (`owner:grp`), and cryptographic digest.
* **Drift & Tamper Detection**:
  - `FIM_HASH_MISMATCH` (**CRITICAL**): Content alteration post-baseline.
  - `FIM_FILE_DELETED` (**HIGH**): Monitored file removed from disk.
  - `FIM_METADATA_DRIFT` (**MEDIUM**): Permission octal modified (e.g., world-writable `0777`), ownership change, or unexpected size delta.
* **On-Demand & Automated Auditing**: Trigger instant FIM scans from the UI or API and review differential reports.

### 3. 🎯 Multi-Tier Process Attribution & Lineage
* **Attribution Pipeline**:
  - **Tier 1 (Auditd Netlink)**: Matches kernel `auditd` syscall records when active.
  - **Tier 2 (/proc File Descriptor Traversal)**: Inspects `/proc/<pid>/fd` descriptor symlinks at the event timestamp.
  - **Tier 3 (Active Process Inspection)**: Scans active process working directories and commands.
* **Process Lineage**: Resolves full executable path (`exe`), parent process ID (`ppid`), parent executable name (`parent_name`), command-line arguments (`cmdline`), UID, and username.
* **Strict Confidence Scoring**: Explicitly rates attribution certainty:
  - `VERIFIED`: Exact kernel syscall match.
  - `MEDIUM`: Active `/proc` descriptor match at event timestamp.
  - `LOW`: Process executing inside the target tree.
  - `UNVERIFIED`: Ephemeral command terminated before kernel polling window.
* **Zero Fabrication Principle**: FileGuardian never fabricates synthetic PIDs or processes for short-lived shell utilities (e.g., `touch`, `rm`).

### 4. ⚡ Heuristic Policy Engine & Security Rules
* Evaluates events against active security policies in real time:
  - `REPEATED_ACCESS`: Flags burst access exceeding thresholds (e.g., >10 ops/min on a single path).
  - `SENSITIVE_EXT`: Flags creation/modification of sensitive files (`.pem`, `.key`, `.passwd`, `.shadow`).
  - `PROTECTED_FILE`: Enforces access control lists on critical files.
  - `PROTECTED_DELETE`: Generates high-severity alerts on protected file removal.
  - `UNAUTHORIZED_USER`: Alerts on unapproved UID/username access.
  - `UNAPPROVED_PROCESS`: Detects unknown processes modifying sensitive directory structures.
* **Dynamic Persistence**: Toggle rules on/off or change thresholds live from the Web UI or REST API without restarting the server.
* **Administrative Audit Trail**: Every policy change is recorded with administrator identity, timestamp, rule ID, and before/after diff in `policy_audit_trail`.

### 5. ⏳ Security Incident Timeline & Temporal Correlation
* **Automatic Correlation**: Clusters related suspicious events within a configurable window (default 300 s) into structured incident tickets (`INC-YYYYMMDD-HHMMSS-mmm-xxxxxxxx`), grouped by the same target file or the same attributed process.
* **Grouping Dimensions**: Groups by target file path, target directory hierarchy, or responsible process identity.
* **Fact vs. Hypothesis Separation**: Strictly separates concrete filesystem facts (timestamp, path, user, operation) from heuristic correlation hypotheses in the incident timeline.
* **Incident Lifecycle**: Manage incident status (`OPEN`, `INVESTIGATING`, `RESOLVED`, `FALSE_POSITIVE`).

### 6. 🚨 Alert Triage & Response Workflow
* **Triage Lifecycle**: Track alerts through `NEW` ➔ `ACKNOWLEDGED` ➔ `INVESTIGATING` ➔ `RESOLVED` / `FALSE_POSITIVE`.
* **Accountability & Notes**: Operators can assign responses, submit investigation notes, and timestamp resolutions.
* **Live SSE Broadcast & Notifications**: Dispatches real-time Server-Sent Events to the browser at `/api/stream`, triggering native browser audio/visual notifications.

### 7. 🛡️ High-Concurrency SQLite WAL Engine
* **SQLite 3 with WAL Mode**: Configured with `PRAGMA journal_mode = WAL;`, `PRAGMA busy_timeout = 60000;`, and `PRAGMA synchronous = NORMAL;`.
* **Re-Entrant Mutex (`_write_lock`)**: Serializes write operations in-memory across threads with exponential backoff retries.
* **Concurrent Reads**: Unblocked, concurrent reads directly from SQLite WAL without read-lock contention.
* **Non-Destructive Migrations**: Automated forward schema migrations safely preserve all historical event data.

### 8. 📊 In-Engine Benchmarking & Telemetry
* **Latency Percentile Telemetry**: Calculates exact latency distributions (**p50**, **p90**, **p95**, **p99**, min, max, mean).
* **Throughput Profiling**: Measures events processed per second (EPS) and database insertion latency.
* **Resource Monitoring**: Live background sampler measures CPU utilization and RSS memory footprint via `psutil`.
* **Zero Event Loss Guarantee**: Asserts zero dropped events under high burst loads.

### 9. 📤 Forensic Evidence & Sanitized Export
* **CWE-1236 Hardened**: Implements CSV Formula Injection protection. Fields beginning with dangerous characters (`=`, `+`, `-`, `@`, `\t`, `\r`) are automatically neutralized with a leading single quote (`'`).
* **Multi-Format Reports**: Export events, alerts, incident records, and FIM baselines in RFC 4180 CSV or structured JSON.

---

## 📁 Repository Structure

```
Os Project/
├── app.py                      # Flask web application entry point & performance sampler
├── config.py                   # Central configuration & cross-platform path defaults
├── fileguardian_cli.py         # Standalone ANSI color terminal monitoring CLI
├── requirements.txt            # Python dependencies (flask, watchdog, psutil)
├── setup.sh                    # Automated environment setup script
├── analysis_results.md         # Comprehensive engineering report & verification guide
├── FileGuardian_Review1.pptx   # Project presentation & architecture slides
│
├── core/                       # Core system logic & monitoring modules
│   ├── monitor.py              # Central filesystem observer & event pipeline
│   ├── fim.py                  # Cryptographic FIM (SHA-256 chunking, baseline, drift)
│   ├── process_attribution.py  # Multi-tier process attribution & lineage resolver
│   ├── policy_engine.py        # Dynamic rule evaluation & configuration engine
│   ├── incident_manager.py     # Temporal event correlation & incident assembler
│   ├── permission_analyzer.py  # POSIX & Windows permission & metadata analyzer
│   ├── benchmarking.py         # Performance benchmark executor (latency percentiles)
│   ├── exporter.py             # CWE-1236 hardened forensic CSV/JSON exporter
│   ├── event_correlator.py     # Low-level event window correlator
│   └── audit_monitor.py        # Linux auditd netlink log parser with graceful fallback
│
├── database/                   # High-concurrency persistence layer
│   ├── __init__.py             # Database package exports
│   └── db.py                   # SQLite WAL connection manager, write mutex & schema
│
├── routes/                     # Flask Web HTTP & API routing
│   ├── __init__.py             # Routes package exports
│   ├── api.py                  # REST API endpoints, SSE stream, exports, rules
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
│   └── setup_audit.sh          # Linux auditd rule configuration script
│
├── tests/                      # Comprehensive verification & regression test suite
│   ├── test_suite.py           # 13 core requirement unit & integration tests
│   ├── test_v2_features.py     # 9 unit tests for FIM, attribution, incidents, exporter
│   ├── test_v2_regression.py   # 17 end-to-end specification verification tests
│   ├── test_web_endpoints.py   # 26 web route & REST endpoint HTTP tests
│   ├── stress_test_db.py       # High-concurrency SQLite burst stress tester
│   └── test_live_e2e.py        # Live filesystem tampering & incident verification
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
| `events` | Real OS file access events | `id`, `timestamp`, `file_path`, `operation`, `pid`, `process_name`, `cmdline`, `username`, `uid`, `permissions`, `perm_octal`, `status`, `severity`, `rule_id`, `exe`, `ppid`, `parent_name`, `attribution_confidence`, `sha256` |
| `fim_baseline` | Cryptographic ground-truth records | `id`, `file_path`, `sha256`, `file_size`, `perm_octal`, `owner`, `grp`, `is_directory`, `updated_at` |
| `fim_scans` | Historical FIM scan execution logs | `id`, `timestamp`, `total_files`, `mismatches`, `missing_files`, `metadata_drifts`, `status`, `summary` |
| `incidents` | Correlated security incident groups | `id`, `incident_id`, `title`, `severity`, `status`, `created_at`, `updated_at`, `primary_entity`, `event_count`, `summary` |
| `incident_events` | Many-to-many join between incidents & events | `incident_id`, `event_id`, `added_at` |
| `policy_rules` | Security policy definitions and thresholds | `id`, `rule_id`, `description`, `enabled`, `threshold`, `created_at` |
| `policy_config` | Dynamic key-value system settings | `key`, `value`, `description`, `updated_at`, `updated_by` |
| `policy_audit_trail` | Immutable admin policy audit log | `id`, `action`, `rule_id`, `old_value`, `new_value`, `user`, `timestamp` |
| `alert_acknowledgements` | Alert triage and operator resolution notes | `id`, `event_id`, `status`, `ack_by`, `ack_at`, `notes` |
| `perf_samples` | System telemetry & resource metrics | `id`, `timestamp`, `cpu_pct`, `mem_mb`, `events_sec`, `db_insert_ms` |
| `monitored_paths` | Active directory watch roots | `id`, `path`, `active`, `added_at` |

---

## 🚀 Getting Started

### Prerequisites
* **Python**: 3.8 or higher (Python 3.10+ recommended)
* **Operating System**: 
  - Linux (Ubuntu 20.04/22.04/24.04 LTS native or WSL2)
  - Windows (10/11)
  - macOS (12+)
* **Permissions**: Standard user permissions for basic monitoring; `sudo` optional on Linux for `auditd` netlink integration.

### Installation

1. **Clone or Navigate to the Repository**:
   ```bash
   cd "Os Project"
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
   *Core packages*: `flask>=3.0.0`, `watchdog>=4.0.0`, `psutil>=5.9.0`.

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
3. `READ` — Reads the file.
4. `RENAME` — Moves file to `renamed_document.txt`.
5. `PERMISSION CHANGE` — Tests `chmod 0600` and restoration to `0644`.
6. `REPEATED ACCESS` — Generates a rapid burst (>10 ops) to trigger `REPEATED_ACCESS` alert.
7. `SENSITIVE EXTENSION` — Creates a `.pem` private key file to trigger sensitive extension policy.
8. `PROTECTED FILE DELETE` — Deletes the sensitive file to trigger `PROTECTED_DELETE` incident.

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
| `POST` | `/api/fim/initialize` | Generate or re-initialize baseline for monitored path |
| `POST` | `/api/fim/scan` | Trigger immediate baseline comparison scan |
| `GET` | `/api/fim/scans` | Retrieve historical scan results and drift anomalies |

### Incident Management & Triage
| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/incidents` | List correlated security incidents (filter by status, severity) |
| `GET` | `/api/incidents/<id>` | Full chronological incident timeline (events + metadata) |
| `PUT` | `/api/incidents/<id>/status` | Update incident status (`OPEN`, `INVESTIGATING`, `RESOLVED`, `FALSE_POSITIVE`) |
| `POST` | `/api/alerts/<id>/ack` | Triage alert (body: `{"status": "ACKNOWLEDGED", "operator": "admin", "notes": "..."}`) |

### Policy Configuration & Audit
| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/rules` | List all security rules and enabled states |
| `PUT` | `/api/rules/<rule_id>` | Toggle rule enabled/disabled and update burst threshold |
| `GET` | `/api/policy/config` | Retrieve active policy config key-values |
| `POST` | `/api/policy/config` | Update policy parameters dynamically |
| `GET` | `/api/policy/audit` | Retrieve administrative policy modification audit trail |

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

CI (`.github/workflows/ci.yml`) runs all of the above on Ubuntu and Windows with Python 3.10 and 3.12,
then builds the Docker image and smoke-tests it.

| Test Module | Scope |
|---|---|
| `test_suite.py` | Baseline monitoring, file lifecycles, burst threshold, rule disabling |
| `test_v2_features.py` | FIM SHA-256 chunking, drift detection, incident clustering, CSV sanitization |
| `test_web_endpoints.py` | Dashboard routes, API endpoints, SSE generator, CSV/JSON exports |
| `test_phase0_fixes.py` | Regression tests for the hardening fixes: CSRF, Host checks, path restrictions, input validation, watch-dir switching, permission rule on Windows, bounded memory, incident grouping |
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
`FILEGUARDIAN_SECRET_KEY`, `FILEGUARDIAN_WINDOWS_HANDLE_SCAN`. With `pip install ".[prod]"` the app is
served by waitress instead of the Flask development server.

---

## 🔒 Security & Concurrency Considerations

1. **No fabricated attribution**: When an ephemeral command (e.g., `touch`, `rm`) exits before the process table is sampled, FileGuardian records `UNVERIFIED` rather than guessing a PID.
2. **CSRF protection**: Every state-changing API request (POST/PUT/DELETE) must carry an `X-CSRF-Token` header. The dashboard adds it automatically; a third-party web page cannot, so it cannot silently stop monitoring or disable rules.
3. **DNS-rebinding and cross-origin protection**: Requests whose `Host` is not a loopback name (or listed in `FILEGUARDIAN_ALLOWED_HOSTS`) are rejected, as are state-changing requests with a foreign `Origin`.
4. **Path restriction**: File and directory inspection endpoints only accept paths inside monitored directories.
5. **Per-install secret**: The secret key is generated randomly on first start and stored in `data/.secret_key` (never committed).
6. **CSV Formula Injection (CWE-1236)**: Exported CSV fields starting with `=`, `+`, `-`, `@`, `	`, `` are prefixed with `'`.
7. **Non-blocking pipeline**: The watchdog thread only enqueues events. Attribution, hashing, policy evaluation and DB writes run on worker threads; if the bounded queue overflows, dropped events are counted and reported in `/api/performance` rather than lost silently.
8. **Database Concurrency**: SQLite WAL mode, `busy_timeout`, and a re-entrant write lock prevent `database is locked` errors under bursts.
9. **Memory**: SHA-256 hashing streams 64 KB blocks; the repeated-access tracker prunes old entries so memory is bounded by recently active files.

### Known limitations

* **Windows process attribution** is disabled by default: scanning every process's open handles with psutil takes tens of seconds per event (measured ~48 s), so Windows events are reported as `UNVERIFIED`. Accurate attribution needs ETW (planned).
* **Linux attribution** without auditd is best-effort (`/proc/*/fd` scan after the event), so short-lived processes are often missed. eBPF/fanotify-based attribution is planned.
* The audit trail and FIM baseline live in the same SQLite database as events; they are not yet tamper-evident.

---

## 📄 License & Academic Attribution

This project was developed for an **Operating Systems & Systems Security Project**. 

All rights reserved © 2024–2026. Built with Python, Flask, Watchdog, SQLite, and modern web standards.
