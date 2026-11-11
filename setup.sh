#!/usr/bin/env bash
# FileGuardian Automated Setup Script

set -e

echo "============================================================"
echo "  FileGuardian – Automated Setup & Deployment"
echo "============================================================"

# 1. Install python dependencies
echo "[*] Installing Python dependencies..."
python3 -m pip install -r requirements.txt || pip install -r requirements.txt

# 2. Run environment check
echo "[*] Running Environment Check..."
python3 scripts/check_environment.py

# 3. Create demo directory
DEMO_DIR="${HOME}/FileGuardianDemo"
echo "[*] Creating safe demo directory: ${DEMO_DIR}"
mkdir -p "${DEMO_DIR}"

# 4. Prompt / configure auditd on Linux
if [ "$(uname)" = "Linux" ]; then
    echo "[*] Linux detected. Checking auditd configuration..."
    if command -v sudo >/dev/null 2>&1; then
        echo "[*] Setting up auditd rules (requires sudo)..."
        sudo bash scripts/setup_audit.sh configure || echo "[!] Auditd setup skipped or failed. Falling back to /proc monitoring."
    fi
fi

echo "============================================================"
echo "  Setup complete! Launching FileGuardian..."
echo "  Dashboard will be available at: http://127.0.0.1:5000"
echo "============================================================"
