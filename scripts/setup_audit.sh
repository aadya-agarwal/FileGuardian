#!/usr/bin/env bash
# FileGuardian – Auditd Setup & Rule Manager Script
# Safe Linux audit rule management script for process & user attribution.

set -e

RULE_TAG="FileGuardian"
DEMO_DIR="${HOME}/FileGuardianDemo"

usage() {
    echo "Usage: sudo $0 {install|configure|remove|status}"
    echo "  install   : Detect and install auditd if missing"
    echo "  configure : Add FileGuardian audit rules for directory ($DEMO_DIR)"
    echo "  remove    : Remove FileGuardian audit rules"
    echo "  status    : Verify whether auditd and FileGuardian rules are active"
    exit 1
}

check_root() {
    if [ "$EUID" -ne 0 ]; then
        echo "[!] Error: This script must be run as root or with sudo."
        echo "    Run: sudo $0 $1"
        exit 1
    fi
}

install_auditd() {
    echo "[*] Checking auditd installation..."
    if command -v auditctl >/dev/null 2>&1; then
        echo "[+] auditd is already installed."
    else
        echo "[*] Installing auditd..."
        if command -v apt-get >/dev/null 2>&1; then
            apt-get update && apt-get install -y auditd
        elif command -v yum >/dev/null 2>&1; then
            yum install -y audit
        elif command -v dnf >/dev/null 2>&1; then
            dnf install -y audit
        else
            echo "[!] Package manager not recognized. Please install auditd manually."
            exit 1
        fi
    fi

    echo "[*] Ensuring auditd service is enabled and active..."
    systemctl enable auditd 2>/dev/null || true
    systemctl start auditd 2>/dev/null || service auditd start || true
}

configure_rules() {
    mkdir -p "$DEMO_DIR"
    echo "[*] Configuring FileGuardian audit rules for: $DEMO_DIR"

    # Add watch rule for read, write, execute, attribute change with key FileGuardian
    auditctl -w "$DEMO_DIR" -p rwxa -k "$RULE_TAG"

    echo "[+] Audit rule added successfully:"
    auditctl -l | grep "$RULE_TAG" || true
}

remove_rules() {
    echo "[*] Removing FileGuardian audit rules..."
    auditctl -W "$DEMO_DIR" -p rwxa -k "$RULE_TAG" 2>/dev/null || true
    echo "[+] Rules removed."
}

status_rules() {
    echo "=== Auditd Status ==="
    if command -v auditctl >/dev/null 2>&1; then
        echo "[+] auditctl binary present"
        if systemctl is-active auditd >/dev/null 2>&1 || service auditd status >/dev/null 2>&1; then
            echo "[+] auditd service is RUNNING"
        else
            echo "[-] auditd service is NOT running"
        fi
        echo "=== Active FileGuardian Rules ==="
        auditctl -l | grep "$RULE_TAG" || echo "[-] No FileGuardian audit rules currently active."
    else
        echo "[-] auditd is NOT installed on this system."
    fi
}

case "$1" in
    install)
        check_root "$1"
        install_auditd
        ;;
    configure)
        check_root "$1"
        install_auditd
        configure_rules
        ;;
    remove)
        check_root "$1"
        remove_rules
        ;;
    status)
        status_rules
        ;;
    *)
        usage
        ;;
esac
