"""
Swavtek security module — v0.8
Shared by both demo and real versions so behavior is identical.

The six upgrades implemented here:
1. Strict WinRM defaults (cert validation) — applied in it_agent.py
2. Localhost-only bind enforcement
3. Session timeout (30 min idle)
4. Confirmation phrase for dangerous tools (type hostname)
5. Optional hostname allowlist (allowed_hosts.txt)
6. Read-only mode flag

Note: this file is imported by both web_app.py (real) and web_app_demo.py.
"""

import os
import socket
import sys
import time
from pathlib import Path

# ---------- Config constants ----------
SESSION_TIMEOUT_SECONDS = 30 * 60      # 30 min idle = session expires
APPROVAL_TIMEOUT_SECONDS = 5 * 60      # 5 min to approve before auto-deny
ALLOWLIST_FILE = Path("allowed_hosts.txt")

# Tools that require typed-hostname confirmation in addition to clicking Approve.
# These are the highest-impact write actions. Update both demo and real to match.
DANGEROUS_TOOLS = {
    "restart_service",
    "install_software",
}

# ---------- Localhost-only enforcement ----------
def enforce_localhost(host: str) -> str:
    """Refuse to bind to anything except 127.0.0.1 / localhost.
    Prevents accidental network exposure of the agent's web UI."""
    accepted = {"127.0.0.1", "localhost", "::1"}
    if host not in accepted:
        print("=" * 60, file=sys.stderr)
        print(f"REFUSING TO BIND to {host}", file=sys.stderr)
        print(f"Swavtek can only listen on localhost (127.0.0.1).", file=sys.stderr)
        print("Exposing it to a network would let other devices control", file=sys.stderr)
        print("admin actions on machines you reach with this tool.", file=sys.stderr)
        print("=" * 60, file=sys.stderr)
        sys.exit(1)
    return "127.0.0.1"

# ---------- Hostname allowlist ----------
def load_allowlist():
    """Load allowed_hosts.txt if present. Returns set of lowercased hosts,
    or None if no file exists (meaning: allow anything, no restriction)."""
    if not ALLOWLIST_FILE.exists():
        return None
    hosts = set()
    for line in ALLOWLIST_FILE.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            hosts.add(line.lower())
    if not hosts:
        return None
    return hosts

def host_is_allowed(host: str, allowlist) -> bool:
    """Check if a host is allowed. localhost is always allowed regardless of list."""
    if not host:
        return False
    if host.lower() in ("local", "localhost", "127.0.0.1", "::1"):
        return True
    if allowlist is None:
        return True  # No allowlist defined → permissive
    return host.lower() in allowlist

# ---------- Session timeout ----------
def is_expired(last_activity_ts: float) -> bool:
    return (time.time() - last_activity_ts) > SESSION_TIMEOUT_SECONDS

# ---------- Confirmation phrase check ----------
def confirmation_matches(typed: str, expected_hostname: str) -> bool:
    """Compare what the user typed to the expected hostname (case-insensitive)."""
    if not typed or not expected_hostname:
        return False
    return typed.strip().lower() == expected_hostname.strip().lower()
