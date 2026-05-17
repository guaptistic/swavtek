"""
Swavtek — Web UI (DEMO MODE, v1.0)
=====================================
Demo. No API key needed. Nothing touches your PC. UI preview only.

Same architecture as the real version, so the security and reliability
behavior is identical — you can test approval flows, allowlists, read-only
mode, reconnects, and tab-close handling without spending any money.

Setup:
    pip install flask

Run:
    python web_app_demo.py
    python web_app_demo.py --read-only
"""

import argparse
import json
import os
import random
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, jsonify, render_template, request, Response, stream_with_context

import security

# ---------- CLI ----------
parser = argparse.ArgumentParser(description="Swavtek demo (security-hardened)")
parser.add_argument("--read-only", action="store_true",
                    help="Block all write tools (safe practice mode)")
ARGS = parser.parse_args()
READ_ONLY_MODE = ARGS.read_only

ALLOWLIST = security.load_allowlist()

app = Flask(__name__)

# ---------- Tunables ----------
SESSION_TTL_SECONDS = 24 * 60 * 60
EVENT_LOG_MAX = 200
APPROVAL_POLL_INTERVAL = 0.5
SSE_HEARTBEAT_INTERVAL = 20

# ---------- Sessions ----------
SESSIONS = {}
SESSIONS_LOCK = threading.Lock()


def new_session():
    return {
        "events_log": [],
        "next_event_id": 1,
        "events_cond": threading.Condition(),
        "approval_event": threading.Event(),
        "approval_decision": None,
        "pending_approval": None,
        "active_listeners": 0,
        "disconnect_event": threading.Event(),
        "target": "localhost",
        "last_activity": time.time(),
    }


def get_session(session_id, create=True):
    with SESSIONS_LOCK:
        s = SESSIONS.get(session_id)
        if s is None:
            if not create:
                return None
            s = new_session()
            SESSIONS[session_id] = s
        s["last_activity"] = time.time()
        return s


def session_exists(session_id):
    with SESSIONS_LOCK:
        return session_id in SESSIONS


def session_expired(session_id):
    with SESSIONS_LOCK:
        s = SESSIONS.get(session_id)
        if not s:
            return True
        return security.is_expired(s["last_activity"])


def emit_event(session, event):
    with session["events_cond"]:
        eid = session["next_event_id"]
        session["next_event_id"] = eid + 1
        session["events_log"].append((eid, event))
        if len(session["events_log"]) > EVENT_LOG_MAX:
            session["events_log"] = session["events_log"][-EVENT_LOG_MAX:]
        session["events_cond"].notify_all()


def cleanup_stale_sessions():
    while True:
        time.sleep(60 * 10)
        now = time.time()
        with SESSIONS_LOCK:
            stale = [sid for sid, s in SESSIONS.items()
                     if (now - s["last_activity"]) > SESSION_TTL_SECONDS]
            for sid in stale:
                SESSIONS.pop(sid, None)


threading.Thread(target=cleanup_stale_sessions, daemon=True).start()

# ---------- Fake tool results ----------
FAKE_RESULTS = {
    "get_system_info": {
        "Hostname": "DESKTOP-DEMO01", "OS": "Microsoft Windows 11 Pro", "Build": "26100",
        "Manufacturer": "Dell Inc.", "Model": "Latitude 5440",
        "TotalRAMGB": 16.0, "CPULogical": 8, "UptimeDays": 12.3,
        "LastBoot": "2026-05-04 08:14",
        "Disks": [{"DeviceID": "C:", "SizeGB": 476.4, "FreeGB": 48.7, "PercentFree": 10.2}]
    },
    "get_event_logs": [
        {"TimeCreated": "2026-05-15 14:22", "Id": 7034, "ProviderName": "Service Control Manager",
         "Message": "The Print Spooler service terminated unexpectedly."},
        {"TimeCreated": "2026-05-15 11:08", "Id": 41, "ProviderName": "Microsoft-Windows-Kernel-Power",
         "Message": "The system has rebooted without cleanly shutting down first."},
        {"TimeCreated": "2026-05-14 16:45", "Id": 1014, "ProviderName": "DNS Client Events",
         "Message": "Name resolution for the name update.microsoft.com timed out."}
    ],
    "get_disk_health": [
        {"DeviceId": 0, "FriendlyName": "WD PC SN740 SDDPNQD-512G", "MediaType": "SSD",
         "HealthStatus": "Healthy", "SizeGB": 476.4, "OperationalStatus": "OK"}
    ],
    "check_windows_updates": {"PendingCount": 7,
        "Updates": [
            {"KB": "KB5039212", "Title": "2026-05 Cumulative Update for Windows 11", "Severity": "Critical"},
            {"KB": "KB5039195", "Title": "Microsoft Defender Antivirus update", "Severity": "Important"},
            {"KB": "KB5039299", "Title": ".NET Framework 4.8 security update", "Severity": "Important"}
        ]},
    "check_bitlocker_status": [
        {"MountPoint": "C:", "VolumeStatus": "FullyEncrypted", "ProtectionStatus": "On",
         "EncryptionPercentage": 100, "HasRecoveryKey": True, "KeyProtectorTypes": "Tpm, RecoveryPassword"}
    ],
    "check_antivirus_status": {"Defender": {
        "AMRunningMode": "Normal", "AntivirusEnabled": True, "RealTimeProtectionEnabled": True,
        "AntivirusSignatureLastUpdated": "2026-05-16 03:11",
        "AntivirusSignatureVersion": "1.413.1234.0", "QuickScanAge": 1, "FullScanAge": 8}},
    "clear_print_queue": {"Success": True, "Message": "Spooler restarted and queue cleared"},
    "clear_temp_files": {"Success": True, "FreedMB": 1247.3},
    "flush_dns": {"success": True, "stdout": "Successfully flushed the DNS Resolver Cache."},
    "restart_service": {"Service": "Spooler", "StatusBefore": "Stopped", "StatusAfter": "Running", "Success": True},
}


def script_for_message(text):
    t = text.lower()
    if any(w in t for w in ["slow", "performance", "lag"]):
        return SCRIPT_SLOW_PC
    if any(w in t for w in ["printer", "print", "spooler"]):
        return SCRIPT_PRINTER
    if "bitlocker" in t or "encryption" in t:
        return SCRIPT_BITLOCKER
    if "update" in t or "patch" in t:
        return SCRIPT_UPDATES
    if "security" in t or "antivirus" in t or "defender" in t:
        return SCRIPT_SECURITY
    if "error" in t or "event" in t:
        return SCRIPT_ERRORS
    return SCRIPT_GENERIC


SCRIPT_SLOW_PC = [
    {"type": "agent_message", "text": "I'll start by checking system info and recent errors to find the bottleneck."},
    {"type": "tool_call", "tool": "get_system_info", "input": {}},
    {"type": "tool_result", "tool": "get_system_info"},
    {"type": "tool_call", "tool": "get_event_logs", "input": {"hours": 24}},
    {"type": "tool_result", "tool": "get_event_logs"},
    {"type": "tool_call", "tool": "get_disk_health", "input": {}},
    {"type": "tool_result", "tool": "get_disk_health"},
    {"type": "agent_message", "text": "Here's what I found:\n\n• Uptime is 12.3 days — you haven't rebooted in nearly two weeks.\n• C: drive is at 90% full (48.7 GB free of 476 GB).\n• Disk hardware itself is healthy (SSD, no SMART warnings).\n\nRecommended: clear temp files first (safe, frees 1-3 GB)."},
    {"type": "approval_request", "tool_name": "clear_temp_files", "tool_input": {}},
    {"type": "tool_call_after_approval", "tool": "clear_temp_files", "input": {}},
    {"type": "tool_result", "tool": "clear_temp_files"},
    {"type": "agent_message", "text": "Done — freed 1.2 GB. Recommend a reboot when convenient to clear the 12-day uptime."}
]

SCRIPT_PRINTER = [
    {"type": "agent_message", "text": "Printer issues — checking spooler service and recent print errors."},
    {"type": "tool_call", "tool": "get_event_logs", "input": {"hours": 24, "log_name": "System"}},
    {"type": "tool_result", "tool": "get_event_logs"},
    {"type": "agent_message", "text": "Found it. Print Spooler crashed yesterday at 14:22. I can clear the queue and restart it."},
    {"type": "approval_request", "tool_name": "clear_print_queue", "tool_input": {}},
    {"type": "tool_call_after_approval", "tool": "clear_print_queue", "input": {}},
    {"type": "tool_result", "tool": "clear_print_queue"},
    {"type": "agent_message", "text": "Spooler restarted, queue cleared. Try printing again."}
]

SCRIPT_BITLOCKER = [
    {"type": "agent_message", "text": "Checking encryption status on all volumes."},
    {"type": "tool_call", "tool": "check_bitlocker_status", "input": {}},
    {"type": "tool_result", "tool": "check_bitlocker_status"},
    {"type": "agent_message", "text": "BitLocker looks good — C: 100% encrypted, recovery key backed up via TPM + Recovery Password."}
]

SCRIPT_UPDATES = [
    {"type": "agent_message", "text": "Checking for pending Windows updates."},
    {"type": "tool_call", "tool": "check_windows_updates", "input": {}},
    {"type": "tool_result", "tool": "check_windows_updates"},
    {"type": "agent_message", "text": "7 updates pending. Critical one: KB5039212 (May 2026 cumulative). I can trigger restart_service for the Windows Update service to kick it off — that's a flagged dangerous action so you'll need to type the hostname to confirm."},
    {"type": "approval_request", "tool_name": "restart_service", "tool_input": {"service_name": "wuauserv"}},
    {"type": "tool_call_after_approval", "tool": "restart_service", "input": {"service_name": "wuauserv"}},
    {"type": "tool_result", "tool": "restart_service"},
    {"type": "agent_message", "text": "Windows Update service restarted. Updates will resume processing in the background."}
]

SCRIPT_SECURITY = [
    {"type": "agent_message", "text": "Quick security posture check."},
    {"type": "tool_call", "tool": "check_antivirus_status", "input": {}},
    {"type": "tool_result", "tool": "check_antivirus_status"},
    {"type": "tool_call", "tool": "check_bitlocker_status", "input": {}},
    {"type": "tool_result", "tool": "check_bitlocker_status"},
    {"type": "agent_message", "text": "Security posture is solid: Defender running with real-time protection, signatures fresh, BitLocker fully encrypted with recovery key. Suggest running a full scan since the last one was 8 days ago."}
]

SCRIPT_ERRORS = [
    {"type": "agent_message", "text": "Pulling errors from the System log for the last 24 hours."},
    {"type": "tool_call", "tool": "get_event_logs", "input": {"hours": 24, "log_name": "System", "level": "Error"}},
    {"type": "tool_result", "tool": "get_event_logs"},
    {"type": "agent_message", "text": "Three notable errors found. Print Spooler crash yesterday, unexpected shutdown, single DNS timeout. Nothing emergency-level — print spooler one is worth watching."}
]

SCRIPT_GENERIC = [
    {"type": "agent_message", "text": "Grabbing basic info."},
    {"type": "tool_call", "tool": "get_system_info", "input": {}},
    {"type": "tool_result", "tool": "get_system_info"},
    {"type": "agent_message", "text": "Dell Latitude 5440, Win 11 Pro, 16 GB RAM, 476 GB SSD at 90% full, uptime 12.3 days. Anything specific to look at?"}
]


def wait_for_approval(session):
    """Wait for an approval decision, with auto-deny on browser disconnect.
    Returns ('decided', bool), ('timeout', False), or ('disconnected', False).
    Does NOT emit any messages — caller is responsible."""
    deadline = time.time() + security.APPROVAL_TIMEOUT_SECONDS
    while time.time() < deadline:
        if session["disconnect_event"].is_set():
            time.sleep(2)
            if session["disconnect_event"].is_set() and session["active_listeners"] == 0:
                return ("disconnected", False)
        if session["approval_event"].wait(timeout=APPROVAL_POLL_INTERVAL):
            return ("decided", bool(session["approval_decision"]))
    return ("timeout", False)


def run_script(session, script):
    i = 0
    while i < len(script):
        step = script[i]
        time.sleep(random.uniform(0.6, 1.4))

        if step["type"] == "agent_message":
            emit_event(session, {"type": "agent_message", "text": step["text"]})

        elif step["type"] == "tool_call":
            emit_event(session, {
                "type": "tool_call", "tool": step["tool"],
                "target": session["target"], "input": step.get("input", {}),
            })
            time.sleep(random.uniform(0.4, 1.0))

        elif step["type"] == "tool_result":
            result = FAKE_RESULTS.get(step["tool"], {"ok": True})
            emit_event(session, {
                "type": "tool_result", "tool": step["tool"],
                "result_preview": json.dumps(result, indent=2)[:600],
            })

        elif step["type"] == "approval_request":
            if READ_ONLY_MODE:
                emit_event(session, {
                    "type": "agent_message",
                    "text": "⊘ Read-only mode is on — skipping write action. Restart without --read-only to enable fixes."
                })
                emit_event(session, {"type": "turn_complete", "target": session["target"]})
                return

            target = session["target"]
            if not security.host_is_allowed(target, ALLOWLIST):
                emit_event(session, {
                    "type": "agent_message",
                    "text": f"⊘ Target '{target}' is not in your allowed_hosts.txt allowlist. Write action blocked."
                })
                emit_event(session, {"type": "turn_complete", "target": session["target"]})
                return

            req = {
                "tool_name": step["tool_name"],
                "tool_input": step["tool_input"],
                "target": target,
                "requires_confirmation": step["tool_name"] in security.DANGEROUS_TOOLS,
            }
            session["pending_approval"] = req
            session["approval_decision"] = None
            session["approval_event"].clear()
            emit_event(session, {"type": "approval_request", "data": req})

            outcome, decision = wait_for_approval(session)
            session["pending_approval"] = None

            if outcome == "timeout":
                emit_event(session, {"type": "approval_timeout"})
                emit_event(session, {"type": "turn_complete", "target": session["target"]})
                return
            if outcome == "disconnected":
                emit_event(session, {
                    "type": "agent_message",
                    "text": "⊘ Browser tab was closed before approval. Auto-denying for safety."
                })
                emit_event(session, {"type": "turn_complete", "target": session["target"]})
                return
            if not decision:
                emit_event(session, {
                    "type": "agent_message",
                    "text": "Understood — skipping that fix. Let me know if you'd like a different approach."
                })
                emit_event(session, {"type": "turn_complete", "target": session["target"]})
                return

        elif step["type"] == "tool_call_after_approval":
            emit_event(session, {
                "type": "tool_call", "tool": step["tool"],
                "target": session["target"], "input": step.get("input", {}),
            })
            time.sleep(random.uniform(0.6, 1.2))

        i += 1

    emit_event(session, {"type": "turn_complete", "target": session["target"]})


# ---------- Routes ----------
@app.route("/")
def index():
    return render_template("index.html",
                           read_only=READ_ONLY_MODE,
                           has_allowlist=(ALLOWLIST is not None),
                           is_demo=True)


@app.route("/api/start_session", methods=["POST"])
def start_session():
    session_id = str(uuid.uuid4())
    get_session(session_id)
    return jsonify({
        "session_id": session_id, "target": "localhost",
        "read_only": READ_ONLY_MODE,
        "session_timeout_seconds": security.SESSION_TIMEOUT_SECONDS,
    })


@app.route("/api/send", methods=["POST"])
def send_message():
    body = request.get_json()
    session_id = body.get("session_id")
    message = body.get("message", "").strip()
    if not session_id or not message:
        return jsonify({"error": "session_id and message required"}), 400
    if session_expired(session_id):
        return jsonify({"error": "session_expired"}), 401

    session = get_session(session_id)
    emit_event(session, {"type": "user_message", "text": message})

    # Demo: switch-target command
    if message.lower().startswith(("switch to ", "connect to ", "target ")):
        target = message.split(maxsplit=2)[-1].strip()
        if not security.host_is_allowed(target, ALLOWLIST):
            emit_event(session, {
                "type": "agent_message",
                "text": f"⊘ '{target}' is not in your allowed_hosts.txt allowlist. Connection blocked."
            })
            emit_event(session, {"type": "turn_complete", "target": session["target"]})
            return jsonify({"status": "started"})
        session["target"] = target
        emit_event(session, {
            "type": "agent_message",
            "text": f"(Demo) Switched target to {target}. (In the real version, you'd be prompted for credentials here.)"
        })
        emit_event(session, {"type": "turn_complete", "target": target})
        return jsonify({"status": "started"})

    script = script_for_message(message)
    threading.Thread(target=run_script, args=(session, script), daemon=True).start()
    return jsonify({"status": "started"})


@app.route("/api/approve", methods=["POST"])
def approve_decision():
    body = request.get_json()
    session_id = body.get("session_id")
    decision = bool(body.get("approve"))
    typed_confirmation = body.get("confirmation", "")
    if session_expired(session_id):
        return jsonify({"error": "session_expired"}), 401

    session = get_session(session_id, create=False)
    if not session:
        return jsonify({"error": "unknown session"}), 404

    pending = session.get("pending_approval")
    if not pending:
        return jsonify({"status": "no_pending"}), 200

    if decision and pending.get("requires_confirmation"):
        expected = pending["target"]
        if not security.confirmation_matches(typed_confirmation, expected):
            return jsonify({"error": "confirmation_mismatch", "expected": expected}), 400

    session["approval_decision"] = decision
    session["approval_event"].set()
    return jsonify({"status": "ok"})


@app.route("/api/events/<session_id>")
def events_stream(session_id):
    if not session_exists(session_id):
        def gone():
            yield f"data: {json.dumps({'type': 'session_expired'})}\n\n"
        return Response(gone(), mimetype="text/event-stream")

    session = get_session(session_id)

    last_event_id = 0
    last_id_header = request.headers.get("Last-Event-ID", "")
    if last_id_header.isdigit():
        last_event_id = int(last_id_header)

    def gen():
        nonlocal last_event_id
        with session["events_cond"]:
            session["active_listeners"] += 1
            session["disconnect_event"].clear()
        try:
            yield "retry: 3000\n"
            yield f"data: {json.dumps({'type': 'connected'})}\n\n"

            with session["events_cond"]:
                backlog = [(eid, ev) for (eid, ev) in session["events_log"] if eid > last_event_id]
            for eid, ev in backlog:
                yield f"id: {eid}\ndata: {json.dumps(ev)}\n\n"
                last_event_id = eid

            while True:
                if not session_exists(session_id) or session_expired(session_id):
                    yield f"data: {json.dumps({'type': 'session_expired'})}\n\n"
                    return

                with session["events_cond"]:
                    new_events = [(eid, ev) for (eid, ev) in session["events_log"] if eid > last_event_id]
                    if not new_events:
                        session["events_cond"].wait(timeout=SSE_HEARTBEAT_INTERVAL)
                        new_events = [(eid, ev) for (eid, ev) in session["events_log"] if eid > last_event_id]

                if new_events:
                    for eid, ev in new_events:
                        yield f"id: {eid}\ndata: {json.dumps(ev)}\n\n"
                        last_event_id = eid
                else:
                    yield ": heartbeat\n\n"
        except GeneratorExit:
            pass
        finally:
            with session["events_cond"]:
                session["active_listeners"] = max(0, session["active_listeners"] - 1)
                if session["active_listeners"] == 0:
                    session["disconnect_event"].set()

    return Response(stream_with_context(gen()), mimetype="text/event-stream")


if __name__ == "__main__":
    print("=" * 60)
    print("Swavtek — Web UI (DEMO MODE, v1.0)")
    print("=" * 60)
    print()
    print("  No API key needed. All responses are simulated.")
    print()
    if READ_ONLY_MODE:
        print("  🔒 READ-ONLY MODE active — write actions blocked.")
    if ALLOWLIST:
        print(f"  📋 Allowlist active: {len(ALLOWLIST)} host(s) permitted.")
    else:
        print("  📋 No allowlist (allowed_hosts.txt not found).")
    print()
    print(f"  Open in your browser:  http://localhost:5000")
    print()
    print("  Press Ctrl+C to stop.")
    print("=" * 60)
    bind = security.enforce_localhost("127.0.0.1")
    app.run(host=bind, port=5000, threaded=True, debug=False)
