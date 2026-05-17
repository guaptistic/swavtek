"""
Swavtek — Web UI (REAL VERSION, v1.0 security-hardened)
==========================================================
Talks to the real it_agent.py. Requires ANTHROPIC_API_KEY.
Does real diagnostics on real Windows machines via PowerShell + WinRM.

v0.8 security features (carried forward):
  1. WinRM cert validation ON by default (set IT_AGENT_WINRM_CERT=ignore for homelab)
  2. Web server hard-locked to 127.0.0.1
  3. Session timeout after 30 min of inactivity
  4. Typed-hostname confirmation for dangerous tools
  5. Optional hostname allowlist (allowed_hosts.txt)
  6. Read-only mode flag: python web_app.py --read-only

v1.0 reliability fixes:
  * Event replay on SSE reconnect via Last-Event-ID
  * Pending approvals auto-deny if the browser tab is closed
  * Concurrent sessions are now actually safe (contextvars, no monkey-patch)
  * Conversation history pruned to 30 messages (token budget protection)
  * Stale sessions evicted after 24h
  * Session expired events surfaced cleanly to the frontend

Setup:
    pip install flask anthropic pywinrm
    setx ANTHROPIC_API_KEY "sk-ant-..."

Run as Administrator:
    python web_app.py
    python web_app.py --read-only
"""

import argparse
import json
import os
import sys
import threading
import time
import uuid
from datetime import datetime
from pathlib import Path

from flask import Flask, jsonify, render_template, request, Response, stream_with_context

import security
import it_agent as agent

# ---------- CLI ----------
parser = argparse.ArgumentParser(description="Swavtek (real, security-hardened)")
parser.add_argument("--read-only", action="store_true",
                    help="Block all write tools regardless of approval")
ARGS = parser.parse_args()
READ_ONLY_MODE = ARGS.read_only

if "IT_AGENT_WINRM_CERT" not in os.environ:
    os.environ["IT_AGENT_WINRM_CERT"] = "validate"

ALLOWLIST = security.load_allowlist()

app = Flask(__name__)

# ---------- Tunables ----------
CONV_MAX_TURNS = 30
SESSION_TTL_SECONDS = 24 * 60 * 60
EVENT_LOG_MAX = 200
APPROVAL_POLL_INTERVAL = 0.5
SSE_HEARTBEAT_INTERVAL = 20

# ---------- Sessions ----------
SESSIONS = {}
SESSIONS_LOCK = threading.Lock()


def new_session():
    return {
        "conversation": [],
        "events_log": [],
        "next_event_id": 1,
        "events_cond": threading.Condition(),
        "approval_event": threading.Event(),
        "approval_decision": None,
        "pending_approval": None,
        "active_listeners": 0,
        "disconnect_event": threading.Event(),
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


def prune_conversation(conv):
    if len(conv) <= CONV_MAX_TURNS:
        return conv
    drop = len(conv) - CONV_MAX_TURNS
    if drop % 2 != 0:
        drop += 1
    return conv[drop:]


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


# ---------- Per-session hooks via contextvars (Fix #7) ----------
def web_approve(tool_name, tool_input):
    sid = agent.current_session_id.get()
    if not sid:
        return False
    session = get_session(sid, create=False)
    if not session:
        return False

    if READ_ONLY_MODE:
        emit_event(session, {
            "type": "agent_message",
            "text": "⊘ Read-only mode is on — this write action was blocked. Restart without --read-only to enable fixes."
        })
        return False

    target = agent.TARGET["host"]

    if not security.host_is_allowed(target, ALLOWLIST):
        emit_event(session, {
            "type": "agent_message",
            "text": f"⊘ Target '{target}' is not in allowed_hosts.txt. Write action blocked."
        })
        return False

    req = {
        "tool_name": tool_name,
        "tool_input": tool_input,
        "target": target,
        "requires_confirmation": tool_name in security.DANGEROUS_TOOLS,
    }
    session["pending_approval"] = req
    session["approval_decision"] = None
    session["approval_event"].clear()
    emit_event(session, {"type": "approval_request", "data": req})

    deadline = time.time() + security.APPROVAL_TIMEOUT_SECONDS
    while time.time() < deadline:
        # Fix #6: detect tab closure
        if session["disconnect_event"].is_set():
            time.sleep(2)  # grace for reconnect blips
            if session["disconnect_event"].is_set() and session["active_listeners"] == 0:
                emit_event(session, {
                    "type": "agent_message",
                    "text": "⊘ Browser tab was closed before approval. Auto-denying for safety."
                })
                session["pending_approval"] = None
                return False
        if session["approval_event"].wait(timeout=APPROVAL_POLL_INTERVAL):
            decision = bool(session["approval_decision"])
            session["pending_approval"] = None
            return decision

    session["pending_approval"] = None
    emit_event(session, {"type": "approval_timeout"})
    return False


def web_emit_tool_call(name, tool_input):
    sid = agent.current_session_id.get()
    if not sid:
        return
    session = get_session(sid, create=False)
    if session:
        emit_event(session, {
            "type": "tool_call",
            "tool": name,
            "target": agent.TARGET["host"],
            "input": tool_input,
        })


def web_emit_tool_result(name, result_text):
    sid = agent.current_session_id.get()
    if not sid:
        return
    session = get_session(sid, create=False)
    if session:
        preview = result_text[:600] + ("..." if len(result_text) > 600 else "")
        emit_event(session, {
            "type": "tool_result",
            "tool": name,
            "result_preview": preview,
        })


# ---------- Set-target wrapper: enforce allowlist ----------
_original_set_target = agent.set_target


def safe_set_target(host: str):
    if not security.host_is_allowed(host, ALLOWLIST):
        return {"success": False, "error": f"'{host}' is not in allowed_hosts.txt. Connection refused."}
    return _original_set_target(host)


agent.set_target = safe_set_target
agent.TOOL_FNS["set_target"] = safe_set_target


# ---------- Routes ----------
@app.route("/")
def index():
    return render_template("index.html",
                           read_only=READ_ONLY_MODE,
                           has_allowlist=(ALLOWLIST is not None),
                           is_demo=False)


@app.route("/api/start_session", methods=["POST"])
def start_session():
    session_id = str(uuid.uuid4())
    get_session(session_id)
    return jsonify({
        "session_id": session_id,
        "target": "localhost",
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

    def run_chat():
        token_sid = agent.current_session_id.set(session_id)
        token_call = agent.current_emit_tool_call.set(web_emit_tool_call)
        token_result = agent.current_emit_tool_result.set(web_emit_tool_result)
        token_approver = agent.current_approver.set(web_approve)
        try:
            client = agent.Anthropic()
            conv = session["conversation"]
            conv.append({"role": "user", "content": message})

            while True:
                conv = prune_conversation(conv)
                session["conversation"] = conv

                resp = client.messages.create(
                    model=agent.MODEL, max_tokens=agent.MAX_TOKENS,
                    system=agent.SYSTEM_PROMPT, tools=agent.TOOLS,
                    messages=conv,
                )
                for block in resp.content:
                    if block.type == "text" and block.text.strip():
                        emit_event(session, {"type": "agent_message", "text": block.text})
                conv.append({"role": "assistant", "content": resp.content})
                if resp.stop_reason != "tool_use":
                    break
                tool_results = []
                for block in resp.content:
                    if block.type == "tool_use":
                        output = agent.execute_tool(block.name, block.input)
                        tool_results.append({
                            "type": "tool_result",
                            "tool_use_id": block.id,
                            "content": output,
                        })
                conv.append({"role": "user", "content": tool_results})

            emit_event(session, {"type": "turn_complete", "target": agent.TARGET["host"]})
        except Exception as e:
            emit_event(session, {"type": "error", "message": str(e)})
            emit_event(session, {"type": "turn_complete", "target": agent.TARGET["host"]})
        finally:
            agent.current_session_id.reset(token_sid)
            agent.current_emit_tool_call.reset(token_call)
            agent.current_emit_tool_result.reset(token_result)
            agent.current_approver.reset(token_approver)

    threading.Thread(target=run_chat, daemon=True).start()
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
    # Don't auto-create on SSE — if session evicted, tell the client cleanly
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

            # Replay missed events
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


@app.route("/api/health")
def health():
    with SESSIONS_LOCK:
        active = len(SESSIONS)
    return jsonify({
        "ok": True,
        "agent_version": "v1.0",
        "model": agent.MODEL,
        "target": agent.TARGET["host"],
        "read_only": READ_ONLY_MODE,
        "winrm_cert_mode": os.environ.get("IT_AGENT_WINRM_CERT"),
        "allowlist_active": ALLOWLIST is not None,
        "active_sessions": active,
    })


if __name__ == "__main__":
    if not os.environ.get("ANTHROPIC_API_KEY"):
        print("ERROR: set ANTHROPIC_API_KEY first.")
        print('  setx ANTHROPIC_API_KEY "sk-ant-..."')
        print("  Then close and reopen PowerShell.")
        sys.exit(1)

    print("=" * 60)
    print("Swavtek — Web UI (REAL, v1.0)")
    print("=" * 60)
    print()
    print(f"  Model: {agent.MODEL}")
    if READ_ONLY_MODE:
        print("  🔒 READ-ONLY MODE active — write actions blocked.")
    print(f"  🛡️  WinRM cert validation: {os.environ['IT_AGENT_WINRM_CERT']}")
    if ALLOWLIST:
        print(f"  📋 Allowlist active: {len(ALLOWLIST)} host(s) permitted.")
    else:
        print("  📋 No allowlist (any hostname allowed).")
    print(f"  ⏱️  Session timeout: {security.SESSION_TIMEOUT_SECONDS // 60} min")
    print()
    print(f"  Open in your browser:  http://localhost:5000")
    print()
    print("  Press Ctrl+C to stop.")
    print("=" * 60)
    bind = security.enforce_localhost("127.0.0.1")
    app.run(host=bind, port=5000, threaded=True, debug=False)
