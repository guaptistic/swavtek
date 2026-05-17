# Swavtek

> AI-powered Windows IT diagnostic agent. Runs locally. Asks before doing anything.

Swavtek is a personal IT support tool that uses Claude as the reasoning engine and PowerShell as the hands. It diagnoses Windows problems, explains what it found in plain English, and requires explicit approval before any write action.

This is a personal learning project — not a commercial product.

## What it looks like

Swavtek runs in your browser, talks to a local Python server, and orchestrates 30+ diagnostic and remediation tools via Claude's tool-use API.

- **Demo mode**: simulated responses, no API key needed, perfect for showing the UI
- **Real mode**: requires an Anthropic API key, talks to actual Windows via PowerShell + WinRM

## Why I built this

I'm a career changer moving into IT support. I built Swavtek to:

1. Learn how to design and ship an agentic AI system end-to-end
2. Practice the security thinking required for tools that take real actions
3. Have something concrete to demonstrate during job interviews

The interesting parts aren't the AI — they're the **safety boundaries**. Every dangerous action requires:
- A hostname allowlist check (configurable per environment)
- An approval card with the action, target, and arguments visible
- For high-impact tools (`restart_service`, `install_software`), a typed-hostname confirmation before the Approve button unlocks
- A read-only mode flag that blocks all write actions regardless of approval

## Architecture

```
┌─────────────────┐    HTTPS     ┌──────────────────┐    WinRM/PS    ┌──────────────┐
│  Browser UI     │ ───────────► │  Flask Server    │ ─────────────► │  Target PC   │
│  (Inter +       │              │  (Python)        │                │  (Windows)   │
│   JetBrains)    │ ◄─────────── │                  │ ◄───────────── │              │
└─────────────────┘    SSE       └──────────────────┘    JSON        └──────────────┘
                                          │
                                          ▼
                                ┌──────────────────┐
                                │  Claude API      │
                                │  (Anthropic)     │
                                └──────────────────┘
```

- **Frontend**: HTML/CSS/JS, no framework. Server-sent events for streaming. Inline approval cards.
- **Backend**: Flask + Anthropic SDK + pywinrm. ContextVars for per-session isolation.
- **Brain**: Claude Sonnet 4.6 with tool-use, system prompt scoped to IT diagnostics.
- **Hands**: PowerShell scripts executed locally or via WinRM to remote targets.

## Security features

- **Localhost-only binding** — server refuses to start unless bound to 127.0.0.1
- **Session timeout** — 30 minutes idle and the session expires
- **WinRM cert validation ON by default** — set `IT_AGENT_WINRM_CERT=ignore` only for homelab
- **Typed-hostname confirmation** for high-impact actions
- **Optional hostname allowlist** via `allowed_hosts.txt`
- **Read-only mode flag** — `python web_app.py --read-only`

## Reliability features

- **SSE event replay** via Last-Event-ID — reconnects pick up where they left off
- **Tab-close auto-deny** — pending approvals cancel when the browser disconnects
- **ContextVars-based session isolation** — concurrent sessions don't clobber each other
- **Conversation pruning** — capped at 30 messages to stay under Claude's token budget
- **Frontend safety timer** — auto-resets the Send button after 10 min of silence
- **Session TTL** — stale sessions evicted after 24 hours

## Quick start

### Demo (no API key)

```powershell
cd swavtek_v10\demo
python web_app_demo.py
```

Open http://localhost:5000.

### Real version (needs Anthropic API key)

```powershell
pip install flask anthropic pywinrm
setx ANTHROPIC_API_KEY "sk-ant-..."

# Close and reopen PowerShell, then:
cd swavtek_v10\real
python web_app.py
```

Both versions support `--read-only` for safe practice mode.

## Project structure

```
swavtek_v10/
├── README.md
├── allowed_hosts.example.txt
├── demo/
│   ├── web_app_demo.py        # Flask server with scripted scenarios
│   ├── security.py            # Allowlist, confirmation, timeout helpers
│   └── templates/index.html   # UI
└── real/
    ├── web_app.py             # Flask server wired to Claude API
    ├── it_agent.py            # 30 tools, system prompt, tool-use loop
    ├── security.py            # Same as demo
    └── templates/index.html   # Same as demo
```

## Honest disclaimers

- **Personal use only.** Don't deploy this on an employer's systems without explicit written permission.
- **Not a commercial product.** Commercial deployment would require an LLC, E&O insurance, a lawyer-drafted ToS, and written client authorization. This is a learning project.
- **Built with AI assistance.** I designed it, made the decisions, debugged it, and shipped it — but I worked through a lot of the boilerplate with Claude. That's increasingly normal for IT pros in 2026.

## What I'd add next

- Sidebar with target host list and recent actions
- "Check for updates" button in the UI (manual, opt-in)
- Persistent session history across browser refreshes
- Tests for the approval flow
- Linux/macOS support via SSH instead of WinRM

## License

MIT. Use at your own risk.

---

Built by Tyrell C. — Toronto, ON, Canada
