# ShipShield

**AI builds it. ShipShield makes sure it works.**

ShipShield is an AI-powered website launch inspection and repair verification specialist built for **Merry Shipmas** (Project ID: `shipshield-2cff38`).

- **Main Challenge:** Fetch.ai — Get your agent hired (`agent1qgezgzzuc3y3px28xctwp4lzj3txv8xxpaav79r6vkm7gvsfn8qn2zcl0zs`)
- **Power-Up:** Luxor Agent Cloud (isolated Linux microVM inspection execution via `luxor-ai`)
- **Repair Engine:** Deterministic, evidence-based repair recommendations & copyable AI coding repair prompts

## Quick Start (Single Command)

```bash
python demo.py
```

- Local Web UI: `http://127.0.0.1:8765/` (no login required, binds `0.0.0.0:$PORT`)
- Health Endpoint: `GET http://127.0.0.1:8765/health`

## Offline Tests

```bash
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe agent.py --local-test "Inspect my authorized website fixture://demo-broken and give me a prioritized launch repair report."
```

## Live Fetch.ai + Luxor Integration

1. Activate or use the Python 3.12 virtual environment (`.venv`) and install `pip install -r requirements.txt` (including `luxor-ai>=1.12.0`).
2. Copy `.env.example` to `.env` (already gitignored):
   - **Fetch.ai:** `AGENT_NAME=ShipShield`, private `AGENT_SEED`, `AGENT_MAILBOX=true`, `NEXT_PUBLIC_FETCH_HANDLE=<your handle>`.
   - **Merry Shipmas Telemetry:** `MS_PROJECT_ID=shipshield-2cff38`, `MS_INGEST_KEY` from `/ms/build` → **Connect your app**.
   - **Luxor Agent Cloud:** `LUXOR_API_KEY` (`lx_...` or `tk_...`).
3. Start the Fetch.ai Mailbox agent:
   ```powershell
   .\.venv\Scripts\python.exe agent.py
   ```
4. **Verifying Luxor Sandbox Execution:** In **Execution Details & Runtime Proof**, a live Luxor run displays `Inspection Provider: luxor-agent-cloud`, `Sandbox Status: completed`, `Exit Status: 0`, and `Cleanup Status: closed` (guaranteed in `finally: sb.close()`). When `LUXOR_API_KEY` is not set, ShipShield uses the local SSRF-protected engine (`local-ssrf-sandbox`).

## 30-Second Judge Walkthrough (Fetch.ai + Luxor)

1. **0–5s:** Open `https://asi1.ai/ai/<handle>` (or `http://127.0.0.1:8765/`).
2. **5–10s:** Send: `Inspect my authorized website https://example.com and give me a prioritized launch repair report.`
3. **10–20s:** Fetch.ai sends an immediate `ChatAcknowledgement`, Luxor executes `sandbox_runner.py` in an isolated microVM (`allow_domains`), and ShipShield returns verified findings with prioritized repairs in under 15s.
4. **20–30s:** Re-inspect after fixing issues (or run `fixture://demo-broken` → **Simulate Repair & Verify (demo-fixed)** in the browser UI) to verify **Resolved**, **Persistent**, **Newly Introduced**, and **Unverified** checks.
