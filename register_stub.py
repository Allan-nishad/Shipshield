"""
Agentverse registration helper for ShipShield.
Prints your agent1q... address, canonical Agentverse profile URL, optional @handle link,
and readiness checks without requiring live network calls.
"""

from __future__ import annotations

import os
from urllib.parse import quote

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass

from agent import is_placeholder_seed


def get_agent_address() -> str:
    seed = os.getenv("AGENT_SEED", "").strip()
    if is_placeholder_seed(seed):
        return "(set a unique AGENT_SEED in .env first)"
    name = os.getenv("AGENT_NAME", "ShipShield")
    try:
        from uagents import Agent

        agent = Agent(name=name, seed=seed)
        return str(agent.address)
    except ImportError:
        return "(install requirements.txt to derive your live agent1q... address)"


def main() -> None:
    seed = os.getenv("AGENT_SEED", "").strip()
    handle = os.getenv("NEXT_PUBLIC_FETCH_HANDLE", "").strip().lstrip("@")
    address = get_agent_address()
    project_id = os.getenv("MS_PROJECT_ID", "").strip()
    ingest_key = os.getenv("MS_INGEST_KEY", "").strip()
    has_live_address = address.startswith("agent1")
    profile_url = (
        f"https://agentverse.ai/agents/details/{address}/profile"
        if has_live_address
        else "(derived once AGENT_SEED is set and requirements.txt is installed)"
    )

    print("=== ShipShield Fetch.ai Registration Card ===")
    print(f"Agent name:         {os.getenv('AGENT_NAME', 'ShipShield')}")
    print(f"Agentverse address: {address}")
    print(f"Public profile URL: {profile_url}")
    if handle and handle != "your-agent-handle":
        print(f"ASI:One handle:     @{handle} (claim on Agentverse first)")
        print(f"Direct ASI:One URL: https://asi1.ai/ai/{quote(handle, safe='')}")
    else:
        print("Direct ASI:One URL: https://asi1.ai/ai/<handle> (set NEXT_PUBLIC_FETCH_HANDLE)")
    print(
        f"Shipmas telemetry:  {'READY' if (project_id and ingest_key) else 'MISSING MS_PROJECT_ID / MS_INGEST_KEY'}"
    )
    print("")
    if is_placeholder_seed(seed):
        print("ACTION REQUIRED: generate a unique AGENT_SEED before running agent.py:")
        print('  python -c "import secrets; print(secrets.token_hex(24))"')


if __name__ == "__main__":
    main()
