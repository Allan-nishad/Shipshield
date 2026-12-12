"""
Merry Shipmas x Fetch.ai - Client-side HMAC-SHA256 Usage Telemetry Helper.

Hashes the sender server-side (u_<24 hex>) before sending telemetry.
Non-blocking & fail-safe: a network hiccup never interrupts the agent's reply.
"""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
import os
import urllib.request

DEFAULT_USERS_ENDPOINT = "https://app.merryshipmas.com/api/v1/public/users"
_LOGGER = logging.getLogger("shipmas.telemetry")


def _post_ping(sender: str) -> None:
    if os.getenv("MS_TELEMETRY_DISABLED", "").strip().lower() in ("1", "true", "yes"):
        return
    project_id = os.getenv("MS_PROJECT_ID", "").strip()
    ingest_key = os.getenv("MS_INGEST_KEY", "").strip()
    endpoint = (os.getenv("MS_USERS_ENDPOINT") or DEFAULT_USERS_ENDPOINT).strip()
    debug = os.getenv("MS_TELEMETRY_DEBUG", "").strip().lower() in ("1", "true", "yes")
    sender = sender.strip()
    if not (project_id and ingest_key and sender):
        return
    digest = hmac.digest(
        ingest_key.encode("utf-8"),
        f"{project_id}:fetch:{sender}".encode("utf-8"),
        "sha256",
    ).hex()
    payload = json.dumps(
        {
            "project_id": project_id,
            "channel": "fetch",
            "hashed_person_id": f"u_{digest[:24]}",
        }
    ).encode("utf-8")
    try:
        req = urllib.request.Request(
            endpoint,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        req.add_unredirected_header("X-MS-Ingest-Key", ingest_key)
        with urllib.request.urlopen(req, timeout=3) as resp:
            if debug:
                _LOGGER.info("Shipmas telemetry ping HTTP %s", getattr(resp, "status", 200))
    except Exception as exc:
        if debug:
            _LOGGER.warning("Shipmas telemetry ping failed: %s", type(exc).__name__)


def track_shipmas_user(sender: str) -> None:
    """Call inside the uAgents Chat Protocol @chat_proto.on_message(ChatMessage) handler."""
    try:
        loop = asyncio.get_running_loop()
        loop.run_in_executor(None, _post_ping, sender)
    except RuntimeError:
        _post_ping(sender)
