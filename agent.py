"""
ShipShield — Fetch.ai uAgents / ASI:One Specialist Adapter.

Features:
- Immediate ChatAcknowledgement on every inbound ChatMessage
- Real ShipShield static HTML inspection via shipshield_tool.inspect_website()
- Hard 15-second SLA guard (asyncio.wait_for) with partial/fallback recovery
- Non-blocking Merry Shipmas telemetry via fetch_users_ping.track_shipmas_user(sender)
- Offline --local-test mode that runs without uAgents or network access
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import time
from datetime import datetime, timezone
from typing import Awaitable, Callable, Sequence
from uuid import uuid4

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass

from controller import run_shipshield_workflow
from fetch_users_ping import track_shipmas_user
from shipshield_tool import (
    extract_url_from_prompt,
    format_shipshield_markdown,
)

logging.basicConfig(level=logging.INFO, format="[%(levelname)s] %(name)s: %(message)s")
LOGGER = logging.getLogger("shipmas.shipshield_agent")

_PLACEHOLDER_SEEDS = {
    "",
    "replace-with-a-unique-random-seed-phrase",
    "replace-with-a-random-seed-phrase",
    "shipmas-dev-seed-change-me",
}


def _float_env(name: str, default: float) -> float:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        parsed = float(raw)
        return parsed if parsed > 0 else default
    except ValueError:
        return default


def _int_env(name: str, default: int) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        parsed = int(raw)
        return parsed if parsed > 0 else default
    except ValueError:
        return default


def is_placeholder_seed(seed: str) -> bool:
    cleaned = (seed or "").strip()
    return cleaned in _PLACEHOLDER_SEEDS or cleaned.startswith("replace-with-")


def extract_user_text(content_items: Sequence[object]) -> str:
    """Extract non-empty text parts while ignoring session control frames."""
    text_parts: list[str] = []
    for item in content_items:
        item_type = getattr(item, "type", "")
        text = getattr(item, "text", None)
        if item_type == "text" and isinstance(text, str) and text.strip():
            text_parts.append(text.strip())
    return "\n".join(text_parts).strip()


def format_structured_reply(
    *,
    title: str,
    summary: str,
    actions: Sequence[str] = (),
    tool_name: str = "shipshield-inspector",
    latency_ms: int = 0,
    status: str = "completed",
) -> str:
    """Build a crisp structured reply readable in ASI:One chat cards."""
    agent_name = os.getenv("AGENT_NAME", "ShipShield")
    lines = [
        f"### ShipShield · {title} ({agent_name})",
        "",
        summary.strip(),
    ]
    if actions:
        lines.append("")
        lines.append("**Next actions:**")
        for idx, action in enumerate(actions, start=1):
            lines.append(f"{idx}. {action}")
    lines.append("")
    lines.append(f"`status: {status} | tool: {tool_name} | latency: {latency_ms} ms`")
    return "\n".join(lines)


async def run_specialist_task(user_text: str) -> dict:
    """Run ShipShield's deterministic website inspection workflow."""
    started = time.perf_counter()
    target_url = extract_url_from_prompt(user_text)
    if not target_url:
        elapsed_ms = max(1, int((time.perf_counter() - started) * 1000))
        return {
            "text": (
                "No website URL found in your prompt. "
                "Provide an authorized `https://` URL (e.g. `https://example.com`) "
                "or run `fixture://demo-broken` to inspect the simulated demo site."
            ),
            "tool_name": "shipshield-inspector",
            "latency_ms": elapsed_ms,
            "status": "missing_url",
        }

    sla_budget = max(3.0, _float_env("AGENT_SLA_SECONDS", 15.0) - 1.5)
    report = await run_shipshield_workflow(
        target_url,
        authorized=True,
        sla_budget_seconds=sla_budget,
    )
    elapsed_ms = max(1, int((time.perf_counter() - started) * 1000))
    execution = report.get("execution") or {}
    repairs = report.get("repairs") or {}
    runtime_line = (
        f"\n**Runtime Proof:** inspection=`{execution.get('provider', 'local-ssrf-sandbox')}` "
        f"(sandbox=`{execution.get('sandbox_status', 'n/a')}`, cleanup=`{execution.get('cleanup_status', 'n/a')}`) | "
        f"repair=`{repairs.get('provider', 'deterministic-template')}`"
    )
    return {
        "text": format_shipshield_markdown(report) + runtime_line,
        "report": report,
        "tool_name": "shipshield-inspector",
        "latency_ms": elapsed_ms,
        "status": "completed" if report.get("ok") else "inspection_failed",
    }


async def handle_user_query(
    user_text: str,
    *,
    sender: str = "local-tester",
    sla_seconds: float | None = None,
    worker: Callable[[str], Awaitable[dict]] | None = None,
    track_usage: bool = True,
) -> str:
    """Core async query handler enforcing the <15s SLA guard and telemetry ping."""
    clean_text = (user_text or "").strip()
    if not clean_text:
        return ""

    if track_usage:
        track_shipmas_user(sender)

    deadline = _float_env("AGENT_SLA_SECONDS", 15.0) if sla_seconds is None else sla_seconds
    started = time.perf_counter()

    try:
        if worker is not None:
            result = await asyncio.wait_for(worker(clean_text), timeout=deadline)
        else:
            result = await asyncio.wait_for(run_specialist_task(clean_text), timeout=deadline)

        return format_structured_reply(
            title="Launch Inspection Report",
            summary=str(result.get("text", "")).strip(),
            actions=[
                "Apply the prioritized fixes and re-run ShipShield to verify resolved vs. persistent issues.",
                "Try `fixture://demo-broken` or `fixture://demo-fixed` to preview Inspect -> Repair -> Verify.",
            ],
            tool_name=str(result.get("tool_name", "shipshield-inspector")),
            latency_ms=int(result.get("latency_ms", 1)),
            status=str(result.get("status", "completed")),
        )
    except asyncio.TimeoutError:
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        LOGGER.warning("SLA timeout after %d ms (deadline=%.1fs)", elapsed_ms, deadline)
        return format_structured_reply(
            title="Partial Timeout Fallback (SLA Guard)",
            summary=(
                "The target took longer than ShipShield's 15-second SLA deadline. "
                "Some subchecks could not complete in time and remain UNVERIFIED."
            ),
            actions=[
                "Verify the target URL is publicly reachable and responds within 4 seconds.",
                "Re-run with `fixture://demo-broken` to test the inspection workflow offline.",
            ],
            tool_name="timeout-guard",
            latency_ms=elapsed_ms,
            status="fallback_timeout",
        )
    except Exception as exc:
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        LOGGER.error("Specialist task failed after %d ms: %s: %s", elapsed_ms, type(exc).__name__, exc)
        return format_structured_reply(
            title="Inspection Error",
            summary=f"ShipShield could not complete that inspection ({type(exc).__name__}).",
            actions=["Provide a valid public https:// URL or test `fixture://demo-broken`."],
            tool_name="error-guard",
            latency_ms=elapsed_ms,
            status="fallback_error",
        )


def create_uagent():
    """Construct the uAgents Agent + Chat Protocol instance."""
    from uagents import Agent, Context, Protocol
    from uagents_core.contrib.protocols.chat import (
        ChatAcknowledgement,
        ChatMessage,
        EndSessionContent,
        StartSessionContent,
        TextContent,
        chat_protocol_spec,
    )

    seed = os.getenv("AGENT_SEED", "").strip()
    if is_placeholder_seed(seed) and os.getenv("ALLOW_DEV_SEED", "").lower() != "true":
        raise ValueError(
            "Set a unique AGENT_SEED in .env so your agent does not collide on Agentverse. "
            'Generate one with: python -c "import secrets; print(secrets.token_hex(24))"'
        )

    agent = Agent(
        name=os.getenv("AGENT_NAME", "ShipShield"),
        seed=seed or "shipmas-dev-seed-change-me",
        port=_int_env("AGENT_PORT", 8001),
        mailbox=os.getenv("AGENT_MAILBOX", "true").lower() == "true",
    )

    chat_proto = Protocol(spec=chat_protocol_spec)

    @chat_proto.on_message(ChatMessage)
    async def on_chat_message(ctx: Context, sender: str, msg: ChatMessage):
        await ctx.send(
            sender,
            ChatAcknowledgement(
                timestamp=datetime.now(timezone.utc),
                acknowledged_msg_id=msg.msg_id,
            ),
        )

        for item in msg.content:
            if isinstance(item, StartSessionContent):
                ctx.logger.info("Chat session started (msg_id=%s)", msg.msg_id)
            elif isinstance(item, EndSessionContent):
                ctx.logger.info("Chat session ended (msg_id=%s)", msg.msg_id)

        user_text = extract_user_text(msg.content)
        if not user_text:
            return

        track_shipmas_user(sender)
        ctx.logger.info("Handling inbound text (%d chars)", len(user_text))

        reply_text = await handle_user_query(
            user_text,
            sender=sender,
            track_usage=False,
        )

        await ctx.send(
            sender,
            ChatMessage(
                timestamp=datetime.now(timezone.utc),
                msg_id=uuid4(),
                content=[TextContent(type="text", text=reply_text)],
            ),
        )

    @chat_proto.on_message(ChatAcknowledgement)
    async def on_ack(ctx: Context, sender: str, msg: ChatAcknowledgement):
        ctx.logger.debug("Ack for %s", msg.acknowledged_msg_id)

    agent.include(chat_proto, publish_manifest=True)
    return agent


def main() -> None:
    parser = argparse.ArgumentParser(description="ShipShield Fetch.ai uAgent")
    parser.add_argument(
        "--local-test",
        type=str,
        default=None,
        help="Run a single inspection query locally and print the structured reply without starting uAgents.",
    )
    args = parser.parse_args()

    if args.local_test is not None:
        output = asyncio.run(handle_user_query(args.local_test, track_usage=False))
        print(output)
        return

    agent = create_uagent()
    print(f"Starting Fetch.ai agent: {agent.name}")
    print(f"Agentverse address: {agent.address}")
    print(f"Agentverse profile: https://agentverse.ai/agents/details/{agent.address}/profile")
    agent.run()


if __name__ == "__main__":
    main()
