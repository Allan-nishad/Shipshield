"""
ShipShield — Unified Inspection-to-Repair Workflow Controller.

Shared by both the browser application (`demo.py`) and the Fetch.ai specialist (`agent.py`).
Flow:
  Authorized URL -> SSRF validation -> Luxor isolated inspection (or local fallback / fixture)
  -> Verified findings -> Deterministic evidence-based repair plan
  -> Structured result with execution proof.
"""

from __future__ import annotations

import time
from typing import Any, Callable

from luxor_adapter import run_luxor_or_local_inspection
from shipshield_tool import generate_repair_prompt


def build_deterministic_repairs(report: dict[str, Any]) -> dict[str, Any]:
    """Build deterministic, evidence-based repair recommendations from verified findings."""
    issues = [f for f in report.get("findings", []) if f.get("status") in ("FAIL", "WARNING", "UNVERIFIED")]
    return {
        "ok": True,
        "provider": "deterministic-template",
        "prioritized_issues": [
            {
                "check_id": f["check_id"],
                "severity": f["severity"],
                "user_impact": f["evidence"],
                "developer_fix": f["fix"],
            }
            for f in issues
        ],
        "grouped_summary": f"Deterministic repair plan for {len(issues)} verified issue(s).",
        "repair_prompt": generate_repair_prompt(report),
        "referenced_check_ids": [f["check_id"] for f in issues],
    }


async def run_shipshield_workflow(
    url: str,
    *,
    authorized: bool = True,
    sla_budget_seconds: float | None = None,
    sandbox_factory: Callable[..., Any] | None = None,
    luxor_env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Execute the ShipShield inspection + deterministic repair workflow."""
    started = time.perf_counter()
    luxor_timeout = 10.0 if sla_budget_seconds is None else max(2.0, min(10.0, sla_budget_seconds * 0.75))

    inspected = await run_luxor_or_local_inspection(
        url,
        authorized=authorized,
        sandbox_factory=sandbox_factory,
        env=luxor_env,
        timeout_seconds=luxor_timeout,
    )
    report = inspected["report"]
    execution = inspected["execution"]
    repairs = build_deterministic_repairs(report)

    total_ms = max(1, int((time.perf_counter() - started) * 1000))
    report["execution"] = execution
    report["repairs"] = repairs
    report["total_workflow_ms"] = total_ms
    return report
