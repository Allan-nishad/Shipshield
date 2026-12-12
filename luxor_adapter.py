"""
ShipShield — Luxor Agent Cloud Sandbox Adapter.

Executes ShipShield's static HTML inspection engine inside an isolated Luxor Linux microVM
using the official `luxor-ai` Python SDK (`Sandbox.create`, `sb.fs.write_text`, `sb.exec`, `sb.close()`).

Never concatenates untrusted URLs into shell strings; passes the pre-validated URL as a fixed argv item.
Always cleans up the sandbox in a `finally` block on success, failure, cancellation, or timeout.
"""

from __future__ import annotations

import asyncio
import json
import os
import time
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

from shipshield_tool import (
    DEMO_FIXTURES,
    SSRFError,
    inspect_website,
    validate_public_url,
)

SHIPSHIELD_TOOL_PATH = Path(__file__).parent / "shipshield_tool.py"

SANDBOX_RUNNER_SCRIPT = """import asyncio
import json
import sys

from shipshield_tool import inspect_website

def main() -> int:
    if len(sys.argv) < 2:
        print(json.dumps({"ok": False, "error": "Missing URL argument"}))
        return 2
    target = sys.argv[1]
    res = asyncio.run(inspect_website(target, authorized=True))
    print(json.dumps(res))
    return 0 if res.get("ok") else 1

if __name__ == "__main__":
    raise SystemExit(main())
"""


def get_luxor_token(env: dict[str, str] | None = None) -> str:
    """Resolve Luxor API token per official SDK rules (lx_... or tk_...)."""
    source = os.environ if env is None else env
    for key in ("LUXOR_AUTH_TOKEN", "LUXOR_API_KEY", "TENKI_AUTH_TOKEN", "TENKI_API_KEY"):
        val = source.get(key, "").strip()
        if val.startswith(("lx_", "tk_")):
            return val
    return ""


def _validate_sandbox_report(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError("Sandbox output is not a JSON object.")
    if "ok" not in payload or not isinstance(payload.get("findings"), list) or not isinstance(payload.get("summary"), dict):
        raise ValueError("Sandbox output missing required 'ok', 'findings', or 'summary' fields.")
    return payload


async def run_luxor_or_local_inspection(
    url: str,
    *,
    authorized: bool = True,
    sandbox_factory: Callable[..., Any] | None = None,
    env: dict[str, str] | None = None,
    timeout_seconds: float = 12.0,
) -> dict[str, Any]:
    """
    Execute ShipShield inspection in Luxor Agent Cloud if configured (or mocked),
    falling back safely to the local SSRF-protected engine if Luxor is unavailable.
    """
    cleaned = (url or "").strip()

    # Demo fixtures run locally and are explicitly labeled simulated
    if cleaned in DEMO_FIXTURES:
        local_res = await inspect_website(cleaned, authorized=authorized)
        return {
            "report": local_res,
            "execution": {
                "provider": "simulated-fixture",
                "sandbox_status": "not_applicable",
                "session_id": None,
                "duration_ms": local_res.get("duration_ms", 1),
                "exit_code": 0 if local_res.get("ok") else 1,
                "cleanup_status": "not_applicable",
                "fallback_reason": None,
            },
        }

    if not authorized:
        local_res = await inspect_website(cleaned, authorized=False)
        return {
            "report": local_res,
            "execution": {
                "provider": "local-ssrf-sandbox",
                "sandbox_status": "blocked",
                "session_id": None,
                "duration_ms": local_res.get("duration_ms", 1),
                "exit_code": 1,
                "cleanup_status": "not_applicable",
                "fallback_reason": "Authorization required.",
            },
        }

    # Pre-flight SSRF validation BEFORE any sandbox or local network call
    try:
        validated_url, _ = validate_public_url(cleaned)
    except SSRFError as exc:
        return {
            "report": {
                "ok": False,
                "error": str(exc),
                "target_url": cleaned,
                "simulated": False,
                "duration_ms": 1,
                "findings": [],
                "summary": {"total": 0, "passed": 0, "failed": 0, "warning": 0, "unverified": 0, "not_applicable": 0, "denominator": 0, "pass_percentage": 0.0},
            },
            "execution": {
                "provider": "local-ssrf-sandbox",
                "sandbox_status": "blocked",
                "session_id": None,
                "duration_ms": 1,
                "exit_code": 1,
                "cleanup_status": "not_applicable",
                "fallback_reason": str(exc),
            },
        }

    token = get_luxor_token(env)
    use_luxor = bool(token) or sandbox_factory is not None
    if not use_luxor:
        local_res = await inspect_website(validated_url, authorized=True)
        return {
            "report": local_res,
            "execution": {
                "provider": "local-ssrf-sandbox",
                "sandbox_status": "not_configured",
                "session_id": None,
                "duration_ms": local_res.get("duration_ms", 1),
                "exit_code": 0 if local_res.get("ok") else 1,
                "cleanup_status": "not_applicable",
                "fallback_reason": "LUXOR_API_KEY (lx_.../tk_...) not set; used local SSRF-safe engine.",
            },
        }

    # Run inside Luxor (or mock) with guaranteed cleanup
    started = time.perf_counter()
    sb = None
    session_id: str | None = None
    cleanup_status = "not_created"
    exit_code: int | None = None

    def _exec_sync() -> dict[str, Any]:
        nonlocal sb, session_id, cleanup_status, exit_code
        if sandbox_factory is None:
            from luxor_ai import Sandbox  # type: ignore

            factory = Sandbox.create
        else:
            factory = sandbox_factory

        host = (urlparse(validated_url).hostname or "").lower()
        try:
            create_kwargs: dict[str, Any] = {
                "cpu_cores": 1,
                "memory_mb": 1024,
                "allow_domains": [host] if host else None,
                "auth_token": token or None,
            }
            if sandbox_factory is None:
                create_kwargs.update(
                    {
                        "allow_inbound": False,
                        "max_duration": 30,
                        "timeout": timeout_seconds,
                    }
                )
            sb = factory(**create_kwargs)
            session_id = str(getattr(sb, "id", "") or "") or None
            sb.fs.write_text("shipshield_tool.py", SHIPSHIELD_TOOL_PATH.read_text(encoding="utf-8"))
            sb.fs.write_text("sandbox_runner.py", SANDBOX_RUNNER_SCRIPT)

            exec_res = sb.exec("python3", "sandbox_runner.py", validated_url, timeout=timeout_seconds)
            exit_code = int(getattr(exec_res, "exit_code", 1))
            stdout_text = str(getattr(exec_res, "stdout_text", "") or "").strip()
            stderr_text = str(getattr(exec_res, "stderr_text", "") or "").strip()

            if exit_code != 0 and not stdout_text:
                raise RuntimeError(f"Sandbox command failed (exit={exit_code}): {stderr_text[:200]}")

            parsed_report = _validate_sandbox_report(json.loads(stdout_text))
            return parsed_report
        finally:
            if sb is not None:
                try:
                    sb.close()
                    cleanup_status = "closed"
                except Exception as close_exc:
                    cleanup_status = f"close_failed: {type(close_exc).__name__}"

    try:
        parsed_report = await asyncio.wait_for(asyncio.to_thread(_exec_sync), timeout=timeout_seconds + 2.0)
        duration_ms = max(1, int((time.perf_counter() - started) * 1000))
        provider = "luxor-mock" if sandbox_factory is not None else "luxor-agent-cloud"
        if sandbox_factory is not None:
            parsed_report["simulated"] = True
            parsed_report["label"] = "[SIMULATED LUXOR SANDBOX]"
        else:
            parsed_report["label"] = "[LUXOR ISOLATED SANDBOX]"
        return {
            "report": parsed_report,
            "execution": {
                "provider": provider,
                "sandbox_status": "simulated" if sandbox_factory is not None else "completed",
                "session_id": session_id,
                "duration_ms": duration_ms,
                "exit_code": exit_code,
                "cleanup_status": cleanup_status,
                "fallback_reason": None,
            },
        }
    except Exception as exc:
        # Fallback cleanly to local SSRF-safe engine if Luxor fails
        local_res = await inspect_website(validated_url, authorized=True)
        duration_ms = max(1, int((time.perf_counter() - started) * 1000))
        return {
            "report": local_res,
            "execution": {
                "provider": "local-ssrf-sandbox",
                "sandbox_status": "fallback_local",
                "session_id": session_id,
                "duration_ms": duration_ms,
                "exit_code": exit_code,
                "cleanup_status": cleanup_status,
                "fallback_reason": f"Luxor fallback ({type(exc).__name__}: {exc})",
            },
        }
