"""Offline unit and integration tests for Luxor Agent Cloud and unified ShipShield workflow."""

from __future__ import annotations

import asyncio
import json
import unittest
from unittest.mock import patch

import luxor_adapter
from controller import run_shipshield_workflow
from shipshield_tool import inspect_website


class _FakeExecResult:
    def __init__(self, exit_code: int, stdout_text: str, stderr_text: str = "") -> None:
        self.exit_code = exit_code
        self.stdout_text = stdout_text
        self.stderr_text = stderr_text


class _FakeFS:
    def __init__(self) -> None:
        self.files: dict[str, str] = {}

    def write_text(self, path: str, content: str) -> None:
        self.files[path] = content


class _FakeLuxorSandbox:
    def __init__(self, *, mode: str = "ok", target_url: str = "https://example.com/") -> None:
        self.id = "sbx_test_001"
        self.fs = _FakeFS()
        self.closed = False
        self.exec_calls: list[tuple] = []
        self.mode = mode
        self.target_url = target_url

    def exec(self, *args, timeout=None) -> _FakeExecResult:
        self.exec_calls.append(args)
        if self.mode == "cmd_fail":
            return _FakeExecResult(1, "", "python3: error")
        if self.mode == "timeout":
            raise TimeoutError("sandbox exec timed out")
        if self.mode == "bad_json":
            return _FakeExecResult(0, "{not-valid-json")

        report = asyncio.run(inspect_website("fixture://demo-broken", authorized=True))
        report["target_url"] = self.target_url
        report["final_url"] = self.target_url
        report["simulated"] = False
        return _FakeExecResult(0, json.dumps(report))

    def close(self) -> None:
        self.closed = True


class LuxorAdapterTests(unittest.TestCase):
    def test_mocked_sandbox_success_and_cleanup(self) -> None:
        created: list[_FakeLuxorSandbox] = []

        def factory(**kwargs):
            sb = _FakeLuxorSandbox(mode="ok", target_url="https://example.com/")
            created.append(sb)
            return sb

        with patch("luxor_adapter.validate_public_url", return_value=("https://example.com/", ["93.184.216.34"])):
            res = asyncio.run(
                luxor_adapter.run_luxor_or_local_inspection(
                    "https://example.com/",
                    authorized=True,
                    sandbox_factory=factory,
                )
            )

        self.assertTrue(res["report"]["ok"])
        self.assertEqual(res["execution"]["provider"], "luxor-mock")
        self.assertEqual(res["execution"]["cleanup_status"], "closed")
        self.assertEqual(res["execution"]["session_id"], "sbx_test_001")
        self.assertTrue(created[0].closed)
        self.assertIn("shipshield_tool.py", created[0].fs.files)
        self.assertIn("sandbox_runner.py", created[0].fs.files)

    def test_invalid_target_rejected_before_sandbox(self) -> None:
        called = False

        def factory(**kwargs):
            nonlocal called
            called = True
            return _FakeLuxorSandbox()

        res = asyncio.run(
            luxor_adapter.run_luxor_or_local_inspection(
                "http://127.0.0.1/admin",
                authorized=True,
                sandbox_factory=factory,
            )
        )
        self.assertFalse(called)
        self.assertFalse(res["report"]["ok"])
        self.assertEqual(res["execution"]["sandbox_status"], "blocked")

    def test_cleanup_on_failure_timeout_and_bad_output(self) -> None:
        for mode in ("cmd_fail", "timeout", "bad_json"):
            created: list[_FakeLuxorSandbox] = []

            def factory(**kwargs):
                sb = _FakeLuxorSandbox(mode=mode)
                created.append(sb)
                return sb

            with patch("luxor_adapter.validate_public_url", return_value=("https://example.com/", ["93.184.216.34"])), \
                 patch("luxor_adapter.inspect_website", return_value={"ok": False, "error": "offline fallback", "findings": [], "summary": {"total": 0, "passed": 0, "failed": 0, "warning": 0, "unverified": 0, "not_applicable": 0, "denominator": 0, "pass_percentage": 0.0}}):
                res = asyncio.run(
                    luxor_adapter.run_luxor_or_local_inspection(
                        "https://example.com/",
                        authorized=True,
                        sandbox_factory=factory,
                    )
                )
            self.assertTrue(created[0].closed, f"Sandbox was not closed for mode={mode}")
            self.assertEqual(res["execution"]["cleanup_status"], "closed")
            self.assertEqual(res["execution"]["provider"], "local-ssrf-sandbox")


class UnifiedWorkflowTests(unittest.TestCase):
    def test_complete_luxor_to_deterministic_repair_workflow(self) -> None:
        with patch("luxor_adapter.validate_public_url", return_value=("https://example.com/", ["93.184.216.34"])):
            report = asyncio.run(
                run_shipshield_workflow(
                    "https://example.com/",
                    authorized=True,
                    sandbox_factory=lambda **kw: _FakeLuxorSandbox(mode="ok"),
                )
            )
        self.assertTrue(report["ok"])
        self.assertEqual(report["execution"]["provider"], "luxor-mock")
        self.assertEqual(report["repairs"]["provider"], "deterministic-template")
        self.assertGreater(len(report["repairs"]["referenced_check_ids"]), 0)
        self.assertIn("Fix these verified launch issues", report["repairs"]["repair_prompt"])


if __name__ == "__main__":
    unittest.main()
