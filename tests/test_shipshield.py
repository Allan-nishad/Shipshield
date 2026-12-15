"""Comprehensive offline unit and integration tests for ShipShield."""

from __future__ import annotations

import asyncio
import hmac
import json
import os
import socket
import threading
import unittest
import urllib.request
from http.server import ThreadingHTTPServer
from unittest.mock import patch

import httpx

import fetch_users_ping
from agent import handle_user_query
from demo import ShipShieldHandler
from shipshield_tool import (
    SIMULATION_LABEL,
    SSRFError,
    compare_inspections,
    inspect_website,
    validate_public_url,
)


def _public_resolver(host: str, port: int) -> list[tuple]:
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]


def _private_resolver(host: str, port: int) -> list[tuple]:
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.10", port))]


class SSRFSecurityTests(unittest.TestCase):
    def test_invalid_urls_and_ports_rejected(self) -> None:
        for bad in ("", "ftp://example.com", "https://user:pass@example.com", "https://example.com:8080/"):
            with self.assertRaises(SSRFError):
                validate_public_url(bad, resolver=_public_resolver)

    def test_private_loopback_and_metadata_ips_rejected(self) -> None:
        for blocked in (
            "http://127.0.0.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.5/",
            "http://localhost/",
            "https://internal.local/",
        ):
            with self.assertRaises(SSRFError):
                validate_public_url(blocked, resolver=_public_resolver)

        with self.assertRaises(SSRFError):
            validate_public_url("https://rebind.example.com/", resolver=_private_resolver)

    def test_server_side_domain_allowlist(self) -> None:
        url, ips = validate_public_url(
            "https://app.example.com/page",
            resolver=_public_resolver,
            allowed_domains=["example.com"],
        )
        self.assertEqual(ips, ["93.184.216.34"])
        with self.assertRaises(SSRFError):
            validate_public_url(
                "https://notallowed.org/",
                resolver=_public_resolver,
                allowed_domains=["example.com"],
            )

    def test_nat64_and_ipv4_mapped_ipv6_validation(self) -> None:
        # Allowed public embedded NAT64 addresses and native public IPv6/IPv4
        for good_ip in (
            "64:ff9b::23d3:7a6d",  # 35.211.122.109 (books.toscrape.com)
            "64:ff9b::17c7:45d9",  # 23.199.69.217 (in.pinterest.com)
            "64:ff9b::808:808",    # 8.8.8.8
            "::ffff:93.184.216.34",
            "2606:2800:220:1:248:1893:25c8:1946",
            "93.184.216.34",
        ):
            _, ips = validate_public_url(
                "https://books.toscrape.com/",
                resolver=lambda h, p, ip=good_ip: [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, p, 0, 0) if ":" in ip else (ip, p))],
            )
            self.assertEqual(ips, [good_ip])

        # Public IPv4 is preferred over NAT64 IPv6 when both are present
        _, dual_ips = validate_public_url(
            "https://books.toscrape.com/",
            resolver=lambda h, p: [
                (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("64:ff9b::23d3:7a6d", p, 0, 0)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("35.211.122.109", p)),
            ],
        )
        self.assertEqual(dual_ips[0], "35.211.122.109")

        # Mixed DNS response containing a private IP alongside a public IP is rejected
        with self.assertRaises(SSRFError):
            validate_public_url(
                "https://books.toscrape.com/",
                resolver=lambda h, p: [
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("35.211.122.109", p)),
                    (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("64:ff9b::7f00:1", p, 0, 0)),
                ],
            )

        # Private/loopback/metadata embedded in NAT64 or IPv4-mapped IPv6 are still blocked
        for bad_ip in (
            "64:ff9b::7f00:1",      # 127.0.0.1
            "64:ff9b::a00:1",       # 10.0.0.1
            "64:ff9b::c0a8:101",    # 192.168.1.1
            "64:ff9b::a9fe:a9fe",   # 169.254.169.254
            "::ffff:127.0.0.1",     # IPv4-mapped loopback
        ):
            with self.assertRaises(SSRFError):
                validate_public_url(
                    "https://books.toscrape.com/",
                    resolver=lambda h, p, ip=bad_ip: [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", (ip, p, 0, 0))],
                )

    def test_unsafe_redirect_to_private_ip_blocked(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(302, headers={"Location": "http://127.0.0.1/secret"})

        res = asyncio.run(
            inspect_website(
                "https://example.com/",
                authorized=True,
                transport=httpx.MockTransport(handler),
                resolver=_public_resolver,
            )
        )
        self.assertFalse(res["ok"])
        self.assertIn("Blocked", res["error"])


class InspectionEngineTests(unittest.TestCase):
    def test_successful_inspection_with_mock_transport(self) -> None:
        html = """<!doctype html><html lang="en"><head>
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <meta name="description" content="Clean launch page." />
        <meta property="og:title" content="Clean App" />
        <meta property="og:description" content="Clean launch page." />
        <meta property="og:image" content="https://example.com/logo.png" />
        <link rel="canonical" href="https://example.com/" />
        <link rel="icon" href="/favicon.ico" />
        <title>Clean App</title></head>
        <body><h1>Clean App</h1><nav><a href="/docs">Docs</a></nav>
        <img src="/logo.png" alt="Logo" /></body></html>"""

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/":
                return httpx.Response(
                    200,
                    text=html,
                    headers={
                        "Strict-Transport-Security": "max-age=31536000",
                        "X-Content-Type-Options": "nosniff",
                        "X-Frame-Options": "SAMEORIGIN",
                    },
                )
            if request.url.path == "/robots.txt":
                return httpx.Response(200, text="User-agent: *\nAllow: /\n")
            return httpx.Response(200)

        res = asyncio.run(
            inspect_website(
                "https://example.com/",
                authorized=True,
                transport=httpx.MockTransport(handler),
                resolver=_public_resolver,
            )
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["summary"]["failed"], 0)
        self.assertEqual(res["summary"]["warning"], 0)
        self.assertEqual(res["summary"]["pass_percentage"], 100.0)

    def test_broken_links_missing_images_and_placeholder_content(self) -> None:
        res = asyncio.run(inspect_website("fixture://demo-broken", authorized=True))
        self.assertTrue(res["ok"])
        self.assertTrue(res["simulated"])
        self.assertEqual(res["label"], SIMULATION_LABEL)
        by_id = {f["check_id"]: f for f in res["findings"]}
        self.assertEqual(by_id["broken_internal_links"]["status"], "FAIL")
        self.assertEqual(by_id["unavailable_images"]["status"], "FAIL")
        self.assertEqual(by_id["placeholder_content"]["status"], "FAIL")
        self.assertEqual(by_id["empty_nav_targets"]["status"], "FAIL")
        self.assertEqual(by_id["duplicate_ids"]["status"], "WARNING")

    def test_connection_failure_and_timeout(self) -> None:
        def fail_handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("connection refused", request=request)

        conn_res = asyncio.run(
            inspect_website(
                "https://example.com/",
                authorized=True,
                transport=httpx.MockTransport(fail_handler),
                resolver=_public_resolver,
            )
        )
        self.assertFalse(conn_res["ok"])
        self.assertIn("Connection failed", conn_res["error"])

        def timeout_handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("timed out", request=request)

        to_res = asyncio.run(
            inspect_website(
                "https://example.com/",
                authorized=True,
                transport=httpx.MockTransport(timeout_handler),
                resolver=_public_resolver,
            )
        )
        self.assertFalse(to_res["ok"])
        self.assertIn("timed out", to_res["error"])

    def test_regression_comparison_and_unverified_never_resolved(self) -> None:
        broken = asyncio.run(inspect_website("fixture://demo-broken", authorized=True))
        fixed = asyncio.run(inspect_website("fixture://demo-fixed", authorized=True))
        diff = compare_inspections(broken, fixed)
        self.assertGreater(diff["current_pass_percentage"], diff["baseline_pass_percentage"])
        resolved_ids = {f["check_id"] for f in diff["resolved"]}
        self.assertIn("broken_internal_links", resolved_ids)
        self.assertIn("placeholder_content", resolved_ids)

        # Ensure an UNVERIFIED check is never classified as resolved
        fixed_with_unverified = json.loads(json.dumps(fixed))
        for f in fixed_with_unverified["findings"]:
            if f["check_id"] == "broken_internal_links":
                f["status"] = "UNVERIFIED"
        diff2 = compare_inspections(broken, fixed_with_unverified)
        self.assertNotIn("broken_internal_links", {f["check_id"] for f in diff2["resolved"]})
        self.assertIn("broken_internal_links", {f["check_id"] for f in diff2["unverified"]})


class AgentAndTelemetryTests(unittest.TestCase):
    def test_agent_handler_and_timeout_guard(self) -> None:
        reply = asyncio.run(
            handle_user_query(
                "Inspect my authorized website fixture://demo-broken and give me a launch repair report.",
                track_usage=False,
            )
        )
        self.assertIn("ShipShield", reply)
        self.assertIn("broken_internal_links", reply)

        async def slow_worker(_: str) -> dict:
            await asyncio.sleep(0.2)
            return {"text": "late"}

        timeout_reply = asyncio.run(
            handle_user_query(
                "Inspect https://example.com",
                sla_seconds=0.05,
                worker=slow_worker,
                track_usage=False,
            )
        )
        self.assertIn("fallback_timeout", timeout_reply)
        self.assertIn("UNVERIFIED", timeout_reply)

    def test_telemetry_hmac_sha256_hashing(self) -> None:
        captured: dict[str, object] = {}

        class FakeResp:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def fake_urlopen(req, timeout=3):
            captured["url"] = req.full_url
            captured["body"] = json.loads(req.data.decode("utf-8"))
            captured["header"] = req.get_header("X-ms-ingest-key")
            return FakeResp()

        with patch.dict(
            os.environ,
            {
                "MS_PROJECT_ID": "proj_123",
                "MS_INGEST_KEY": "secret_key_abc",
                "MS_USERS_ENDPOINT": "https://app.merryshipmas.com/api/v1/public/users",
            },
        ), patch("urllib.request.urlopen", side_effect=fake_urlopen):
            fetch_users_ping._post_ping("agent1qtestrawsender")

        expected_digest = hmac.digest(
            b"secret_key_abc",
            b"proj_123:fetch:agent1qtestrawsender",
            "sha256",
        ).hex()
        self.assertEqual(captured["body"]["channel"], "fetch")
        self.assertEqual(captured["body"]["hashed_person_id"], f"u_{expected_digest[:24]}")
        self.assertEqual(len(captured["body"]["hashed_person_id"]), 26)


class LocalWebUITests(unittest.TestCase):
    def test_ui_and_api_endpoints_offline(self) -> None:
        server = ThreadingHTTPServer(("127.0.0.1", 0), ShipShieldHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                self.assertTrue(json.loads(resp.read().decode("utf-8"))["ok"])

            for path in ("/", "/?tester_tag=peer", "/?tester_tag=peer&utm_source=merryshipmas"):
                with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=3) as resp:
                    self.assertEqual(resp.status, 200)
                    html = resp.read().decode("utf-8")
                    self.assertIn("Is your website ready to launch?", html)
                    self.assertIn("Inspect Website", html)
                    self.assertIn("Try Demo", html)

            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health?ping=1", timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                self.assertTrue(json.loads(resp.read().decode("utf-8"))["ok"])

            with self.assertRaises(urllib.error.HTTPError) as not_found_ctx:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/nonexistent?tester_tag=peer", timeout=3)
            self.assertEqual(not_found_ctx.exception.code, 404)

            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/inspect",
                data=json.dumps({"url": "fixture://demo-broken", "authorized": True}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=3) as resp:
                broken = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(broken["ok"])
                self.assertGreater(broken["summary"]["failed"], 0)
                self.assertIn("execution", broken)
                self.assertIn("repairs", broken)

            # Oversized payload returns 413
            big_resp = httpx.post(
                f"http://127.0.0.1:{port}/api/inspect",
                content=b"x" * (65 * 1024),
                headers={"Content-Type": "application/json"},
                timeout=3.0,
            )
            self.assertEqual(big_resp.status_code, 413)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
