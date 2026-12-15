"""
Single-command local & production server for ShipShield.

Run:
    python demo.py
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import threading
import time
import webbrowser
from collections import defaultdict, deque
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit
from urllib.parse import urlsplit
from urllib.parse import urlsplit

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass

from controller import run_shipshield_workflow
from shipshield_tool import compare_inspections, generate_repair_prompt

STATIC_INDEX = Path(__file__).parent / "static" / "index.html"
MAX_REQUEST_BODY_BYTES = 64 * 1024
RATE_LIMIT_REQUESTS = int(os.getenv("SHIPSHIELD_RATE_LIMIT", "10"))
RATE_LIMIT_WINDOW_SECONDS = 60.0
MAX_CONCURRENT_INSPECTIONS = 4

_INSPECT_SEM = threading.Semaphore(MAX_CONCURRENT_INSPECTIONS)
_RATE_LOCK = threading.Lock()
_RATE_BUCKETS: dict[str, deque[float]] = defaultdict(deque)


def _check_rate_limit(client_ip: str) -> bool:
    """Return True if request is allowed, False if rate limit exceeded."""
    now = time.monotonic()
    with _RATE_LOCK:
        bucket = _RATE_BUCKETS[client_ip]
        while bucket and now - bucket[0] > RATE_LIMIT_WINDOW_SECONDS:
            bucket.popleft()
        if len(bucket) >= RATE_LIMIT_REQUESTS:
            return False
        bucket.append(now)
        return True


class ShipShieldHandler(BaseHTTPRequestHandler):
    def _send_json(self, payload: dict, status: int = HTTPStatus.OK) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self) -> None:
        route = urlsplit(self.path).path
        if route == "/health":
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
            return
        if route not in ("/", "/index.html"):
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        body = STATIC_INDEX.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()

    def do_GET(self) -> None:
        route = urlsplit(self.path).path
        if route == "/health":
            self._send_json({"ok": True, "service": "shipshield", "status": "healthy"})
            return
        if route not in ("/", "/index.html"):
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        body = STATIC_INDEX.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        route = urlsplit(self.path).path
        length = int(self.headers.get("Content-Length", "0"))
        if length > MAX_REQUEST_BODY_BYTES:
            if length <= 256 * 1024:
                self.rfile.read(length)
            self.close_connection = True
            self._send_json(
                {"ok": False, "error": "Request body exceeds 64 KB limit."},
                status=HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
            )
            return
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            data = json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError:
            self._send_json({"ok": False, "error": "Invalid JSON"}, status=HTTPStatus.BAD_REQUEST)
            return

        if route == "/api/inspect":
            client_ip = self.client_address[0] if self.client_address else "unknown"
            if not _check_rate_limit(client_ip):
                self._send_json(
                    {"ok": False, "error": "Rate limit exceeded. Try again in a minute."},
                    status=HTTPStatus.TOO_MANY_REQUESTS,
                )
                return

            if not _INSPECT_SEM.acquire(blocking=False):
                self._send_json(
                    {"ok": False, "error": "Server busy with concurrent inspections. Retry shortly."},
                    status=HTTPStatus.SERVICE_UNAVAILABLE,
                )
                return
            try:
                url = str(data.get("url", "")).strip()
                authorized = bool(data.get("authorized", False))
                result = asyncio.run(run_shipshield_workflow(url, authorized=authorized))
                self._send_json(result)
            finally:
                _INSPECT_SEM.release()
            return

        if route == "/api/compare":
            baseline = data.get("baseline") or {}
            current = data.get("current") or {}
            self._send_json(compare_inspections(baseline, current))
            return

        if route == "/api/repair-prompt":
            report = data.get("report") or {}
            prompt = (report.get("repairs") or {}).get("repair_prompt") or generate_repair_prompt(report)
            self._send_json({"ok": True, "prompt": prompt})
            return

        self.send_error(HTTPStatus.NOT_FOUND)

    def log_message(self, format: str, *args) -> None:
        return


def main() -> None:
    default_port = int(os.getenv("PORT", "8765"))
    default_host = os.getenv("HOST", "0.0.0.0")

    parser = argparse.ArgumentParser(description="Run the ShipShield web application")
    parser.add_argument("--host", type=str, default=default_host, help="Bind host (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=default_port, help="Bind port (default: PORT env or 8765)")
    parser.add_argument("--no-browser", action="store_true", help="Do not auto-open browser")
    args = parser.parse_args()

    server = ThreadingHTTPServer((args.host, args.port), ShipShieldHandler)
    display_host = "127.0.0.1" if args.host == "0.0.0.0" else args.host
    url = f"http://{display_host}:{args.port}/"
    print(f"ShipShield listening on {args.host}:{args.port} (local UI: {url})")
    print("Press Ctrl+C to stop.")
    if not args.no_browser and not os.getenv("PORT"):
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
        server.server_close()


if __name__ == "__main__":
    main()
