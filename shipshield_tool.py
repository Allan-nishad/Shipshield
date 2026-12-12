"""
ShipShield — Deterministic Website Launch Inspection & Repair Verification Engine.

Performs static HTML inspection and bounded HTTP resource checks using HTTPX + stdlib html.parser.
Never claims browser/JS/DOM/mobile layout execution when only static HTML inspection is performed.
"""

from __future__ import annotations

import asyncio
import http.client
import ipaddress
import os
import re
import socket
import ssl
import time
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Any, Callable
from urllib.parse import urljoin, urlparse, urlunparse

try:
    import httpx
    _TIMEOUT_EXCS: tuple[type[BaseException], ...] = (TimeoutError, httpx.TimeoutException)
    _HTTP_EXCS: tuple[type[BaseException], ...] = (OSError, http.client.HTTPException, httpx.HTTPError)
except ImportError:  # Minimal Linux sandboxes without httpx installed
    httpx = None  # type: ignore[assignment]
    _TIMEOUT_EXCS = (TimeoutError,)
    _HTTP_EXCS = (OSError, http.client.HTTPException)

MAX_HTML_BYTES = 512 * 1024
MAX_REDIRECTS = 3
MAX_INTERNAL_LINKS = 5
MAX_IMAGES = 5
REQUEST_TIMEOUT = httpx.Timeout(4.0, connect=3.0) if httpx is not None else 4.0
ALLOWED_PORTS = {None, 80, 443}
ALLOWED_SCHEMES = {"http", "https"}

SIMULATION_LABEL = "[SIMULATED DEMO FIXTURE]"

PLACEHOLDER_PATTERNS = [
    re.compile(r"\blorem ipsum\b", re.IGNORECASE),
    re.compile(r"\bcoming soon\b", re.IGNORECASE),
    re.compile(r"\bunder construction\b", re.IGNORECASE),
    re.compile(r"\bplaceholder\b", re.IGNORECASE),
    re.compile(r"\bTODO\b"),
    re.compile(r"\bTBD\b"),
]

# Controlled HTML fixtures for Inspect -> Repair -> Verify demonstration.
# Findings and scores are computed by running the real parser and check engine over these HTML strings.
DEMO_FIXTURES: dict[str, dict[str, Any]] = {
    "fixture://demo-broken": {
        "url": "https://demo-launch.shipshield.local/broken",
        "scheme": "http",
        "status_code": 200,
        "html": """<!doctype html>
<html>
<head>
  <title></title>
</head>
<body>
  <header>
    <nav id="main-nav">
      <a href="#">Home</a>
      <a href="">Pricing</a>
      <a href="/features">Features</a>
      <a href="/missing-page">Docs</a>
    </nav>
  </header>
  <main>
    <h1 id="hero-title">Acme AI — Coming Soon</h1>
    <p id="hero-title">Lorem ipsum dolor sit amet, placeholder launch copy.</p>
    <img src="/assets/hero.png" />
    <img src="/assets/broken-diagram.png" alt="Architecture diagram" />
  </main>
</body>
</html>""",
        "resources": {
            "https://demo-launch.shipshield.local/features": 200,
            "https://demo-launch.shipshield.local/missing-page": 404,
            "https://demo-launch.shipshield.local/assets/hero.png": 200,
            "https://demo-launch.shipshield.local/assets/broken-diagram.png": 404,
        },
    },
    "fixture://demo-fixed": {
        "url": "https://demo-launch.shipshield.local/fixed",
        "scheme": "https",
        "status_code": 200,
        "headers": {
            "strict-transport-security": "max-age=31536000; includeSubDomains",
            "x-content-type-options": "nosniff",
            "x-frame-options": "SAMEORIGIN",
        },
        "robots_txt": "User-agent: *\nAllow: /\n",
        "html": """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Acme AI — Automated Release Verification</title>
  <meta name="description" content="Verify your web app before launch with automated HTML, link, and asset checks." />
  <meta property="og:title" content="Acme AI — Automated Release Verification" />
  <meta property="og:description" content="Verify your web app before launch with automated HTML, link, and asset checks." />
  <meta property="og:image" content="https://demo-launch.shipshield.local/assets/hero.png" />
  <link rel="canonical" href="https://demo-launch.shipshield.local/fixed" />
  <link rel="icon" href="/favicon.ico" />
</head>
<body>
  <header>
    <nav id="main-nav">
      <a href="/home">Home</a>
      <a href="/pricing">Pricing</a>
      <a href="/features">Features</a>
      <a href="/docs">Docs</a>
    </nav>
  </header>
  <main>
    <h1 id="hero-title">Acme AI — Ready for Production</h1>
    <p id="hero-subtitle">Automated pre-launch checks for every deployment.</p>
    <img src="/assets/hero.png" alt="Acme AI dashboard preview" />
    <img src="/assets/diagram.png" alt="Architecture diagram" />
  </main>
</body>
</html>""",
        "resources": {
            "https://demo-launch.shipshield.local/home": 200,
            "https://demo-launch.shipshield.local/pricing": 200,
            "https://demo-launch.shipshield.local/features": 200,
            "https://demo-launch.shipshield.local/docs": 200,
            "https://demo-launch.shipshield.local/assets/hero.png": 200,
            "https://demo-launch.shipshield.local/assets/diagram.png": 200,
        },
    },
}


class SSRFError(ValueError):
    """Raised when a target URL or redirect violates SSRF safety rules."""


class _HTMLInspectorParser(HTMLParser):
    """Lightweight deterministic HTML parser extracting launch-critical signals."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.html_lang: str | None = None
        self.in_title = False
        self.title_parts: list[str] = []
        self.meta_description: str | None = None
        self.viewport: str | None = None
        self.og_tags: dict[str, str] = {}
        self.canonical_url: str | None = None
        self.favicon_url: str | None = None
        self.h1_count = 0
        self.insecure_assets: list[str] = []
        self.links: list[dict[str, Any]] = []
        self.images: list[dict[str, Any]] = []
        self.ids: list[str] = []
        self.text_chunks: list[str] = []
        self._nav_depth = 0
        self._skip_text_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v if v is not None else "") for k, v in attrs}

        if "id" in attr_map and attr_map["id"].strip():
            self.ids.append(attr_map["id"].strip())

        if t == "html":
            lang = attr_map.get("lang", "").strip()
            if lang:
                self.html_lang = lang
        elif t == "title":
            self.in_title = True
        elif t == "h1":
            self.h1_count += 1
        elif t == "meta":
            name = attr_map.get("name", "").strip().lower()
            prop = attr_map.get("property", "").strip().lower()
            content = attr_map.get("content", "").strip()
            if name == "description" and self.meta_description is None:
                self.meta_description = content
            elif name == "viewport" and self.viewport is None:
                self.viewport = content
            if prop in ("og:title", "og:description", "og:image") and content:
                self.og_tags[prop] = content
        elif t == "link":
            rel = attr_map.get("rel", "").strip().lower().split()
            href = attr_map.get("href", "").strip()
            if "canonical" in rel and href and self.canonical_url is None:
                self.canonical_url = href
            if ("icon" in rel or "apple-touch-icon" in rel) and href and self.favicon_url is None:
                self.favicon_url = href
            if "stylesheet" in rel and href.lower().startswith("http://"):
                self.insecure_assets.append(href)
        elif t == "nav":
            self._nav_depth += 1
        elif t == "a":
            href = attr_map.get("href")
            self.links.append({"href": href, "in_nav": self._nav_depth > 0})
        elif t == "img":
            src = attr_map.get("src", "").strip()
            if src.lower().startswith("http://"):
                self.insecure_assets.append(src)
            self.images.append({"src": src, "alt": attr_map.get("alt")})
        elif t in ("script", "iframe"):
            src = attr_map.get("src", "").strip()
            if src.lower().startswith("http://"):
                self.insecure_assets.append(src)
            if t == "script":
                self._skip_text_depth += 1
        elif t == "style":
            self._skip_text_depth += 1

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self.in_title = False
        elif t == "nav" and self._nav_depth > 0:
            self._nav_depth -= 1
        elif t in ("script", "style") and self._skip_text_depth > 0:
            self._skip_text_depth -= 1

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title_parts.append(data)
        elif self._skip_text_depth == 0 and data.strip():
            self.text_chunks.append(data.strip())


_NAT64_WELL_KNOWN_PREFIX = ipaddress.IPv6Network("64:ff9b::/96")
_CGNAT_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")


def _is_blocked_ip(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return _is_blocked_ip(str(ip.ipv4_mapped))
        if ip in _NAT64_WELL_KNOWN_PREFIX:
            embedded_v4 = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
            return _is_blocked_ip(str(embedded_v4))
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True
    if isinstance(ip, ipaddress.IPv4Address):
        if ip in _CGNAT_NETWORK:
            return True
        if str(ip) == "169.254.169.254":
            return True
    return False


def get_allowed_domains(env: dict[str, str] | None = None) -> list[str]:
    """Return configured server-side domain allowlist (lowercase hostnames)."""
    source = os.environ if env is None else env
    raw = source.get("SHIPSHIELD_ALLOWED_DOMAINS", "").strip()
    if not raw:
        return []
    return [d.strip().lower().lstrip(".") for d in raw.split(",") if d.strip()]


def _host_in_allowlist(hostname: str, allowlist: list[str]) -> bool:
    for allowed in allowlist:
        if hostname == allowed or hostname.endswith(f".{allowed}"):
            return True
    return False


def validate_public_url(
    raw_url: str,
    *,
    resolver: Callable[[str, int], list[tuple]] | None = None,
    allowed_domains: list[str] | None = None,
) -> tuple[str, list[str]]:
    """
    Validate URL scheme, port, credentials, optional domain allowlist, and resolved IP addresses against SSRF.
    Returns (normalized_url, resolved_ips).
    """
    cleaned = (raw_url or "").strip()
    if not cleaned:
        raise SSRFError("URL is required.")

    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in ALLOWED_SCHEMES:
        raise SSRFError(f"Unsupported protocol '{parsed.scheme or 'none'}'. Only http and https are allowed.")
    if parsed.username or parsed.password:
        raise SSRFError("URLs containing embedded credentials are not allowed.")
    if not parsed.hostname:
        raise SSRFError("URL must include a valid hostname.")
    if parsed.port not in ALLOWED_PORTS:
        raise SSRFError(f"Port {parsed.port} is not allowed. Only ports 80 and 443 are permitted.")

    hostname = parsed.hostname.lower().strip(".")
    if hostname in ("localhost", "localhost.localdomain") or hostname.endswith(".local") or hostname.endswith(".internal"):
        raise SSRFError(f"Blocked internal/local hostname '{hostname}'.")

    allowlist = get_allowed_domains() if allowed_domains is None else allowed_domains
    if allowlist and not _host_in_allowlist(hostname, allowlist):
        raise SSRFError(f"Hostname '{hostname}' is not in the server-side SHIPSHIELD_ALLOWED_DOMAINS allowlist.")

    # Direct IP literal check
    is_ip_literal = False
    try:
        ipaddress.ip_address(hostname)
        is_ip_literal = True
    except ValueError:
        is_ip_literal = False

    if is_ip_literal:
        if _is_blocked_ip(hostname):
            raise SSRFError(f"Blocked private or reserved IP address '{hostname}'.")
        return cleaned, [hostname]

    lookup = resolver or (lambda h, p: socket.getaddrinfo(h, p, type=socket.SOCK_STREAM))
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    try:
        infos = lookup(hostname, port)
    except socket.gaierror as exc:
        raise SSRFError(f"DNS resolution failed for '{hostname}': {exc}") from exc

    resolved_ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        ip_str = sockaddr[0].split("%")[0]
        if _is_blocked_ip(ip_str):
            raise SSRFError(f"Blocked target IP '{ip_str}' resolved for '{hostname}'.")
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)

    if not resolved_ips:
        raise SSRFError(f"No public IP addresses resolved for '{hostname}'.")

    # Prefer validated public IPv4 > native public IPv6 > NAT64 IPv6
    def _ip_preference(ip_s: str) -> int:
        addr = ipaddress.ip_address(ip_s)
        if isinstance(addr, ipaddress.IPv4Address):
            return 0
        if addr in _NAT64_WELL_KNOWN_PREFIX:
            return 2
        return 1

    resolved_ips.sort(key=_ip_preference)
    return cleaned, resolved_ips


def _make_finding(
    *,
    check_id: str,
    category: str,
    status: str,
    severity: str,
    resource: str,
    evidence: str,
    fix: str,
) -> dict[str, str]:
    return {
        "check_id": check_id,
        "category": category,
        "status": status,
        "severity": severity,
        "resource": resource,
        "evidence": evidence,
        "fix": fix,
    }


def compute_summary(findings: list[dict[str, str]]) -> dict[str, Any]:
    passed = sum(1 for f in findings if f["status"] == "PASS")
    failed = sum(1 for f in findings if f["status"] == "FAIL")
    warning = sum(1 for f in findings if f["status"] == "WARNING")
    unverified = sum(1 for f in findings if f["status"] == "UNVERIFIED")
    not_applicable = sum(1 for f in findings if f["status"] == "NOT_APPLICABLE")
    denominator = passed + failed + warning
    pass_rate = round((passed / denominator) * 100, 1) if denominator > 0 else 0.0
    return {
        "total": len(findings),
        "passed": passed,
        "failed": failed,
        "warning": warning,
        "unverified": unverified,
        "not_applicable": not_applicable,
        "denominator": denominator,
        "pass_percentage": pass_rate,
    }


def _evaluate_html_checks(
    *,
    final_url: str,
    scheme: str,
    status_code: int,
    html: str,
    link_results: list[dict[str, Any]],
    image_results: list[dict[str, Any]],
    response_headers: dict[str, str] | None = None,
    robots_info: dict[str, Any] | None = None,
    links_unverified_reason: str | None = None,
    images_unverified_reason: str | None = None,
) -> list[dict[str, str]]:
    parser = _HTMLInspectorParser()
    parser.feed(html)
    parser.close()

    findings: list[dict[str, str]] = []

    # 1. Website availability
    findings.append(
        _make_finding(
            check_id="availability",
            category="Availability & Transport",
            status="PASS" if status_code < 500 else "FAIL",
            severity="critical",
            resource=final_url,
            evidence=f"Server responded with HTTP {status_code}.",
            fix="Ensure the origin server is reachable and returning a 2xx/3xx response." if status_code >= 500 else "No action needed.",
        )
    )

    # 2. HTTP response status
    findings.append(
        _make_finding(
            check_id="http_status",
            category="Availability & Transport",
            status="PASS" if 200 <= status_code < 400 else "FAIL",
            severity="critical",
            resource=final_url,
            evidence=f"HTTP status code is {status_code}.",
            fix="Return HTTP 200 OK for the landing page." if status_code >= 400 else "No action needed.",
        )
    )

    # 3. HTTPS usage
    is_https = scheme.lower() == "https"
    findings.append(
        _make_finding(
            check_id="https_usage",
            category="Security & Transport",
            status="PASS" if is_https else "FAIL",
            severity="high",
            resource=final_url,
            evidence=f"Target scheme is '{scheme}'.",
            fix="Serve the site over HTTPS and redirect HTTP traffic to HTTPS." if not is_https else "No action needed.",
        )
    )

    # 4. Page title
    title = "".join(parser.title_parts).strip()
    findings.append(
        _make_finding(
            check_id="page_title",
            category="Metadata & SEO",
            status="PASS" if title else "FAIL",
            severity="high",
            resource=final_url,
            evidence=f"Title: '{title}'" if title else "Empty or missing <title> element.",
            fix="Add a concise, descriptive <title> inside <head>." if not title else "No action needed.",
        )
    )

    # 5. Meta description
    desc = (parser.meta_description or "").strip()
    findings.append(
        _make_finding(
            check_id="meta_description",
            category="Metadata & SEO",
            status="PASS" if desc else "WARNING",
            severity="medium",
            resource=final_url,
            evidence=f"Meta description ({len(desc)} chars): '{desc[:90]}'" if desc else "Missing <meta name='description'>.",
            fix="Add <meta name='description' content='...'> for search and link previews." if not desc else "No action needed.",
        )
    )

    # 6. Viewport metadata
    vp = (parser.viewport or "").strip()
    findings.append(
        _make_finding(
            check_id="viewport_meta",
            category="Metadata & SEO",
            status="PASS" if vp else "FAIL",
            severity="high",
            resource=final_url,
            evidence=f"Viewport: '{vp}'" if vp else "Missing <meta name='viewport'>.",
            fix="Add <meta name='viewport' content='width=device-width, initial-scale=1' />." if not vp else "No action needed.",
        )
    )

    # 7. Broken internal links (max 5)
    if links_unverified_reason:
        findings.append(
            _make_finding(
                check_id="broken_internal_links",
                category="Links & Navigation",
                status="UNVERIFIED",
                severity="high",
                resource=final_url,
                evidence=links_unverified_reason,
                fix="Re-run inspection with a full timeout budget to verify internal links.",
            )
        )
    elif not link_results:
        findings.append(
            _make_finding(
                check_id="broken_internal_links",
                category="Links & Navigation",
                status="NOT_APPLICABLE",
                severity="low",
                resource=final_url,
                evidence="No internal HTTP(S) links found in static HTML.",
                fix="No action needed.",
            )
        )
    else:
        broken = [r for r in link_results if not r["ok"]]
        if broken:
            sample = "; ".join(f"{b['url']} ({b['detail']})" for b in broken[:3])
            findings.append(
                _make_finding(
                    check_id="broken_internal_links",
                    category="Links & Navigation",
                    status="FAIL",
                    severity="high",
                    resource=broken[0]["url"],
                    evidence=f"{len(broken)}/{len(link_results)} sampled internal links failed: {sample}",
                    fix="Fix or remove broken internal link targets so all navigation links return HTTP 2xx/3xx.",
                )
            )
        else:
            findings.append(
                _make_finding(
                    check_id="broken_internal_links",
                    category="Links & Navigation",
                    status="PASS",
                    severity="high",
                    resource=final_url,
                    evidence=f"All {len(link_results)} sampled internal links returned healthy status codes.",
                    fix="No action needed.",
                )
            )

    # 8. Unavailable image resources (max 5)
    if images_unverified_reason:
        findings.append(
            _make_finding(
                check_id="unavailable_images",
                category="Assets & Accessibility",
                status="UNVERIFIED",
                severity="high",
                resource=final_url,
                evidence=images_unverified_reason,
                fix="Re-run inspection with a full timeout budget to verify image assets.",
            )
        )
    elif not image_results:
        findings.append(
            _make_finding(
                check_id="unavailable_images",
                category="Assets & Accessibility",
                status="NOT_APPLICABLE",
                severity="low",
                resource=final_url,
                evidence="No <img> elements with src attributes found in static HTML.",
                fix="No action needed.",
            )
        )
    else:
        broken_imgs = [r for r in image_results if not r["ok"]]
        if broken_imgs:
            sample = "; ".join(f"{b['url']} ({b['detail']})" for b in broken_imgs[:3])
            findings.append(
                _make_finding(
                    check_id="unavailable_images",
                    category="Assets & Accessibility",
                    status="FAIL",
                    severity="high",
                    resource=broken_imgs[0]["url"],
                    evidence=f"{len(broken_imgs)}/{len(image_results)} sampled images failed: {sample}",
                    fix="Restore missing image files or update <img> src URLs to valid assets.",
                )
            )
        else:
            findings.append(
                _make_finding(
                    check_id="unavailable_images",
                    category="Assets & Accessibility",
                    status="PASS",
                    severity="high",
                    resource=final_url,
                    evidence=f"All {len(image_results)} sampled image assets loaded successfully.",
                    fix="No action needed.",
                )
            )

    # 9. Missing image alt attributes
    if not parser.images:
        findings.append(
            _make_finding(
                check_id="image_alt",
                category="Assets & Accessibility",
                status="NOT_APPLICABLE",
                severity="low",
                resource=final_url,
                evidence="No <img> elements found in static HTML.",
                fix="No action needed.",
            )
        )
    else:
        missing_alt = [img["src"] or "(inline)" for img in parser.images if not (img["alt"] or "").strip()]
        if missing_alt:
            findings.append(
                _make_finding(
                    check_id="image_alt",
                    category="Assets & Accessibility",
                    status="WARNING",
                    severity="medium",
                    resource=missing_alt[0],
                    evidence=f"{len(missing_alt)}/{len(parser.images)} images missing non-empty alt attributes: {', '.join(missing_alt[:3])}",
                    fix="Add descriptive alt attributes to all content <img> elements.",
                )
            )
        else:
            findings.append(
                _make_finding(
                    check_id="image_alt",
                    category="Assets & Accessibility",
                    status="PASS",
                    severity="medium",
                    resource=final_url,
                    evidence=f"All {len(parser.images)} <img> elements include alt attributes.",
                    fix="No action needed.",
                )
            )

    # 10. Placeholder content
    visible_text = " ".join(parser.text_chunks)
    matched_placeholders: list[str] = []
    for pat in PLACEHOLDER_PATTERNS:
        m = pat.search(visible_text)
        if m:
            matched_placeholders.append(m.group(0))
    findings.append(
        _make_finding(
            check_id="placeholder_content",
            category="Content Readiness",
            status="FAIL" if matched_placeholders else "PASS",
            severity="high",
            resource=final_url,
            evidence=f"Placeholder text detected: {', '.join(matched_placeholders)}" if matched_placeholders else "No common placeholder strings detected in visible HTML text.",
            fix="Replace all placeholder/WIP copy with final production content before launch." if matched_placeholders else "No action needed.",
        )
    )

    # 11. Empty navigation targets
    nav_links = [l for l in parser.links if l["in_nav"]]
    if not nav_links:
        findings.append(
            _make_finding(
                check_id="empty_nav_targets",
                category="Links & Navigation",
                status="NOT_APPLICABLE",
                severity="low",
                resource=final_url,
                evidence="No <nav> links found in static HTML.",
                fix="No action needed.",
            )
        )
    else:
        empty_nav = [
            l for l in nav_links
            if not (l["href"] or "").strip()
            or (l["href"] or "").strip() == "#"
            or (l["href"] or "").strip().lower().startswith("javascript:")
        ]
        findings.append(
            _make_finding(
                check_id="empty_nav_targets",
                category="Links & Navigation",
                status="FAIL" if empty_nav else "PASS",
                severity="high",
                resource=final_url,
                evidence=f"{len(empty_nav)}/{len(nav_links)} <nav> links have empty, '#', or javascript: href targets." if empty_nav else f"All {len(nav_links)} <nav> links point to concrete targets.",
                fix="Replace empty or '#' navigation links with real routes." if empty_nav else "No action needed.",
            )
        )

    # 12. Duplicate HTML IDs
    seen_ids: set[str] = set()
    dup_ids: list[str] = []
    for elem_id in parser.ids:
        if elem_id in seen_ids and elem_id not in dup_ids:
            dup_ids.append(elem_id)
        seen_ids.add(elem_id)
    findings.append(
        _make_finding(
            check_id="duplicate_ids",
            category="HTML Validity",
            status="WARNING" if dup_ids else "PASS",
            severity="medium",
            resource=final_url,
            evidence=f"Duplicate HTML id(s): {', '.join(dup_ids[:5])}" if dup_ids else "All HTML id attributes are unique.",
            fix="Ensure every HTML id attribute on the page is unique." if dup_ids else "No action needed.",
        )
    )

    # 13. Document language declaration
    findings.append(
        _make_finding(
            check_id="html_lang",
            category="Assets & Accessibility",
            status="PASS" if parser.html_lang else "WARNING",
            severity="medium",
            resource=final_url,
            evidence=f"Document language: <html lang='{parser.html_lang}'>" if parser.html_lang else "Missing lang attribute on <html> element.",
            fix="Add lang='en' (or your site's primary BCP-47 language code) to <html>." if not parser.html_lang else "No action needed.",
        )
    )

    # 14. Security Headers
    hdrs = {k.lower(): v for k, v in (response_headers or {}).items()}
    missing_sec: list[str] = []
    if is_https and "strict-transport-security" not in hdrs:
        missing_sec.append("Strict-Transport-Security")
    if "x-content-type-options" not in hdrs:
        missing_sec.append("X-Content-Type-Options")
    if "x-frame-options" not in hdrs and "frame-ancestors" not in hdrs.get("content-security-policy", "").lower():
        missing_sec.append("X-Frame-Options / CSP frame-ancestors")
    findings.append(
        _make_finding(
            check_id="security_headers",
            category="Security & Transport",
            status="WARNING" if missing_sec else "PASS",
            severity="medium",
            resource=final_url,
            evidence=f"Missing recommended security header(s): {', '.join(missing_sec)}" if missing_sec else "Core security headers (HSTS, nosniff, framing protection) are present.",
            fix="Configure Strict-Transport-Security, X-Content-Type-Options: nosniff, and X-Frame-Options (or CSP frame-ancestors) on your web server." if missing_sec else "No action needed.",
        )
    )

    # 15. Mixed Content
    if not is_https:
        findings.append(
            _make_finding(
                check_id="mixed_content",
                category="Security & Transport",
                status="NOT_APPLICABLE",
                severity="low",
                resource=final_url,
                evidence="Page is not served over HTTPS.",
                fix="Enable HTTPS first.",
            )
        )
    else:
        findings.append(
            _make_finding(
                check_id="mixed_content",
                category="Security & Transport",
                status="FAIL" if parser.insecure_assets else "PASS",
                severity="high",
                resource=parser.insecure_assets[0] if parser.insecure_assets else final_url,
                evidence=f"Found {len(parser.insecure_assets)} insecure http:// asset(s) on HTTPS page: {', '.join(parser.insecure_assets[:3])}" if parser.insecure_assets else "No insecure http:// scripts, stylesheets, frames, or images detected.",
                fix="Update all http:// asset URLs to https:// so browsers do not block mixed content." if parser.insecure_assets else "No action needed.",
            )
        )

    # 16. Open Graph / Social Sharing Metadata
    missing_og = [k for k in ("og:title", "og:description", "og:image") if k not in parser.og_tags]
    findings.append(
        _make_finding(
            check_id="social_meta",
            category="Metadata & SEO",
            status="WARNING" if missing_og else "PASS",
            severity="medium",
            resource=final_url,
            evidence=f"Missing Open Graph tag(s): {', '.join(missing_og)}" if missing_og else "Open Graph social preview tags (og:title, og:description, og:image) are configured.",
            fix="Add og:title, og:description, and og:image <meta property='...'> tags so shared links render rich previews." if missing_og else "No action needed.",
        )
    )

    # 17. Canonical URL
    findings.append(
        _make_finding(
            check_id="canonical_url",
            category="Metadata & SEO",
            status="PASS" if parser.canonical_url else "WARNING",
            severity="low",
            resource=final_url,
            evidence=f"Canonical URL: {parser.canonical_url}" if parser.canonical_url else "Missing <link rel='canonical'> tag.",
            fix="Add <link rel='canonical' href='...'> to prevent duplicate URL indexing." if not parser.canonical_url else "No action needed.",
        )
    )

    # 18. Favicon
    findings.append(
        _make_finding(
            check_id="favicon",
            category="Assets & Accessibility",
            status="PASS" if parser.favicon_url else "WARNING",
            severity="low",
            resource=final_url,
            evidence=f"Favicon declared: {parser.favicon_url}" if parser.favicon_url else "No <link rel='icon'> favicon declaration found in HTML.",
            fix="Add <link rel='icon' href='/favicon.ico'> in <head>." if not parser.favicon_url else "No action needed.",
        )
    )

    # 19. Heading Structure (H1)
    if parser.h1_count == 1:
        h_status, h_ev, h_fix = "PASS", "Page has exactly one primary <h1> heading.", "No action needed."
    elif parser.h1_count == 0:
        h_status, h_ev, h_fix = "WARNING", "No <h1> heading found in static HTML.", "Add a clear primary <h1> heading describing the page."
    else:
        h_status, h_ev, h_fix = "WARNING", f"Found {parser.h1_count} <h1> headings (recommended: 1).", "Keep a single primary <h1> and use <h2>–<h3> for subsections."
    findings.append(
        _make_finding(
            check_id="heading_structure",
            category="Content Readiness",
            status=h_status,
            severity="low",
            resource=final_url,
            evidence=h_ev,
            fix=h_fix,
        )
    )

    # 20. robots.txt Crawling Policy
    if robots_info is None:
        findings.append(
            _make_finding(
                check_id="robots_txt",
                category="Metadata & SEO",
                status="UNVERIFIED",
                severity="medium",
                resource=final_url,
                evidence="Could not verify /robots.txt.",
                fix="Ensure /robots.txt is reachable and does not block search indexing.",
            )
        )
    elif robots_info.get("disallow_all"):
        findings.append(
            _make_finding(
                check_id="robots_txt",
                category="Metadata & SEO",
                status="FAIL",
                severity="high",
                resource=robots_info.get("url", final_url),
                evidence="/robots.txt contains 'Disallow: /', blocking all search engines from indexing the site.",
                fix="Remove 'Disallow: /' from /robots.txt before launch unless intentionally blocking crawlers.",
            )
        )
    elif not robots_info.get("found"):
        findings.append(
            _make_finding(
                check_id="robots_txt",
                category="Metadata & SEO",
                status="WARNING",
                severity="low",
                resource=robots_info.get("url", final_url),
                evidence=f"/robots.txt returned {robots_info.get('detail', 'non-200')}.",
                fix="Serve a valid /robots.txt file (e.g. User-agent: * / Allow: /) and reference your sitemap.",
            )
        )
    else:
        findings.append(
            _make_finding(
                check_id="robots_txt",
                category="Metadata & SEO",
                status="PASS",
                severity="low",
                resource=robots_info.get("url", final_url),
                evidence="/robots.txt is reachable and allows crawling.",
                fix="No action needed.",
            )
        )

    return findings


def _collect_targets(base_url: str, html: str) -> tuple[list[str], list[str]]:
    parser = _HTMLInspectorParser()
    parser.feed(html)
    parser.close()

    base_host = (urlparse(base_url).hostname or "").lower()
    internal_links: list[str] = []
    for link in parser.links:
        href = (link["href"] or "").strip()
        if not href or href.startswith("#") or href.lower().startswith(("mailto:", "tel:", "javascript:")):
            continue
        abs_url = urljoin(base_url, href)
        parsed = urlparse(abs_url)
        if parsed.scheme.lower() in ALLOWED_SCHEMES and (parsed.hostname or "").lower() == base_host:
            if abs_url not in internal_links:
                internal_links.append(abs_url)
        if len(internal_links) >= MAX_INTERNAL_LINKS:
            break

    images: list[str] = []
    for img in parser.images:
        src = img["src"]
        if not src or src.startswith("data:"):
            continue
        abs_url = urljoin(base_url, src)
        if urlparse(abs_url).scheme.lower() in ALLOWED_SCHEMES and abs_url not in images:
            images.append(abs_url)
        if len(images) >= MAX_IMAGES:
            break

    return internal_links, images


@dataclass
class _StdlibResponse:
    status_code: int
    headers: dict[str, str]
    content: bytes
    encoding: str = "utf-8"


def _stdlib_request_sync(method: str, url: str, resolved_ip: str) -> _StdlibResponse:
    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    class _PinnedHTTPS(http.client.HTTPSConnection):
        def connect(self) -> None:
            sock = socket.create_connection((resolved_ip, self.port), self.timeout)
            ctx = ssl.create_default_context()
            self.sock = ctx.wrap_socket(sock, server_hostname=hostname)

    class _PinnedHTTP(http.client.HTTPConnection):
        def connect(self) -> None:
            self.sock = socket.create_connection((resolved_ip, self.port), self.timeout)

    conn_cls = _PinnedHTTPS if parsed.scheme.lower() == "https" else _PinnedHTTP
    conn = conn_cls(hostname, port=port, timeout=4.0)
    try:
        conn.request(
            method,
            path,
            headers={
                "Host": f"{hostname}:{parsed.port}" if parsed.port else hostname,
                "User-Agent": "ShipShield-Inspector/1.0 (+https://app.merryshipmas.com)",
                "Accept-Encoding": "identity",
            },
        )
        resp = conn.getresponse()
        body = resp.read(MAX_HTML_BYTES)
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        ctype = hdrs.get("content-type", "")
        enc = "utf-8"
        m = re.search(r"charset=([^\s;]+)", ctype, re.I)
        if m:
            enc = m.group(1).strip("\"'")
        return _StdlibResponse(status_code=resp.status, headers=hdrs, content=body, encoding=enc)
    finally:
        conn.close()


async def _pinned_request(
    client: Any,
    method: str,
    url: str,
    resolved_ip: str,
    *,
    pin_ip: bool,
) -> Any:
    """Perform a request pinned to the validated IP (preserving Host & TLS SNI) to prevent DNS rebinding."""
    if client is None:
        return await asyncio.to_thread(_stdlib_request_sync, method, url, resolved_ip)
    if not pin_ip:
        return await client.request(method, url, follow_redirects=False)

    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    ip_host = f"[{resolved_ip}]" if ":" in resolved_ip else resolved_ip
    netloc = f"{ip_host}:{parsed.port}" if parsed.port else ip_host
    pinned_url = urlunparse(parsed._replace(netloc=netloc))
    host_header = f"{hostname}:{parsed.port}" if parsed.port else hostname
    return await client.request(
        method,
        pinned_url,
        headers={"Host": host_header},
        extensions={"sni_hostname": hostname},
        follow_redirects=False,
    )


async def _safe_get_with_redirects(
    client: httpx.AsyncClient,
    url: str,
    *,
    resolver: Callable[[str, int], list[tuple]] | None = None,
    pin_ip: bool = False,
) -> tuple[httpx.Response, str]:
    current_url = url
    for _ in range(MAX_REDIRECTS + 1):
        _, ips = validate_public_url(current_url, resolver=resolver)
        resp = await _pinned_request(client, "GET", current_url, ips[0], pin_ip=pin_ip)
        if resp.status_code in (301, 302, 303, 307, 308):
            location = resp.headers.get("location", "").strip()
            if not location:
                return resp, current_url
            next_url = urljoin(current_url, location)
            validate_public_url(next_url, resolver=resolver)
            current_url = next_url
            continue
        return resp, current_url
    raise SSRFError(f"Exceeded maximum redirect limit ({MAX_REDIRECTS}).")


async def _check_resource_url(
    client: httpx.AsyncClient,
    sem: asyncio.Semaphore,
    url: str,
    *,
    resolver: Callable[[str, int], list[tuple]] | None = None,
    pin_ip: bool = False,
) -> dict[str, Any]:
    async with sem:
        try:
            _, ips = validate_public_url(url, resolver=resolver)
            resp = await _pinned_request(client, "HEAD", url, ips[0], pin_ip=pin_ip)
            if resp.status_code in (405, 501):
                resp = await _pinned_request(client, "GET", url, ips[0], pin_ip=pin_ip)
            if resp.status_code in (301, 302, 303, 307, 308):
                loc = resp.headers.get("location", "").strip()
                if loc:
                    validate_public_url(urljoin(url, loc), resolver=resolver)
            ok = 200 <= resp.status_code < 400
            return {"url": url, "ok": ok, "detail": f"HTTP {resp.status_code}"}
        except SSRFError as exc:
            return {"url": url, "ok": False, "detail": f"Blocked: {exc}"}
        except _TIMEOUT_EXCS:
            return {"url": url, "ok": False, "detail": "Timeout"}
        except _HTTP_EXCS as exc:
            return {"url": url, "ok": False, "detail": type(exc).__name__}


async def _check_robots_txt(
    client: Any,
    base_url: str,
    *,
    resolver: Callable[[str, int], list[tuple]] | None = None,
    pin_ip: bool = False,
) -> dict[str, Any]:
    parsed = urlparse(base_url)
    robots_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt"
    try:
        _, ips = validate_public_url(robots_url, resolver=resolver)
        resp = await _pinned_request(client, "GET", robots_url, ips[0], pin_ip=pin_ip)
        if 200 <= resp.status_code < 300:
            body = resp.content[:16384].decode("utf-8", errors="replace").lower()
            disallow_all = bool(re.search(r"^\s*disallow:\s*/\s*$", body, re.MULTILINE))
            return {"found": True, "url": robots_url, "disallow_all": disallow_all, "detail": f"HTTP {resp.status_code}"}
        return {"found": False, "url": robots_url, "disallow_all": False, "detail": f"HTTP {resp.status_code}"}
    except Exception as exc:
        return {"found": False, "url": robots_url, "disallow_all": False, "detail": type(exc).__name__}


def inspect_fixture(fixture_key: str) -> dict[str, Any]:
    """Run the real inspection logic against a controlled demonstration fixture."""
    started = time.perf_counter()
    fixture = DEMO_FIXTURES[fixture_key]
    html = fixture["html"]
    final_url = fixture["url"]
    links, images = _collect_targets(final_url, html)
    resources = fixture["resources"]

    link_results = [
        {"url": u, "ok": 200 <= resources.get(u, 404) < 400, "detail": f"HTTP {resources.get(u, 404)}"}
        for u in links
    ]
    image_results = [
        {"url": u, "ok": 200 <= resources.get(u, 404) < 400, "detail": f"HTTP {resources.get(u, 404)}"}
        for u in images
    ]
    robots_raw = fixture.get("robots_txt")
    robots_info = (
        {"found": True, "url": urljoin(final_url, "/robots.txt"), "disallow_all": "disallow: /" in robots_raw.lower()}
        if isinstance(robots_raw, str)
        else {"found": False, "url": urljoin(final_url, "/robots.txt"), "detail": "HTTP 404", "disallow_all": False}
    )
    findings = _evaluate_html_checks(
        final_url=final_url,
        scheme=fixture["scheme"],
        status_code=fixture["status_code"],
        html=html,
        link_results=link_results,
        image_results=image_results,
        response_headers=fixture.get("headers"),
        robots_info=robots_info,
    )
    duration_ms = max(1, int((time.perf_counter() - started) * 1000))
    return {
        "ok": True,
        "target_url": fixture_key,
        "final_url": final_url,
        "simulated": True,
        "label": SIMULATION_LABEL,
        "duration_ms": duration_ms,
        "findings": findings,
        "summary": compute_summary(findings),
        "limitations": [
            "Demonstration fixture using controlled local HTML.",
            "Static HTML inspection only; no browser JS execution, mobile layout rendering, or interactive click testing.",
        ],
    }


async def inspect_website(
    url: str,
    *,
    authorized: bool = True,
    transport: httpx.AsyncBaseTransport | None = None,
    resolver: Callable[[str, int], list[tuple]] | None = None,
    subcheck_budget_seconds: float = 8.0,
) -> dict[str, Any]:
    """
    Inspect a website URL (or fixture://demo-broken / fixture://demo-fixed).
    Enforces SSRF rules, bounded concurrency, response size limits, and strict timeouts.
    """
    cleaned = (url or "").strip()
    if cleaned in DEMO_FIXTURES:
        return inspect_fixture(cleaned)

    if not authorized:
        return {
            "ok": False,
            "error": "Authorization confirmation is required before inspecting a live website.",
            "target_url": cleaned,
            "simulated": False,
            "duration_ms": 1,
            "findings": [],
            "summary": compute_summary([]),
        }

    started = time.perf_counter()
    try:
        validate_public_url(cleaned, resolver=resolver)
    except SSRFError as exc:
        return {
            "ok": False,
            "error": str(exc),
            "target_url": cleaned,
            "simulated": False,
            "duration_ms": max(1, int((time.perf_counter() - started) * 1000)),
            "findings": [],
            "summary": compute_summary([]),
        }

    headers = {"User-Agent": "ShipShield-Inspector/1.0 (+https://app.merryshipmas.com)"}
    try:
        if httpx is not None:
            client_ctx = httpx.AsyncClient(
                timeout=REQUEST_TIMEOUT,
                headers=headers,
                transport=transport,
            )
        else:
            client_ctx = None

        async def _run_with_client(client: Any) -> dict[str, Any]:
            pin_ip = transport is None
            resp, final_url = await _safe_get_with_redirects(
                client, cleaned, resolver=resolver, pin_ip=pin_ip
            )
            raw_bytes = resp.content[:MAX_HTML_BYTES]
            html = raw_bytes.decode(resp.encoding or "utf-8", errors="replace")
            final_scheme = urlparse(final_url).scheme.lower()
            links, images = _collect_targets(final_url, html)

            sem = asyncio.Semaphore(4)
            links_unverified_reason: str | None = None
            images_unverified_reason: str | None = None
            link_results: list[dict[str, Any]] = []
            image_results: list[dict[str, Any]] = []

            robots_info: dict[str, Any] | None = None
            try:
                async def _gather_assets():
                    l_tasks = [_check_resource_url(client, sem, u, resolver=resolver, pin_ip=pin_ip) for u in links]
                    i_tasks = [_check_resource_url(client, sem, u, resolver=resolver, pin_ip=pin_ip) for u in images]
                    r_task = _check_robots_txt(client, final_url, resolver=resolver, pin_ip=pin_ip)
                    l_res, i_res, r_res = await asyncio.gather(
                        asyncio.gather(*l_tasks) if l_tasks else asyncio.sleep(0, result=[]),
                        asyncio.gather(*i_tasks) if i_tasks else asyncio.sleep(0, result=[]),
                        r_task,
                    )
                    return l_res, i_res, r_res

                link_results, image_results, robots_info = await asyncio.wait_for(
                    _gather_assets(), timeout=subcheck_budget_seconds
                )
            except asyncio.TimeoutError:
                if links:
                    links_unverified_reason = "Internal link verification timed out under SLA budget."
                if images:
                    images_unverified_reason = "Image resource verification timed out under SLA budget."

            resp_hdrs = {k.lower(): v for k, v in getattr(resp, "headers", {}).items()}
            findings = _evaluate_html_checks(
                final_url=final_url,
                scheme=final_scheme,
                status_code=resp.status_code,
                html=html,
                link_results=link_results,
                image_results=image_results,
                response_headers=resp_hdrs,
                robots_info=robots_info,
                links_unverified_reason=links_unverified_reason,
                images_unverified_reason=images_unverified_reason,
            )
            duration_ms = max(1, int((time.perf_counter() - started) * 1000))
            return {
                "ok": True,
                "target_url": cleaned,
                "final_url": final_url,
                "simulated": False,
                "label": "[LIVE STATIC HTML INSPECTION]",
                "duration_ms": duration_ms,
                "findings": findings,
                "summary": compute_summary(findings),
                "limitations": [
                    f"Static HTML inspection only (sampled up to {MAX_INTERNAL_LINKS} internal links and {MAX_IMAGES} images).",
                    "Does not execute client-side JavaScript, verify visual/mobile layout, or test authenticated flows.",
                ],
            }

        if client_ctx is not None:
            async with client_ctx as client:
                return await _run_with_client(client)
        return await _run_with_client(None)
    except SSRFError as exc:
        return {
            "ok": False,
            "error": str(exc),
            "target_url": cleaned,
            "simulated": False,
            "duration_ms": max(1, int((time.perf_counter() - started) * 1000)),
            "findings": [],
            "summary": compute_summary([]),
        }
    except _TIMEOUT_EXCS:
        return {
            "ok": False,
            "error": f"Request timed out while connecting to '{cleaned}'.",
            "target_url": cleaned,
            "simulated": False,
            "duration_ms": max(1, int((time.perf_counter() - started) * 1000)),
            "findings": [],
            "summary": compute_summary([]),
        }
    except _HTTP_EXCS as exc:
        return {
            "ok": False,
            "error": f"Connection failed ({type(exc).__name__}): {exc}",
            "target_url": cleaned,
            "simulated": False,
            "duration_ms": max(1, int((time.perf_counter() - started) * 1000)),
            "findings": [],
            "summary": compute_summary([]),
        }


def compare_inspections(baseline: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """
    Inspect -> Repair -> Verify comparison.
    Never classifies an UNVERIFIED check as resolved.
    """
    base_map = {f["check_id"]: f for f in baseline.get("findings", [])}
    curr_map = {f["check_id"]: f for f in current.get("findings", [])}

    resolved: list[dict[str, Any]] = []
    persistent: list[dict[str, Any]] = []
    newly_introduced: list[dict[str, Any]] = []
    unverified: list[dict[str, Any]] = []

    issue_statuses = {"FAIL", "WARNING"}

    for check_id, curr in curr_map.items():
        prev = base_map.get(check_id)
        c_status = curr["status"]
        p_status = prev["status"] if prev else None

        if c_status == "UNVERIFIED":
            unverified.append(curr)
        elif p_status in issue_statuses and c_status == "PASS":
            resolved.append(curr)
        elif p_status in issue_statuses and c_status in issue_statuses:
            persistent.append(curr)
        elif (p_status is None or p_status == "PASS") and c_status in issue_statuses:
            newly_introduced.append(curr)

    base_pct = baseline.get("summary", {}).get("pass_percentage", 0.0)
    curr_pct = current.get("summary", {}).get("pass_percentage", 0.0)

    return {
        "baseline_url": baseline.get("final_url") or baseline.get("target_url"),
        "current_url": current.get("final_url") or current.get("target_url"),
        "baseline_pass_percentage": base_pct,
        "current_pass_percentage": curr_pct,
        "delta_percentage": round(curr_pct - base_pct, 1),
        "resolved": resolved,
        "persistent": persistent,
        "newly_introduced": newly_introduced,
        "unverified": unverified,
    }


def extract_url_from_prompt(prompt: str) -> str:
    """Extract a target URL or fixture:// key from a 1-line ASI:One prompt."""
    text = (prompt or "").strip()
    match = re.search(r"(?:https?://|fixture://)[^\s\"'<>]+", text, re.IGNORECASE)
    if match:
        return match.group(0).rstrip(".,;:!?)")
    if "demo-fixed" in text.lower():
        return "fixture://demo-fixed"
    if "demo" in text.lower() or "fixture" in text.lower():
        return "fixture://demo-broken"
    return ""


def generate_repair_prompt(report: dict[str, Any]) -> str:
    """Generate a copyable AI coding repair prompt from verified findings."""
    issues = [f for f in report.get("findings", []) if f["status"] in ("FAIL", "WARNING")]
    target = report.get("final_url") or report.get("target_url") or "the website"
    if not issues:
        return f"All verified static checks passed on {target}. No launch repairs needed."
    lines = [
        f"Fix these verified launch issues on {target} (found by ShipShield):",
        "",
    ]
    for idx, item in enumerate(issues, start=1):
        lines.append(
            f"{idx}. [{item['status']} | {item['severity'].upper()}] {item['check_id']} ({item['resource']}): "
            f"{item['evidence']} -> Fix: {item['fix']}"
        )
    lines.append("")
    lines.append("After applying the fixes, keep all existing passing checks intact.")
    return "\n".join(lines)


def format_shipshield_markdown(report: dict[str, Any]) -> str:
    """Format a concise ASI:One markdown report for ShipShield."""
    if not report.get("ok"):
        return (
            f"**ShipShield Inspection Failed** for `{report.get('target_url', '')}`\n\n"
            f"**Reason:** {report.get('error', 'Unknown error')}\n\n"
            "**Recovery:** Provide a public `https://` URL (not private/localhost) or test with `fixture://demo-broken`."
        )

    s = report["summary"]
    lines = [
        f"{report.get('label', '')} **Target:** {report.get('final_url', report.get('target_url'))}",
        f"**Score:** {s['pass_percentage']}% ({s['passed']}/{s['denominator']} checks passed) | "
        f"Failed: {s['failed']} | Warnings: {s['warning']} | Unverified: {s['unverified']} | "
        f"Duration: {report['duration_ms']} ms",
        "",
    ]
    issues = [f for f in report["findings"] if f["status"] in ("FAIL", "WARNING", "UNVERIFIED")]
    if issues:
        lines.append("**Prioritized Findings & Repairs:**")
        for f in issues[:6]:
            lines.append(f"- **[{f['status']} · {f['severity'].upper()}] {f['check_id']}**: {f['evidence']} → *{f['fix']}*")
    else:
        lines.append("All applicable static HTML checks passed.")

    lines.append("")
    lines.append("**Limitations:** Static HTML inspection only (up to 5 internal links and 5 images; no JS/browser DOM execution).")
    return "\n".join(lines)
