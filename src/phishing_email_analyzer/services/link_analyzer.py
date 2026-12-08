"""URL/link heuristics, display-text mismatch check, punycode audit, and reputation hook."""

from __future__ import annotations

import ipaddress
from collections.abc import Callable
from urllib.parse import urlparse

import httpx

from phishing_email_analyzer.models import ExtractedLink, ParsedEmail

URL_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "rb.gy"}
RISKY_TLDS = {".zip", ".mov", ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click"}
KNOWN_BAD_HOSTS = {"evil-phish.example", "login-verify-update.test"}

ReputationChecker = Callable[[str], str]


def default_reputation_checker(url: str, api_url: str | None = None) -> str:
    """Evaluate a URL against local blocklist and optional URLhaus-compatible API."""
    host = (urlparse(url).hostname or "").lower()
    if host in KNOWN_BAD_HOSTS:
        return "malicious"
    if api_url:
        try:
            with httpx.Client(timeout=3.0) as client:
                resp = client.post(api_url, data={"url": url})
                if resp.status_code == 200 and resp.json().get("query_status") == "ok":
                    return "malicious"
        except httpx.HTTPError:
            return "lookup_error"
    return "clean"


def _is_ip_host(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def analyze_links(
    email_data: ParsedEmail,
    reputation_checker: ReputationChecker | None = None,
) -> list[ExtractedLink]:
    """Inspect HTML anchors and plain URLs for phishing techniques and bad reputation."""
    candidates: list[tuple[str, str]] = list(email_data.anchors)
    seen_hrefs = {href for href, _ in candidates}
    for url in email_data.plain_urls:
        if url not in seen_hrefs:
            candidates.append((url, ""))
            seen_hrefs.add(url)

    checker = reputation_checker or default_reputation_checker
    results: list[ExtractedLink] = []

    for href, disp in candidates:
        parsed = urlparse(href)
        host = (parsed.hostname or "").lower()
        flags: list[str] = []
        points = 0

        if not host or parsed.scheme not in {"http", "https"}:
            continue

        if _is_ip_host(host):
            flags.append("ip_literal_url")
            points += 25

        if parsed.username or "@" in parsed.netloc:
            flags.append("at_authority_obfuscation")
            points += 25

        if "xn--" in host:
            flags.append("punycode_idn_domain")
            points += 20

        if any(host.endswith(tld) for tld in RISKY_TLDS):
            flags.append("high_risk_tld")
            points += 12

        if host in URL_SHORTENERS:
            flags.append("url_shortener")
            points += 10

        if parsed.scheme == "http":
            flags.append("unencrypted_http")
            points += 8

        # Anchor display-text mismatch (looks like another URL in anchor body)
        disp_low = disp.lower().strip()
        if disp_low.startswith(("http://", "https://", "www.")):
            disp_norm = disp_low if disp_low.startswith("http") else f"http://{disp_low}"
            disp_host = (urlparse(disp_norm).hostname or "").lower()
            if disp_host and disp_host != host:
                flags.append(f"anchor_text_mismatch ({disp_host} != {host})")
                points += 30

        rep = checker(href)
        if rep == "malicious":
            flags.append("threat_intel_malicious")
            points += 40

        results.append(
            ExtractedLink(
                href=href,
                display_text=disp,
                host=host,
                flags=flags,
                risk_points=points,
                reputation_status=rep,
            )
        )

    return results
