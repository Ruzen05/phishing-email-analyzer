"""Inspect email headers for SPF, DKIM, DMARC, alignment, and display-name spoofing."""

from __future__ import annotations

import re

from phishing_email_analyzer.models import AuthEvaluation, ParsedEmail, RiskIndicator

_AUTH_MECHANISM_RE = re.compile(r"\b(spf|dkim|dmarc)=([a-zA-Z0-9_-]+)", re.IGNORECASE)

_BRAND_OFFICIAL_DOMAINS = {
    "paypal": {"paypal.com"},
    "microsoft": {"microsoft.com", "outlook.com", "office.com"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "amazon.in", "amazon.co.uk"},
    "google": {"google.com", "gmail.com"},
    "chase": {"chase.com"},
    "netflix": {"netflix.com"},
}


def _root_org_domain(domain: str) -> str:
    parts = [p for p in domain.lower().split(".") if p]
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return domain.lower()


def evaluate_auth_and_headers(
    email_data: ParsedEmail,
) -> tuple[AuthEvaluation, list[RiskIndicator]]:
    """Inspect Authentication-Results, SPF/DKIM presence, and header spoofing signals."""
    spf = "none"
    dkim = "none"
    dmarc = "none"

    for header in email_data.authentication_results:
        for mech, result in _AUTH_MECHANISM_RE.findall(header):
            m = mech.lower()
            r = result.lower()
            if m == "spf" and r in {"pass", "fail", "softfail", "neutral"}:
                spf = r
            elif m == "dkim" and r in {"pass", "fail"}:
                dkim = r
            elif m == "dmarc" and r in {"pass", "fail"}:
                dmarc = r

    if spf == "none":
        for spf_hdr in email_data.received_spf:
            low = spf_hdr.strip().lower()
            if low.startswith("pass"):
                spf = "pass"
            elif low.startswith("fail"):
                spf = "fail"
            elif low.startswith("softfail"):
                spf = "softfail"

    from_org = _root_org_domain(email_data.from_domain)
    rt_org = _root_org_domain(email_data.reply_to_domain) if email_data.reply_to_domain else ""
    rp_org = (
        _root_org_domain(email_data.return_path_domain) if email_data.return_path_domain else ""
    )

    reply_mismatch = bool(rt_org and from_org and rt_org != from_org)
    return_mismatch = bool(rp_org and from_org and rp_org != from_org)

    brand_spoof: str | None = None
    disp_low = email_data.from_display.lower()
    for brand, allowed in _BRAND_OFFICIAL_DOMAINS.items():
        if brand in disp_low and from_org not in allowed:
            brand_spoof = f"{brand} (actual sender domain: {email_data.from_domain or 'unknown'})"
            break

    indicators: list[RiskIndicator] = []
    if spf in {"fail", "softfail"}:
        indicators.append(
            RiskIndicator(
                category="auth",
                severity="high",
                points=25 if spf == "fail" else 15,
                description=f"SPF verification returned '{spf}'.",
            )
        )
    if dkim == "fail":
        indicators.append(
            RiskIndicator(
                category="auth",
                severity="high",
                points=25,
                description="DKIM cryptographic signature failed verification.",
            )
        )
    elif dkim == "none" and not email_data.has_dkim_signature:
        indicators.append(
            RiskIndicator(
                category="auth",
                severity="low",
                points=8,
                description="Email has no DKIM signature header.",
            )
        )
    if dmarc == "fail":
        indicators.append(
            RiskIndicator(
                category="auth",
                severity="high",
                points=20,
                description="DMARC policy check failed.",
            )
        )
    if reply_mismatch:
        indicators.append(
            RiskIndicator(
                category="spoofing",
                severity="high",
                points=20,
                description=(
                    f"Reply-To domain ({email_data.reply_to_domain}) differs from "
                    f"From domain ({email_data.from_domain})."
                ),
            )
        )
    if return_mismatch:
        indicators.append(
            RiskIndicator(
                category="spoofing",
                severity="medium",
                points=12,
                description=(
                    f"Return-Path domain ({email_data.return_path_domain}) does not align "
                    f"with From domain ({email_data.from_domain})."
                ),
            )
        )
    if brand_spoof:
        indicators.append(
            RiskIndicator(
                category="spoofing",
                severity="high",
                points=30,
                description=f"Display name impersonates {brand_spoof}.",
            )
        )

    evaluation = AuthEvaluation(
        spf=spf,  # type: ignore[arg-type]
        dkim=dkim,  # type: ignore[arg-type]
        dmarc=dmarc,  # type: ignore[arg-type]
        from_reply_to_mismatch=reply_mismatch,
        from_return_path_mismatch=return_mismatch,
        brand_spoofed=brand_spoof,
    )
    return evaluation, indicators
