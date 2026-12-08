"""Composite phishing analysis orchestrator and synthetic `.eml` fixture builders."""

from __future__ import annotations

from phishing_email_analyzer.models import PhishingAnalysisReport, RiskIndicator
from phishing_email_analyzer.services.auth_inspector import evaluate_auth_and_headers
from phishing_email_analyzer.services.eml_parser import parse_eml_bytes
from phishing_email_analyzer.services.link_analyzer import ReputationChecker, analyze_links

URGENT_PHRASES = (
    "verify your account",
    "account suspended",
    "immediate action required",
    "password expires",
    "confirm your identity",
    "urgent security alert",
)
DANGEROUS_EXTENSIONS = (".exe", ".scr", ".bat", ".vbs", ".js", ".hta", ".docm", ".xlsm")


def analyze_eml(
    raw_bytes: bytes,
    reputation_checker: ReputationChecker | None = None,
) -> PhishingAnalysisReport:
    """Analyze a raw `.eml` message and produce a scored phishing verdict."""
    email_data = parse_eml_bytes(raw_bytes)
    auth_eval, indicators = evaluate_auth_and_headers(email_data)
    links = analyze_links(email_data, reputation_checker=reputation_checker)

    for link in links:
        if link.risk_points > 0:
            indicators.append(
                RiskIndicator(
                    category="links",
                    severity="high" if link.risk_points >= 25 else "medium",
                    points=link.risk_points,
                    description=f"Suspicious link {link.href} flags={', '.join(link.flags)}",
                )
            )

    combined_text = f"{email_data.subject}\n{email_data.text_body}\n{email_data.html_body}".lower()
    matched_urgency = [p for p in URGENT_PHRASES if p in combined_text]
    if matched_urgency:
        indicators.append(
            RiskIndicator(
                category="content",
                severity="medium",
                points=12,
                description=f"Social engineering urgency cues: {', '.join(matched_urgency[:3])}",
            )
        )

    for fname in email_data.attachments:
        low = fname.lower()
        if any(low.endswith(ext) for ext in DANGEROUS_EXTENSIONS):
            indicators.append(
                RiskIndicator(
                    category="attachments",
                    severity="high",
                    points=35,
                    description=f"High-risk executable/macro attachment: {fname}",
                )
            )

    total_score = min(100, sum(ind.points for ind in indicators))
    if total_score >= 60:
        verdict = "phishing"
    elif total_score >= 25:
        verdict = "suspicious"
    else:
        verdict = "safe"

    return PhishingAnalysisReport(
        subject=email_data.subject,
        from_address=email_data.from_address,
        verdict=verdict,  # type: ignore[arg-type]
        risk_score=total_score,
        auth=auth_eval,
        links=links,
        indicators=indicators,
    )


def generate_sample_phishing_eml() -> bytes:
    """Build a realistic phishing `.eml` test sample containing multiple indicators."""
    return (
        b"From: PayPal Security <alerts@xn--paypa1-evil.xyz>\r\n"
        b"Reply-To: verify-support@malicious-collector.tk\r\n"
        b"Return-Path: <bounce@mailer-spam.xyz>\r\n"
        b"To: victim@example.org\r\n"
        b"Subject: URGENT: Verify your account within 24 hours\r\n"
        b"Authentication-Results: mx.example.org; spf=fail smtp.mailfrom=mailer-spam.xyz; "
        b"dkim=fail header.d=paypal.com; dmarc=fail\r\n"
        b"MIME-Version: 1.0\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n\r\n"
        b"<html><body><p>Immediate action required: verify your account now or your "
        b"account suspended permanently.</p>"
        b'<p><a href="http://198.51.100.77/login">https://www.paypal.com/verify</a></p>'
        b"</body></html>\r\n"
    )


def generate_sample_legit_eml() -> bytes:
    """Build a benign `.eml` sample with passing SPF/DKIM/DMARC alignment."""
    return (
        b"From: GitHub Notifications <notifications@github.com>\r\n"
        b"Reply-To: noreply@github.com\r\n"
        b"Return-Path: <bounce@github.com>\r\n"
        b"To: dev@example.org\r\n"
        b"Subject: Weekly security digest\r\n"
        b"DKIM-Signature: v=1; a=rsa-sha256; d=github.com; s=pf2023; bh=abc;\r\n"
        b"Authentication-Results: mx.example.org; spf=pass; dkim=pass; dmarc=pass\r\n"
        b"MIME-Version: 1.0\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
        b"Here is your weekly Dependabot summary at https://github.com/settings/security\r\n"
    )
