"""Pydantic models for parsed email artifacts, auth checks, links, and phishing verdicts."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class ExtractedLink(BaseModel):
    """Hyperlink found in email plain text or HTML body."""

    href: str
    display_text: str = ""
    host: str = ""
    flags: list[str] = Field(default_factory=list)
    risk_points: int = 0
    reputation_status: str = "unchecked"


class ParsedEmail(BaseModel):
    """Structured fields decoded from an EML/MIME message."""

    subject: str = ""
    from_display: str = ""
    from_address: str = ""
    from_domain: str = ""
    reply_to_address: str = ""
    reply_to_domain: str = ""
    return_path_domain: str = ""
    authentication_results: list[str] = Field(default_factory=list)
    received_spf: list[str] = Field(default_factory=list)
    has_dkim_signature: bool = False
    received_hops: list[str] = Field(default_factory=list)
    text_body: str = ""
    html_body: str = ""
    anchors: list[tuple[str, str]] = Field(default_factory=list)
    plain_urls: list[str] = Field(default_factory=list)
    attachments: list[str] = Field(default_factory=list)


class AuthEvaluation(BaseModel):
    """Authentication evaluation summary for SPF, DKIM, DMARC, and sender alignment."""

    spf: Literal["pass", "fail", "softfail", "neutral", "none"] = "none"
    dkim: Literal["pass", "fail", "none"] = "none"
    dmarc: Literal["pass", "fail", "none"] = "none"
    from_reply_to_mismatch: bool = False
    from_return_path_mismatch: bool = False
    brand_spoofed: str | None = None


class RiskIndicator(BaseModel):
    """Single scored forensic observation contributing to overall phishing risk."""

    category: Literal["auth", "spoofing", "links", "attachments", "content"]
    severity: Literal["high", "medium", "low"]
    points: int
    description: str


class PhishingAnalysisReport(BaseModel):
    """Final phishing verdict and forensic trace."""

    subject: str
    from_address: str
    verdict: Literal["safe", "suspicious", "phishing"]
    risk_score: int = Field(ge=0, le=100)
    auth: AuthEvaluation
    links: list[ExtractedLink] = Field(default_factory=list)
    indicators: list[RiskIndicator] = Field(default_factory=list)
