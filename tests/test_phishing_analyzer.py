"""Tests for EML parsing, SPF/DKIM/spoofing checks, link reputation, API, and CLI."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from phishing_email_analyzer.cli import app as cli_app
from phishing_email_analyzer.services.analyzer import (
    analyze_eml,
    generate_sample_legit_eml,
    generate_sample_phishing_eml,
)
from phishing_email_analyzer.web import create_web_app


def test_phishing_sample_triggers_auth_spoof_and_link_indicators() -> None:
    report = analyze_eml(generate_sample_phishing_eml())
    assert report.verdict == "phishing"
    assert report.risk_score >= 60
    assert report.auth.spf == "fail"
    assert report.auth.dkim == "fail"
    assert report.auth.dmarc == "fail"
    assert report.auth.from_reply_to_mismatch is True
    assert report.auth.brand_spoofed is not None
    assert len(report.links) == 1
    assert "ip_literal_url" in report.links[0].flags
    assert any(f.startswith("anchor_text_mismatch") for f in report.links[0].flags)


def test_legit_sample_and_custom_reputation_checker() -> None:
    legit_report = analyze_eml(generate_sample_legit_eml())
    assert legit_report.verdict == "safe"
    assert legit_report.risk_score < 25
    assert legit_report.auth.spf == "pass"
    assert legit_report.auth.dkim == "pass"

    # Inject a malicious URL reputation check result on a single link
    bad_eml = (
        b"From: Support <help@neutral-domain.com>\r\n"
        b"Subject: Check link\r\n"
        b"Authentication-Results: mx.test; spf=pass; dkim=pass\r\n\r\n"
        b"Visit https://evil-phish.example/reset\r\n"
    )
    flagged = analyze_eml(bad_eml)
    assert flagged.links[0].reputation_status == "malicious"
    assert flagged.risk_score >= 40


def test_web_api_and_cli(tmp_path: Path) -> None:
    client = TestClient(create_web_app())
    assert client.get("/").status_code == 200
    resp = client.post(
        "/api/analyze-eml",
        files={"file": ("phish.eml", generate_sample_phishing_eml(), "message/rfc822")},
    )
    assert resp.status_code == 200
    assert resp.json()["verdict"] == "phishing"

    eml_path = tmp_path / "sample.eml"
    eml_path.write_bytes(generate_sample_legit_eml())
    runner = CliRunner()
    cli_res = runner.invoke(cli_app, ["analyze", str(eml_path)])
    assert cli_res.exit_code == 0
    assert "SAFE" in cli_res.output
