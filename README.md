# phishing-email-analyzer

[![CI](https://github.com/Ruzen05/phishing-email-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/Ruzen05/phishing-email-analyzer/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)

An email forensics and phishing detection toolkit that inspects `.eml` headers (`SPF`, `DKIM`, `DMARC`, `Reply-To`, `Return-Path`), detects brand display-name spoofing and dangerous attachments, scores embedded hyperlinks (punycode, IP hosts, anchor mismatches, shorteners, URL reputation), and provides a Rich CLI + FastAPI triage service.

## Architecture

```mermaid
flowchart LR
    EML["Raw .eml Email"] --> MIME["MIME Parser (Headers, HTML Anchors, Attachments)"]
    MIME --> Auth["SPF / DKIM / DMARC & Domain Alignment Evaluator"]
    MIME --> Links["URL Inspector (Punycode, Anchor Mismatch, Reputation)"]
    Auth --> Scorer["Weighted 0-100 Phishing Risk Scorer"]
    Links --> Scorer
    Scorer --> Out["Verdict Report (CLI & FastAPI API)"]
```

## Quickstart

```bash
uv sync --dev

# Analyze a suspicious .eml file
uv run phish-scan analyze suspicious.eml

# Run the built-in phishing vs legitimate demos
uv run phish-scan demo
uv run phish-scan demo --legit

# Start the FastAPI web triage API on http://127.0.0.1:8000
uv run phish-scan serve
```

## Running Tests

```bash
uv run ruff check .
uv run ruff format --check .
uv run pytest -v
```
